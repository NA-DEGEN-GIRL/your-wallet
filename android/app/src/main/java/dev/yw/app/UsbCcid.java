package dev.yw.app;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.hardware.usb.UsbRequest;
import android.os.Build;
import android.os.SystemClock;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.TimeoutException;

/**
 * The YubiKey over USB-C (spec/15 §10; 2026-12-08 A6-3): {@code UsbManager} and the CCID interface's bulk pipes. Rust
 * speaks CCID (yw-android ccid); this class only finds the device, asks the person's permission, claims the interface
 * and moves bulk messages, on the card thread.
 *
 * <ul>
 *   <li>Attach and detach: the device list is read while a wait runs (no intent filter, no attach broadcast); a
 *       device that is gone ends a transfer with {@link IoFrame#CARD_GONE}.</li>
 *   <li>Permission: the system window is asked for only while a wallet Activity is in front ({@link CardFront}), once
 *       per device per wait, with an explicit, immutable {@code PendingIntent} to a receiver registered
 *       not-exported (API 33+). The answer is never read from the broadcast: the receiver only wakes the wait, which
 *       asks {@code UsbManager.hasPermission} for the very device it asked about (same name, vendor and product), so
 *       a forged broadcast (below API 33 a dynamic receiver is exported) can only end the wait as refused
 *       ({@link IoFrame#CARD_DENIED}), never grant a device; and a grant for another device is never used.</li>
 *   <li>Another app that holds the interface ({@code claimInterface} refused): {@link IoFrame#CARD_BUSY}.</li>
 *   <li>Kind: Yubico's CCID device is {@link IoFrame#KIND_USB}, any other CCID reader {@link IoFrame#KIND_USB_READER}
 *       ({@link CcidDescriptor#kind}).</li>
 *   <li>A bulk message: OUT within 5 s; IN through one {@code UsbRequest} waited for in 100 ms slices, so a cancel
 *       (or Rust's deadline, which cancels) ends it at once; at most {@link #READ_CAP_MS}.</li>
 *   <li>Every buffer is zeroed after use (an APDU may carry a PIN or a key to import).</li>
 * </ul>
 */
final class UsbCcid {
    private static final String ACTION = "dev.yw.app.USB_PERMISSION";
    private static final int OUT_TIMEOUT_MS = 5_000;
    private static final long SLICE_MS = 100;
    /** The longest wait for one IN message (Rust ends a frame by its own deadline first, yw-android ccid). */
    static final long READ_CAP_MS = 35_000;
    /** The IN buffer: one message of at most 271 bytes fits; a longer one is Rust's to refuse. */
    private static final int IN_MAX = 1_024;

    private static final Object LOCK = new Object();
    private static boolean registered;
    /** Under LOCK: the device asked about in this wait, and whether the system answered. */
    private static String askedName;
    private static boolean answered;

    private UsbCcid() {}

    /** Whether this phone takes USB devices. */
    static boolean available(Context context) {
        return context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_USB_HOST)
                && context.getSystemService(UsbManager.class) != null;
    }

    /** A wait ends: the next one asks again. */
    static void endWait() {
        synchronized (LOCK) {
            askedName = null;
            answered = false;
        }
    }

    /**
     * One look for a CCID device (card thread): the opened device, null (none yet, or its permission still asked),
     * or a fault ({@link IoFrame#CARD_DENIED}, {@link IoFrame#CARD_BUSY}).
     */
    static CardLane.Link poll(Context context, CardLane.Abort abort) throws CardLane.Fault {
        UsbManager manager = context.getSystemService(UsbManager.class);
        if (manager == null) {
            throw new CardLane.Fault(IoFrame.CARD_UNSUPPORTED);
        }
        UsbDevice device = null;
        for (UsbDevice each : manager.getDeviceList().values()) {
            if (ccidInterface(each) != null) {
                device = each;
                break;
            }
        }
        if (device == null) {
            return null;
        }
        if (!manager.hasPermission(device)) {
            synchronized (LOCK) {
                if (device.getDeviceName().equals(askedName)) {
                    if (!answered) {
                        return null;
                    }
                    // The system answered (or a forged broadcast came): only the device's own permission counts.
                    throw new CardLane.Fault(IoFrame.CARD_DENIED);
                }
            }
            if (!CardFront.inFront()) {
                return null;
            }
            ask(context, manager, device);
            return null;
        }
        return open(manager, device);
    }

    private static void ask(Context context, UsbManager manager, UsbDevice device) {
        register(context);
        synchronized (LOCK) {
            askedName = device.getDeviceName();
            answered = false;
        }
        Intent intent = new Intent(ACTION).setPackage(context.getPackageName());
        PendingIntent pending = PendingIntent.getBroadcast(context, 0, intent, PendingIntent.FLAG_IMMUTABLE);
        manager.requestPermission(device, pending);
    }

    private static void register(Context context) {
        synchronized (LOCK) {
            if (registered) {
                return;
            }
            registered = true;
        }
        BroadcastReceiver receiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context received, Intent intent) {
                // Nothing of the intent is read (class doc).
                synchronized (LOCK) {
                    if (askedName != null) {
                        answered = true;
                    }
                }
            }
        };
        IntentFilter filter = new IntentFilter(ACTION);
        Context app = context.getApplicationContext();
        if (Build.VERSION.SDK_INT >= 33) {
            app.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            app.registerReceiver(receiver, filter);
        }
    }

    private static UsbInterface ccidInterface(UsbDevice device) {
        for (int at = 0; at < device.getInterfaceCount(); at++) {
            UsbInterface each = device.getInterface(at);
            if (each.getInterfaceClass() == CcidDescriptor.CLASS_CCID) {
                return each;
            }
        }
        return null;
    }

    private static CardLane.Link open(UsbManager manager, UsbDevice device) throws CardLane.Fault {
        UsbDeviceConnection connection = manager.openDevice(device);
        if (connection == null) {
            throw new CardLane.Fault(gone(manager, device) ? IoFrame.CARD_GONE : IoFrame.OTHER);
        }
        boolean kept = false;
        try {
            CcidDescriptor facts = CcidDescriptor.find(connection.getRawDescriptors());
            if (facts == null) {
                throw new CardLane.Fault(IoFrame.OTHER);
            }
            UsbInterface iface = null;
            for (int at = 0; at < device.getInterfaceCount(); at++) {
                UsbInterface each = device.getInterface(at);
                if (each.getId() == facts.iface && each.getInterfaceClass() == CcidDescriptor.CLASS_CCID) {
                    iface = each;
                    break;
                }
            }
            if (iface == null) {
                throw new CardLane.Fault(IoFrame.OTHER);
            }
            UsbEndpoint out = null;
            UsbEndpoint in = null;
            for (int at = 0; at < iface.getEndpointCount(); at++) {
                UsbEndpoint endpoint = iface.getEndpoint(at);
                if (endpoint.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    continue;
                }
                if (endpoint.getDirection() == UsbConstants.USB_DIR_OUT && out == null) {
                    out = endpoint;
                } else if (endpoint.getDirection() == UsbConstants.USB_DIR_IN && in == null) {
                    in = endpoint;
                }
            }
            if (out == null || in == null) {
                throw new CardLane.Fault(IoFrame.OTHER);
            }
            if (!connection.claimInterface(iface, true)) {
                throw new CardLane.Fault(IoFrame.CARD_BUSY);
            }
            kept = true;
            int kind = CcidDescriptor.kind(device.getVendorId());
            return new Link(manager, device, connection, iface, out, in, facts.facts(kind), kind);
        } finally {
            if (!kept) {
                connection.close();
            }
        }
    }

    /** Whether the device is no longer attached. */
    private static boolean gone(UsbManager manager, UsbDevice device) {
        UsbDevice now = manager.getDeviceList().get(device.getDeviceName());
        return now == null || now.getVendorId() != device.getVendorId() || now.getProductId() != device.getProductId();
    }

    /** An opened CCID device. */
    private static final class Link implements CardLane.Link {
        private final UsbManager manager;
        private final UsbDevice device;
        private final UsbDeviceConnection connection;
        private final UsbInterface iface;
        private final UsbEndpoint out;
        private final UsbEndpoint in;
        private final byte[] facts;
        private final int kind;
        private boolean closed;

        Link(UsbManager manager, UsbDevice device, UsbDeviceConnection connection, UsbInterface iface,
                UsbEndpoint out, UsbEndpoint in, byte[] facts, int kind) {
            this.manager = manager;
            this.device = device;
            this.connection = connection;
            this.iface = iface;
            this.out = out;
            this.in = in;
            this.facts = facts;
            this.kind = kind;
        }

        @Override
        public int kind() {
            return kind;
        }

        @Override
        public byte[] facts() {
            return facts.clone();
        }

        @Override
        public byte[] exchange(byte[] body, CardLane.Abort abort) throws CardLane.Fault {
            if (closed) {
                throw new CardLane.Fault(IoFrame.CARD_GONE);
            }
            if (body.length > 0) {
                int sent = connection.bulkTransfer(out, body, body.length, OUT_TIMEOUT_MS);
                if (sent != body.length) {
                    throw new CardLane.Fault(fault());
                }
            }
            return read(abort);
        }

        private byte[] read(CardLane.Abort abort) throws CardLane.Fault {
            ByteBuffer buffer = ByteBuffer.allocate(IN_MAX);
            UsbRequest request = new UsbRequest();
            try {
                if (!request.initialize(connection, in) || !request.queue(buffer)) {
                    throw new CardLane.Fault(fault());
                }
                long end = SystemClock.uptimeMillis() + READ_CAP_MS;
                while (true) {
                    if (abort.isSet()) {
                        request.cancel();
                        throw new CardLane.Fault(IoFrame.OTHER);
                    }
                    try {
                        UsbRequest done = connection.requestWait(SLICE_MS);
                        if (done == request) {
                            break;
                        }
                    } catch (TimeoutException slice) {
                        if (SystemClock.uptimeMillis() > end) {
                            request.cancel();
                            throw new CardLane.Fault(IoFrame.OTHER);
                        }
                    }
                }
                int length = buffer.position();
                if (length <= 0) {
                    throw new CardLane.Fault(fault());
                }
                return Arrays.copyOf(buffer.array(), length);
            } catch (RuntimeException failed) {
                throw new CardLane.Fault(fault());
            } finally {
                Arrays.fill(buffer.array(), (byte) 0);
                request.close();
            }
        }

        /** A failed transfer's status: the device gone, or another error. */
        private int fault() {
            return gone(manager, device) ? IoFrame.CARD_GONE : IoFrame.OTHER;
        }

        @Override
        public void release(int flags) {
            if (closed) {
                return;
            }
            closed = true;
            boolean reset = (flags & IoFrame.RELEASE_RESET) != 0 && (flags & IoFrame.RELEASE_RESET_DONE) == 0;
            try {
                if (reset) {
                    // PC_to_RDR_IccPowerOff, slot 0: the card's verified state ends (spec/10 §5.1).
                    byte[] off = {0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0};
                    connection.bulkTransfer(out, off, off.length, OUT_TIMEOUT_MS);
                    byte[] answer = new byte[IN_MAX];
                    connection.bulkTransfer(in, answer, answer.length, OUT_TIMEOUT_MS);
                }
                connection.releaseInterface(iface);
            } catch (RuntimeException ignored) {
                // The device may be gone.
            } finally {
                connection.close();
            }
        }
    }
}
