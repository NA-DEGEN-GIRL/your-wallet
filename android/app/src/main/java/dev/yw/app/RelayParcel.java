package dev.yw.app;

import android.app.ActivityManager;
import android.content.Context;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.os.SharedMemory;
import android.system.ErrnoException;
import android.system.OsConstants;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The relay link's Binder end (spec/15 §7.4; 2026-12-05 A4-6, §18 103): {@link RelayFrame}'s reader and writer over a
 * transaction's {@link Parcel}, the checks every incoming transaction passes first, and the oneway send. Shared by both
 * ends, {@link WalletService} in the main process and {@link BrowserLink} in {@code :browser}.
 *
 * <p>What is read from a Parcel: {@code readInt}, a byte array after its stated length was compared with the length
 * the frame expects and with the data left ({@code readByteArray} into an array of that size), and for a text above
 * {@link RelayFrame#INLINE_MAX} one {@code SharedMemory} ({@code SharedMemory.CREATOR}: one file descriptor and its
 * size, no class name, class loader, {@code Parcelable} or {@code Bundle}). The region's size must be the stated
 * length; it is mapped read-only, copied once and closed, so a later write to it by the sender changes nothing that
 * was read. HELLO's binder and its answer, the session binder, are read with {@code readStrongBinder}.
 *
 * <p>(2026-12-05 A4-6 review) {@code SharedMemory.CREATOR} duplicates the descriptor before it checks that it is a
 * shared memory region of a size above 0, and when that check throws, the duplicate is never closed — one descriptor
 * lost in this process per such frame, which no honest sender makes. So after {@link #BAD_REGIONS_MAX} of them this
 * process reads no more regions at all (every later large text is dropped, unread: its descriptor stays in the
 * transaction, which Binder closes), and the loss stays bounded.
 */
final class RelayParcel {
    /** Regions {@code SharedMemory.CREATOR} refused before this process stops reading regions. */
    static final int BAD_REGIONS_MAX = 16;

    private static final AtomicInteger BAD_REGIONS = new AtomicInteger();

    private RelayParcel() {}

    /** Regions refused so far (a debuggable build's dump). */
    static int badRegions() {
        return BAD_REGIONS.get();
    }

    /**
     * Whether a frame may be read at all: from this app's own uid (the service is not exported, so no other app can
     * bind it, and this check holds even if that changed) and oneway (no reply is ever written). The caller's pid is
     * not known for a oneway call (Binder gives 0), so a frame is tied to its sender by the binder it is sent to: the
     * session binder HELLO answered with, which only that {@code :browser} holds.
     */
    static boolean admitted(int flags) {
        return Binder.getCallingUid() == android.os.Process.myUid() && (flags & IBinder.FLAG_ONEWAY) != 0;
    }

    /**
     * Whether HELLO may be read: from this app's own uid and synchronous — the one call whose caller pid Binder gives,
     * so that the main process can ask the system which process sent it; its reply is the session binder.
     */
    static boolean admittedHello(int flags) {
        return Binder.getCallingUid() == android.os.Process.myUid() && (flags & IBinder.FLAG_ONEWAY) == 0;
    }

    /** Whether {@code pid} is this app's process named {@code name} (the system's list of the caller's own processes). */
    static boolean processIs(Context context, int pid, String name) {
        if (pid <= 0 || pid == android.os.Process.myPid()) {
            return false;
        }
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        List<ActivityManager.RunningAppProcessInfo> processes = manager == null ? null : manager.getRunningAppProcesses();
        if (processes == null) {
            return false;
        }
        for (ActivityManager.RunningAppProcessInfo process : processes) {
            if (process.pid == pid) {
                return name.equals(process.processName) && process.uid == android.os.Process.myUid();
            }
        }
        return false;
    }

    /** Reads one frame of {@code kind} from {@code data} (null: dropped). */
    static RelayFrame read(int kind, Parcel data) {
        In in = new In(data);
        try {
            return RelayFrame.read(kind, in);
        } finally {
            in.close();
        }
    }

    /** Sends {@code frame} oneway to {@code target}; false when it could not be written or sent. */
    static boolean send(IBinder target, RelayFrame frame) {
        if (target == null) {
            return false;
        }
        Parcel data = Parcel.obtain();
        Out out = new Out(data);
        try {
            if (!frame.write(out)) {
                return false;
            }
            return target.transact(frame.kind, data, null, IBinder.FLAG_ONEWAY);
        } catch (RemoteException | RuntimeException failed) {
            return false;
        } finally {
            out.close();
            data.recycle();
        }
    }

    /**
     * HELLO, synchronous: {@code :browser}'s own binder, nothing else; the answer is the session binder every later frame
     * goes to (null: refused, or anything else in the reply).
     */
    static IBinder hello(IBinder service, IBinder own) {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeStrongBinder(own);
            if (!service.transact(RelayFrame.HELLO, data, reply, 0)) {
                return null;
            }
            IBinder session = reply.readStrongBinder();
            return session != null && reply.dataAvail() == 0 ? session : null;
        } catch (RemoteException | RuntimeException failed) {
            return null;
        } finally {
            reply.recycle();
            data.recycle();
        }
    }

    /** HELLO's binder, or null when the transaction holds anything else. */
    static IBinder readHello(Parcel data) {
        try {
            IBinder binder = data.readStrongBinder();
            return binder != null && data.dataAvail() == 0 ? binder : null;
        } catch (RuntimeException bad) {
            return null;
        }
    }

    private static final class In implements RelayFrame.Reader {
        private final Parcel data;
        private boolean bad;
        private boolean sharedRead;

        In(Parcel data) {
            this.data = data;
        }

        @Override
        public int i32() {
            if (bad || data.dataAvail() < 4) {
                bad = true;
                return -1;
            }
            return data.readInt();
        }

        @Override
        public byte[] inline(int length) {
            if (bad || length < 0 || data.dataAvail() < 4) {
                bad = true;
                return null;
            }
            int at = data.dataPosition();
            int stated = data.readInt();
            data.setDataPosition(at);
            if (stated != length || data.dataAvail() - 4 < length) {
                bad = true;
                return null;
            }
            byte[] bytes = new byte[length];
            try {
                data.readByteArray(bytes);
            } catch (RuntimeException failed) {
                bad = true;
                return null;
            }
            return bytes;
        }

        @Override
        public byte[] shared(int length) {
            if (bad || sharedRead || length <= RelayFrame.INLINE_MAX || !data.hasFileDescriptors()
                    || BAD_REGIONS.get() >= BAD_REGIONS_MAX) {
                bad = true;
                return null;
            }
            sharedRead = true;
            SharedMemory region;
            try {
                region = SharedMemory.CREATOR.createFromParcel(data);
            } catch (RuntimeException failed) {
                // The descriptor CREATOR duplicated may be lost here (above): bounded by BAD_REGIONS_MAX.
                BAD_REGIONS.incrementAndGet();
                bad = true;
                return null;
            }
            ByteBuffer mapped = null;
            try {
                if (region.getSize() != length) {
                    bad = true;
                    return null;
                }
                mapped = region.mapReadOnly();
                if (mapped.remaining() != length) {
                    bad = true;
                    return null;
                }
                byte[] bytes = new byte[length];
                mapped.get(bytes);
                return bytes;
            } catch (ErrnoException | RuntimeException failed) {
                bad = true;
                return null;
            } finally {
                if (mapped != null) {
                    SharedMemory.unmap(mapped);
                }
                region.close();
            }
        }

        @Override
        public boolean clean() {
            return !bad && data.dataAvail() == 0;
        }

        void close() {
            // Nothing held: a region is closed where it was read.
        }
    }

    private static final class Out implements RelayFrame.Writer {
        private final Parcel data;
        private SharedMemory region;

        Out(Parcel data) {
            this.data = data;
        }

        @Override
        public void i32(int value) {
            data.writeInt(value);
        }

        @Override
        public void inline(byte[] bytes) {
            data.writeByteArray(bytes);
        }

        @Override
        public boolean shared(byte[] bytes) {
            if (region != null) {
                return false;
            }
            ByteBuffer mapped = null;
            try {
                region = SharedMemory.create("yw-relay", bytes.length);
                mapped = region.mapReadWrite();
                mapped.put(bytes);
                SharedMemory.unmap(mapped);
                mapped = null;
                // Read-only from here: no mapping of this region may write it again (the receiver maps it read-only too).
                if (!region.setProtect(OsConstants.PROT_READ)) {
                    return false;
                }
                region.writeToParcel(data, 0);
                return true;
            } catch (ErrnoException | RuntimeException failed) {
                return false;
            } finally {
                if (mapped != null) {
                    SharedMemory.unmap(mapped);
                }
            }
        }

        /** The sender's region is closed after the transaction (the receiver got its own descriptor). */
        void close() {
            if (region != null) {
                region.close();
                region = null;
            }
        }
    }
}
