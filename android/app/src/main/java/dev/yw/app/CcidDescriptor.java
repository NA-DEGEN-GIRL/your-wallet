package dev.yw.app;

/**
 * A USB device's CCID facts (spec/15 §10; 2026-12-08 A6-3), platform-neutral and JVM-tested: from the raw descriptors
 * of an opened device ({@code UsbDeviceConnection.getRawDescriptors}), the first interface of class 0x0B (smart card)
 * and its CCID class descriptor (type 0x21, 54 bytes): {@code dwFeatures} (offset 40) and
 * {@code dwMaxCCIDMessageLength} (offset 44), both little-endian, which Rust checks (yw-android ccid). A descriptor
 * list that does not walk to its end, a length below 2 or past the end, finds nothing (fail closed).
 *
 * <p>Which wait kind a device is (spec/15 §10 A6-2 item 6, §18 114 (9)): only Yubico's (USB vendor 0x1050) is
 * {@link IoFrame#KIND_USB}, a contact link; every other CCID reader is {@link IoFrame#KIND_USB_READER} — it may hold a
 * card in its field and send the frames over the air in clear, so Rust refuses every write over it.
 */
final class CcidDescriptor {
    static final int CLASS_CCID = 0x0B;
    static final int YUBICO = 0x1050;
    private static final int TYPE_INTERFACE = 0x04;
    private static final int TYPE_CCID = 0x21;
    private static final int CCID_LENGTH = 0x36;

    /** The interface number, {@code dwMaxCCIDMessageLength} and {@code dwFeatures}. */
    final int iface;
    final int maxMessage;
    final int features;

    private CcidDescriptor(int iface, int maxMessage, int features) {
        this.iface = iface;
        this.maxMessage = maxMessage;
        this.features = features;
    }

    /** The first CCID interface of raw and its facts, or null (class doc). */
    static CcidDescriptor find(byte[] raw) {
        if (raw == null) {
            return null;
        }
        int at = 0;
        int current = -1;
        boolean ccid = false;
        CcidDescriptor found = null;
        while (at < raw.length) {
            int length = raw[at] & 0xff;
            if (length < 2 || at + length > raw.length) {
                return null;
            }
            int type = raw[at + 1] & 0xff;
            if (type == TYPE_INTERFACE && length >= 9) {
                current = raw[at + 2] & 0xff;
                ccid = (raw[at + 5] & 0xff) == CLASS_CCID;
            } else if (type == TYPE_CCID && length == CCID_LENGTH && ccid && found == null) {
                found = new CcidDescriptor(current, le32(raw, at + 44), le32(raw, at + 40));
            }
            at += length;
        }
        return found;
    }

    /** The wait kind of a device of vendorId (class doc). */
    static int kind(int vendorId) {
        return vendorId == YUBICO ? IoFrame.KIND_USB : IoFrame.KIND_USB_READER;
    }

    /** The wait's answer body: kind ‖ dwMaxCCIDMessageLength ‖ dwFeatures (yw-android card_io). */
    byte[] facts(int kind) {
        byte[] out = new byte[9];
        out[0] = (byte) kind;
        put32(out, 1, maxMessage);
        put32(out, 5, features);
        return out;
    }

    /** The NFC wait's answer body: kind ‖ max transceive length. */
    static byte[] nfcFacts(int max) {
        byte[] out = new byte[5];
        out[0] = (byte) IoFrame.KIND_NFC;
        put32(out, 1, max);
        return out;
    }

    private static int le32(byte[] raw, int at) {
        return (raw[at] & 0xff) | (raw[at + 1] & 0xff) << 8 | (raw[at + 2] & 0xff) << 16 | (raw[at + 3] & 0xff) << 24;
    }

    private static void put32(byte[] out, int at, int value) {
        out[at] = (byte) value;
        out[at + 1] = (byte) (value >>> 8);
        out[at + 2] = (byte) (value >>> 16);
        out[at + 3] = (byte) (value >>> 24);
    }
}
