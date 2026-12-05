package dev.yw.app;

/**
 * The relay link's frames as inputs for Rust's document host, and Rust's page texts back (spec/15 §7.5; 2026-12-05
 * A4-7; yw-android {@code doc_host}, {@code io_request::FRAME_PAGE}). Platform-neutral: tested by the JVM runner.
 *
 * <p>An input (to {@link Native#call}) is {@link #TAG} ‖ kind ‖ link ‖ tab ‖ generation ‖ origin length (2) ‖ origin ‖
 * text, little-endian. {@code link} is the number of the relay link the frame came on ({@code WalletService} counts the
 * HELLOs it took): Rust drops a frame of another link than the last {@link #LINK} and answers each text with the link it
 * was made for, so a text for a {@code :browser} that died never reaches the next one's tab of the same number. The
 * kinds 3-7 are {@link RelayFrame}'s; 1 and 2 are the link's start and end.
 *
 * <p>A page text (from {@link Native#next}) is {@link #FRAME_PAGE} ‖ link ‖ tab ‖ generation ‖ text: the main process
 * sends it to {@code :browser} only while that link is the current one ({@code WalletService}).
 */
final class PageWire {
    /** The first byte of a page input (Rust {@code doc_host::PAGE_TAG}). */
    static final byte TAG = (byte) 0xB7;
    /** The first byte of a page text (Rust {@code io_request::FRAME_PAGE}). */
    static final int FRAME_PAGE = 0x03;
    static final int LINK = 1;
    static final int LOST = 2;
    /** The input header: tag, kind, link, tab, generation, origin length. */
    static final int HEADER = 1 + 1 + 4 + 4 + 4 + 2;
    /** The page text's header: tag, link, tab, generation. */
    static final int REPLY_HEADER = 1 + 4 + 4 + 4;

    /** A page text for {@code :browser}. */
    static final class Reply {
        final int link;
        final int tab;
        final int gen;
        final byte[] text;

        Reply(int link, int tab, int gen, byte[] text) {
            this.link = link;
            this.tab = tab;
            this.gen = gen;
            this.text = text;
        }
    }

    private PageWire() {}

    /** The link {@code link} is up. */
    static byte[] link(int link) {
        return input(LINK, link, 0, 0, new byte[0], new byte[0]);
    }

    /** The link {@code link} ended. */
    static byte[] lost(int link) {
        return input(LOST, link, 0, 0, new byte[0], new byte[0]);
    }

    /** A control frame of {@link RelayFrame} ({@code TAB_OPEN}, {@code TAB_CLOSE}: {@code gen} 0). */
    static byte[] control(int kind, int link, int tab, int gen) {
        return input(kind, link, tab, gen, new byte[0], new byte[0]);
    }

    /** A page message. */
    static byte[] message(int link, int tab, int gen, byte[] origin, byte[] text) {
        return input(RelayFrame.MESSAGE, link, tab, gen, origin, text);
    }

    private static byte[] input(int kind, int link, int tab, int gen, byte[] origin, byte[] text) {
        byte[] out = new byte[HEADER + origin.length + text.length];
        out[0] = TAG;
        out[1] = (byte) kind;
        le(out, 2, link);
        le(out, 6, tab);
        le(out, 10, gen);
        out[14] = (byte) origin.length;
        out[15] = (byte) (origin.length >>> 8);
        System.arraycopy(origin, 0, out, HEADER, origin.length);
        System.arraycopy(text, 0, out, HEADER + origin.length, text.length);
        return out;
    }

    /** A page text from {@link Native#next}, or null (another frame, a short one, a tab or generation not above 0). */
    static Reply reply(byte[] frame) {
        if (frame == null || frame.length < REPLY_HEADER || (frame[0] & 0xff) != FRAME_PAGE) {
            return null;
        }
        int link = read(frame, 1);
        int tab = read(frame, 5);
        int gen = read(frame, 9);
        if (link <= 0 || tab <= 0 || gen <= 0) {
            return null;
        }
        byte[] text = new byte[frame.length - REPLY_HEADER];
        System.arraycopy(frame, REPLY_HEADER, text, 0, text.length);
        return new Reply(link, tab, gen, text);
    }

    private static void le(byte[] out, int at, int value) {
        out[at] = (byte) value;
        out[at + 1] = (byte) (value >>> 8);
        out[at + 2] = (byte) (value >>> 16);
        out[at + 3] = (byte) (value >>> 24);
    }

    private static int read(byte[] in, int at) {
        return (in[at] & 0xff) | (in[at + 1] & 0xff) << 8 | (in[at + 2] & 0xff) << 16 | (in[at + 3] & 0xff) << 24;
    }
}
