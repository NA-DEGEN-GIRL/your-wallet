package dev.yw.app;

import java.util.Arrays;

/**
 * The -DeviceTest loopback ports (spec/09 §2.6, spec/15 §10; 2026-12-08 A6-3), platform-neutral and JVM-tested: when a
 * wait asks for the loopback ({@link IoFrame#ALLOW_LOOPBACK}, set only by the -DeviceTest Rust build) and the APK is
 * debuggable ({@link CardWorker}), the card thread's transports are this: each platform call becomes one input
 * {@code [TAG, op, body...]} to Rust's mock card (yw-android card_loopback, through {@code Native.call}) and its answer
 * {@code [status, body...]} is read back. Everything else on the card thread ({@link CardLane}: the queue, the cancel
 * and release rules, the frames) is the production path. No real card is reached.
 */
final class CardLoop implements CardLane.Ports {
    /** The input's first byte (yw-android card_loopback CARD_TAG). */
    static final int TAG = 0xC7;
    /** The status of a wait that has no card yet (card_loopback PENDING): asked again after {@link #POLL_MS}. */
    static final int PENDING = 0xFF;
    static final long POLL_MS = 100;

    /** One call to Rust (Android: {@code Native.call}). */
    interface Call {
        byte[] call(byte[] input);
    }

    private final Call call;

    CardLoop(Call call) {
        this.call = call;
    }

    @Override
    public CardLane.Link await(int allow, CardLane.Abort abort) throws CardLane.Fault {
        while (!abort.isSet()) {
            byte[] answer = ask(IoFrame.OP_CARD_WAIT, new byte[] {(byte) allow});
            int status = answer[0] & 0xff;
            if (status == PENDING) {
                abort.pause(POLL_MS);
                continue;
            }
            if (status != IoFrame.OK) {
                throw new CardLane.Fault(status);
            }
            byte[] facts = Arrays.copyOfRange(answer, 1, answer.length);
            if (facts.length < 1) {
                throw new CardLane.Fault(IoFrame.OTHER);
            }
            return new Loop(facts);
        }
        return null;
    }

    /** One loopback input and its answer (at least the status byte). The input is zeroed. */
    private byte[] ask(int op, byte[] body) throws CardLane.Fault {
        byte[] input = new byte[2 + body.length];
        input[0] = (byte) TAG;
        input[1] = (byte) op;
        System.arraycopy(body, 0, input, 2, body.length);
        byte[] answer;
        try {
            answer = call.call(input);
        } finally {
            Arrays.fill(input, (byte) 0);
            Arrays.fill(body, (byte) 0);
        }
        if (answer == null || answer.length < 1) {
            throw new CardLane.Fault(IoFrame.OTHER);
        }
        return answer;
    }

    /** A loopback card (package-private for {@link CardLane}'s cipher routing; 2026-12-09 A6-4). */
    final class Loop implements CardLane.Link {
        private final byte[] facts;

        Loop(byte[] facts) {
            this.facts = facts;
        }

        @Override
        public int kind() {
            return facts[0] & 0xff;
        }

        @Override
        public byte[] facts() {
            return facts.clone();
        }

        @Override
        public byte[] exchange(byte[] body, CardLane.Abort abort) throws CardLane.Fault {
            int op = kind() == IoFrame.KIND_NFC ? IoFrame.OP_CARD_NFC : IoFrame.OP_CARD_USB;
            byte[] answer = ask(op, body.clone());
            try {
                int status = answer[0] & 0xff;
                if (status != IoFrame.OK) {
                    throw new CardLane.Fault(status);
                }
                return Arrays.copyOfRange(answer, 1, answer.length);
            } finally {
                Arrays.fill(answer, (byte) 0);
            }
        }

        /**
         * The management cipher of a session on this card (2026-12-09 A6-4): the frame's body to the loopback, whose
         * emulator pairs with its own toy cipher; {@code null} when it fails (the frame's other answers).
         */
        byte[] cipher(byte[] frame) {
            byte[] body = Arrays.copyOfRange(frame, IoFrame.HEADER, frame.length);
            byte[] answer;
            try {
                answer = ask(IoFrame.OP_CARD_CIPHER, body);
            } catch (CardLane.Fault failed) {
                return null;
            }
            try {
                if ((answer[0] & 0xff) != IoFrame.OK) {
                    return null;
                }
                return Arrays.copyOfRange(answer, 1, answer.length);
            } finally {
                Arrays.fill(answer, (byte) 0);
            }
        }

        @Override
        public boolean release(int flags) {
            try {
                Arrays.fill(ask(IoFrame.OP_CARD_RELEASE, new byte[] {(byte) flags}), (byte) 0);
                return true;
            } catch (CardLane.Fault failed) {
                // The card is let go all the same.
                return false;
            }
        }
    }
}
