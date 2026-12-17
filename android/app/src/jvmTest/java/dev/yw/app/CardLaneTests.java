package dev.yw.app;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * The JVM tests of the card thread's Java half (spec/15 §10, §3.2; 2026-12-08 A6-3): {@link CardLane}'s queue, cancel,
 * release and zeroing rules (§18 113 (7): a cancelled running wait ends at once and answers nothing), the loopback
 * ports {@link CardLoop}, the CCID descriptors {@link CcidDescriptor} and the reader-mode gate {@link NfcGate}. Run
 * from {@link JvmTests}. No card, no platform call.
 */
final class CardLaneTests {
    private CardLaneTests() {}

    private static void check(boolean condition, String what) {
        JvmTests.check(condition, what);
    }

    private static byte[] frame(int op, long id, byte[] body) {
        return ByteBuffer.allocate(IoFrame.HEADER + body.length)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put((byte) IoFrame.FRAME_IO)
                .put((byte) op)
                .put((byte) 0)
                .putLong(id)
                .put(body)
                .array();
    }

    /** One answer the sink got. */
    private static final class Answer {
        final long id;
        final int status;
        final byte[] body;

        Answer(long id, int status, byte[] body) {
            this.id = id;
            this.status = status;
            this.body = body == null ? null : body.clone();
        }
    }

    /** The sink: every answer, in order. */
    private static final class Answers implements CardLane.Sink {
        final LinkedBlockingQueue<Answer> got = new LinkedBlockingQueue<>();

        @Override
        public void complete(long id, int status, byte[] body) {
            got.add(new Answer(id, status, body));
        }

        Answer next() {
            try {
                Answer answer = got.poll(2, TimeUnit.SECONDS);
                check(answer != null, "an answer came");
                return answer;
            } catch (InterruptedException interrupted) {
                throw new AssertionError(interrupted);
            }
        }

        boolean none(long ms) {
            try {
                return got.poll(ms, TimeUnit.MILLISECONDS) == null;
            } catch (InterruptedException interrupted) {
                throw new AssertionError(interrupted);
            }
        }
    }

    /** A card: what it saw. */
    private static final class Card implements CardLane.Link {
        final int kind;
        final List<String> seen = java.util.Collections.synchronizedList(new ArrayList<>());
        volatile int goneAfter = Integer.MAX_VALUE;
        volatile boolean stall;
        volatile boolean failRelease;
        int frames;

        Card(int kind) {
            this.kind = kind;
        }

        @Override
        public int kind() {
            return kind;
        }

        @Override
        public byte[] facts() {
            return kind == IoFrame.KIND_NFC ? CcidDescriptor.nfcFacts(261) : new byte[] {(byte) kind, 0, 0, 0, 0, 0, 0, 0, 0};
        }

        @Override
        public byte[] exchange(byte[] body, CardLane.Abort abort) throws CardLane.Fault {
            seen.add("frame " + body.length);
            if (stall) {
                boolean[] hooked = {false};
                abort.onSet(() -> hooked[0] = true);
                abort.pause(10_000);
                seen.add(hooked[0] ? "hook ran" : "no hook");
                throw new CardLane.Fault(IoFrame.OTHER);
            }
            if (++frames > goneAfter) {
                throw new CardLane.Fault(IoFrame.CARD_GONE);
            }
            byte[] answer = Arrays.copyOf(body, body.length);
            answer[0] ^= 0x7f;
            return answer;
        }

        @Override
        public boolean release(int flags) {
            seen.add("release " + flags);
            return !failRelease;
        }
    }

    /** Ports: each wait takes the next card of the list; an empty list waits until aborted. */
    private static final class Ports implements CardLane.Ports {
        final LinkedBlockingQueue<Card> cards = new LinkedBlockingQueue<>();
        volatile int fault = -1;
        volatile Card foundOnAbort;
        volatile int waits;

        @Override
        public CardLane.Link await(int allow, CardLane.Abort abort) throws CardLane.Fault {
            waits++;
            if (fault >= 0) {
                throw new CardLane.Fault(fault);
            }
            while (!abort.isSet()) {
                Card card = cards.poll();
                if (card != null) {
                    return card;
                }
                abort.pause(20);
            }
            // A card found in the same moment as the cancel (the lane must let it go).
            return foundOnAbort;
        }
    }

    private static void waitUntil(java.util.function.BooleanSupplier done, String what) {
        long end = System.nanoTime() + 2_000_000_000L;
        while (!done.getAsBoolean()) {
            if (System.nanoTime() > end) {
                throw new AssertionError(what);
            }
            try {
                Thread.sleep(5);
            } catch (InterruptedException interrupted) {
                throw new AssertionError(interrupted);
            }
        }
    }

    /** A wait, frames, a release: the answers, the frames zeroed, the transports' ops matched to the card. */
    static void served() {
        Ports ports = new Ports();
        Answers answers = new Answers();
        CardLane lane = new CardLane(ports, answers);
        Card tag = new Card(IoFrame.KIND_NFC);
        ports.cards.add(tag);
        byte[] wait = frame(IoFrame.OP_CARD_WAIT, 1, new byte[] {IoFrame.ALLOW_NFC});
        lane.submit(1, wait);
        Answer facts = answers.next();
        check(facts.id == 1 && facts.status == IoFrame.OK && facts.body.length == 5 && facts.body[0] == 1, "facts");
        byte[] apdu = frame(IoFrame.OP_CARD_NFC, 2, new byte[] {0x00, (byte) 0xA4, 0x04, 0x00});
        lane.submit(2, apdu);
        Answer reply = answers.next();
        check(reply.status == IoFrame.OK && reply.body[0] == 0x7f, "the frame's answer");
        waitUntil(() -> apdu[IoFrame.HEADER + 1] == 0 && wait[IoFrame.HEADER] == 0, "frames zeroed");
        lane.submit(3, frame(IoFrame.OP_CARD_USB, 3, new byte[0]));
        check(answers.next().status == IoFrame.BAD_REQUEST, "a USB op on a tag");
        lane.submit(4, frame(IoFrame.OP_CARD_RELEASE, 4, new byte[] {IoFrame.RELEASE_RESET}));
        check(answers.next().status == IoFrame.OK, "released");
        check(tag.seen.contains("release 1"), "the reset release reached the card");
        lane.submit(5, frame(IoFrame.OP_CARD_NFC, 5, new byte[4]));
        check(answers.next().status == IoFrame.CARD_GONE, "no card held: gone");
        // A wait while a card is held lets the old one go with a reset.
        Card first = new Card(IoFrame.KIND_USB);
        Card second = new Card(IoFrame.KIND_USB_READER);
        ports.cards.add(first);
        ports.cards.add(second);
        lane.submit(6, frame(IoFrame.OP_CARD_WAIT, 6, new byte[] {IoFrame.ALLOW_USB}));
        check(answers.next().status == IoFrame.OK, "first");
        lane.submit(7, frame(IoFrame.OP_CARD_WAIT, 7, new byte[] {IoFrame.ALLOW_USB}));
        Answer kind = answers.next();
        check(kind.status == IoFrame.OK && kind.body[0] == IoFrame.KIND_USB_READER, "second");
        check(first.seen.contains("release " + IoFrame.RELEASE_RESET), "the forgotten card reset");
        lane.submit(8, frame(IoFrame.OP_CARD_NFC, 8, new byte[4]));
        check(answers.next().status == IoFrame.BAD_REQUEST, "an NFC op on a reader");
        ports.fault = IoFrame.CARD_DENIED;
        lane.submit(9, frame(IoFrame.OP_CARD_WAIT, 9, new byte[] {IoFrame.ALLOW_USB}));
        check(answers.next().status == IoFrame.CARD_DENIED, "a transport's fault is the answer");
        check(second.seen.contains("release " + IoFrame.RELEASE_RESET), "a new wait lets the held card go");
        // 2026-12-08 A6-3 review: a release with a failed part (a USB power-off) answers OTHER, which Rust logs; the
        // card is let go all the same.
        Card failing = new Card(IoFrame.KIND_USB);
        failing.failRelease = true;
        ports.fault = -1;
        ports.cards.add(failing);
        lane.submit(10, frame(IoFrame.OP_CARD_WAIT, 10, new byte[] {IoFrame.ALLOW_USB}));
        check(answers.next().status == IoFrame.OK, "a card to let go");
        lane.submit(11, frame(IoFrame.OP_CARD_RELEASE, 11, new byte[] {IoFrame.RELEASE_RESET}));
        check(answers.next().status == IoFrame.OTHER, "a failed release reported");
        check(failing.seen.contains("release " + IoFrame.RELEASE_RESET), "the reset was tried");
        lane.submit(12, frame(IoFrame.OP_CARD_USB, 12, new byte[0]));
        check(answers.next().status == IoFrame.CARD_GONE, "let go all the same");
    }

    /** The card leaves during a frame: gone, the card let go, and later frames gone too. */
    static void gone() {
        Ports ports = new Ports();
        Answers answers = new Answers();
        CardLane lane = new CardLane(ports, answers);
        Card tag = new Card(IoFrame.KIND_NFC);
        tag.goneAfter = 1;
        ports.cards.add(tag);
        lane.submit(1, frame(IoFrame.OP_CARD_WAIT, 1, new byte[] {IoFrame.ALLOW_NFC}));
        answers.next();
        lane.submit(2, frame(IoFrame.OP_CARD_NFC, 2, new byte[4]));
        check(answers.next().status == IoFrame.OK, "first frame");
        lane.submit(3, frame(IoFrame.OP_CARD_NFC, 3, new byte[4]));
        check(answers.next().status == IoFrame.CARD_GONE, "the card left");
        check(tag.seen.contains("release 0"), "the gone card let go");
        lane.submit(4, frame(IoFrame.OP_CARD_NFC, 4, new byte[4]));
        check(answers.next().status == IoFrame.CARD_GONE, "still gone");
        check(tag.seen.stream().filter(line -> line.startsWith("frame")).count() == 2, "no third frame reached it");
    }

    /**
     * §18 113 (7): a cancel of the running wait ends it at once with no answer, and the lane serves the next request; a
     * card the wait found in the same moment is let go (no reset); a cancel of a queued request drops it; a cancel of an
     * answered wait lets its card go; a cancel of a running frame runs its abort hook and answers nothing.
     */
    static void cancelled() {
        Ports ports = new Ports();
        Answers answers = new Answers();
        CardLane lane = new CardLane(ports, answers);
        Card late = new Card(IoFrame.KIND_NFC);
        ports.foundOnAbort = late;
        lane.submit(1, frame(IoFrame.OP_CARD_WAIT, 1, new byte[] {IoFrame.ALLOW_NFC | IoFrame.ALLOW_USB}));
        waitUntil(() -> ports.waits == 1, "the wait runs");
        byte[] queued = frame(IoFrame.OP_CARD_RELEASE, 2, new byte[] {0});
        lane.submit(2, queued);
        lane.cancel(2);
        check(queued[IoFrame.HEADER - 1] == 0 && queued[0] == 0, "a cancelled queued frame is zeroed");
        long started = System.nanoTime();
        lane.cancel(1);
        lane.submit(3, frame(IoFrame.OP_CARD_RELEASE, 3, new byte[] {0}));
        Answer next = answers.next();
        check(next.id == 3 && next.status == IoFrame.OK, "the next request is served, the cancelled ones never");
        check(System.nanoTime() - started < 1_000_000_000L, "the cancelled wait ended at once");
        check(late.seen.contains("release 0"), "the card found with the cancel is let go, no reset");
        check(answers.none(100), "no answer for the cancelled wait or the dropped frame");
        ports.foundOnAbort = null;
        // An answered wait cancelled afterwards (Rust dropped the answer): the card is let go.
        Card tag = new Card(IoFrame.KIND_NFC);
        ports.cards.add(tag);
        lane.submit(4, frame(IoFrame.OP_CARD_WAIT, 4, new byte[] {IoFrame.ALLOW_NFC}));
        check(answers.next().status == IoFrame.OK, "answered");
        lane.cancel(4);
        waitUntil(() -> tag.seen.contains("release 0"), "the answered wait's card let go");
        lane.submit(5, frame(IoFrame.OP_CARD_NFC, 5, new byte[4]));
        check(answers.next().status == IoFrame.CARD_GONE, "no card held after that");
        // A running frame cancelled: its hook runs, no answer.
        Card stalled = new Card(IoFrame.KIND_NFC);
        stalled.stall = true;
        ports.cards.add(stalled);
        lane.submit(6, frame(IoFrame.OP_CARD_WAIT, 6, new byte[] {IoFrame.ALLOW_NFC}));
        answers.next();
        lane.submit(7, frame(IoFrame.OP_CARD_NFC, 7, new byte[4]));
        waitUntil(() -> stalled.seen.contains("frame 4"), "the frame runs");
        lane.cancel(7);
        waitUntil(() -> stalled.seen.contains("hook ran"), "the abort hook ran");
        check(answers.none(150), "no answer for the cancelled frame");
        // A cancel for an id no one knows does nothing.
        lane.cancel(99);
        check(answers.none(50), "nothing");
        cancelAfterTake(false);
        cancelAfterTake(true);
    }

    private static void cancelAfterTake(boolean usb) {
        Ports ports = new Ports();
        Answers answers = new Answers();
        Card card = new Card(IoFrame.KIND_USB);
        java.util.concurrent.CountDownLatch taken = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch resume = new java.util.concurrent.CountDownLatch(1);
        CardLane lane = new CardLane(ports, answers, id -> {
            if (id == 2) {
                taken.countDown();
                try {
                    resume.await();
                } catch (InterruptedException interrupted) {
                    throw new AssertionError(interrupted);
                }
            }
        });
        if (usb) {
            ports.cards.add(card);
            lane.submit(1, frame(IoFrame.OP_CARD_WAIT, 1, new byte[] {IoFrame.ALLOW_USB}));
            check(answers.next().status == IoFrame.OK, "USB card held");
        }
        lane.submit(2, usb ? frame(IoFrame.OP_CARD_USB, 2, new byte[4])
                : frame(IoFrame.OP_CARD_WAIT, 2, new byte[] {IoFrame.ALLOW_USB}));
        try {
            check(taken.await(10, TimeUnit.SECONDS), "dequeued before serve");
            lane.cancel(2);
        } catch (InterruptedException interrupted) {
            throw new AssertionError(interrupted);
        } finally {
            resume.countDown();
        }
        lane.submit(3, frame(IoFrame.OP_CARD_RELEASE, 3, new byte[] {0}));
        check(answers.next().id == 3, "cancelled after dequeue, no answer or stranded wait");
        check(!card.seen.contains("frame 4"), "no cancelled USB write");
    }

    /** A full queue answers busy. */
    static void busy() {
        Ports ports = new Ports();
        Answers answers = new Answers();
        CardLane lane = new CardLane(ports, answers);
        lane.submit(1, frame(IoFrame.OP_CARD_WAIT, 1, new byte[] {IoFrame.ALLOW_USB}));
        waitUntil(() -> ports.waits == 1, "the wait runs");
        for (long id = 2; id < 2 + CardLane.QUEUE_MAX; id++) {
            lane.submit(id, frame(IoFrame.OP_CARD_RELEASE, id, new byte[] {0}));
        }
        byte[] over = frame(IoFrame.OP_CARD_RELEASE, 50, new byte[] {0});
        lane.submit(50, over);
        Answer answer = answers.next();
        check(answer.id == 50 && answer.status == IoFrame.CARD_BUSY, "busy");
        check(over[0] == 0, "zeroed");
        lane.cancel(1);
        for (int at = 0; at < CardLane.QUEUE_MAX; at++) {
            check(answers.next().status == IoFrame.OK, "the queued ones");
        }
    }

    /** The loopback ports over a stand-in of Rust's loopback (card_loopback): wait, frames, statuses, the cancel. */
    static void loop() {
        List<byte[]> inputs = new ArrayList<>();
        int[] pending = {2};
        CardLoop.Call rust = input -> {
            inputs.add(input.clone());
            check((input[0] & 0xff) == CardLoop.TAG, "tagged");
            switch (input[1]) {
                case IoFrame.OP_CARD_WAIT:
                    if (pending[0]-- > 0) {
                        return new byte[] {(byte) CardLoop.PENDING};
                    }
                    return new byte[] {0, (byte) IoFrame.KIND_USB, 1, 1, 0, 0, 2, 0, 0, 0};
                case IoFrame.OP_CARD_USB:
                    return input.length > 3 ? new byte[] {0, 9, 9} : new byte[] {(byte) IoFrame.CARD_GONE};
                case IoFrame.OP_CARD_RELEASE:
                    return new byte[] {0};
                default:
                    return null;
            }
        };
        CardLoop loop = new CardLoop(rust);
        CardLane.Abort abort = new CardLane.Abort();
        try {
            CardLane.Link link = loop.await(IoFrame.ALLOW_USB | IoFrame.ALLOW_LOOPBACK, abort);
            check(link != null && link.kind() == IoFrame.KIND_USB && link.facts().length == 9, "facts after two polls");
            check(inputs.size() == 3, "asked three times");
            check(Arrays.equals(link.exchange(new byte[] {0x6f, 1}, abort), new byte[] {9, 9}), "a bulk message");
            try {
                link.exchange(new byte[0], abort);
                check(false, "gone");
            } catch (CardLane.Fault fault) {
                check(fault.status == IoFrame.CARD_GONE, "gone status");
            }
            link.release(IoFrame.RELEASE_RESET);
            byte[] last = inputs.get(inputs.size() - 1);
            check(last[1] == IoFrame.OP_CARD_RELEASE && last[2] == IoFrame.RELEASE_RESET, "the flags reach Rust");
        } catch (CardLane.Fault fault) {
            throw new AssertionError(fault);
        }
        // A wait with no card ends with the abort; a refusing status is the fault; a null answer is OTHER.
        CardLoop never = new CardLoop(input -> new byte[] {(byte) CardLoop.PENDING});
        CardLane.Abort stop = new CardLane.Abort();
        new Thread(() -> {
            try {
                Thread.sleep(150);
            } catch (InterruptedException ignored) {
                // The test ends either way.
            }
            stop.set();
        }).start();
        try {
            check(never.await(IoFrame.ALLOW_NFC | IoFrame.ALLOW_LOOPBACK, stop) == null, "aborted wait");
        } catch (CardLane.Fault fault) {
            throw new AssertionError(fault);
        }
        for (byte[] answer : new byte[][] {{(byte) IoFrame.CARD_DENIED}, null}) {
            try {
                new CardLoop(input -> answer).await(IoFrame.ALLOW_USB | IoFrame.ALLOW_LOOPBACK, new CardLane.Abort());
                check(false, "a fault");
            } catch (CardLane.Fault fault) {
                check(fault.status == (answer == null ? IoFrame.OTHER : IoFrame.CARD_DENIED), "the status");
            }
        }
    }

    private static byte[] descriptors(int interfaceClass, boolean ccid, int vendorPad) {
        ByteBuffer out = ByteBuffer.allocate(200).order(ByteOrder.LITTLE_ENDIAN);
        out.put(new byte[] {18, 1, 0, 2, 0, 0, 0, 64, 0x50, 0x10, 0x07, 0x04, 0, 0, 1, 2, 3, 1});
        out.put(new byte[] {9, 2, 93, 0, 3, 1, 0, (byte) 0x80, 15});
        // A HID interface first, then the CCID one.
        out.put(new byte[] {9, 4, 0, 0, 1, 3, 1, 1, 0});
        out.put(new byte[] {9, 4, 2, 0, 2, (byte) interfaceClass, 0, 0, 0});
        if (ccid) {
            byte[] desc = new byte[0x36];
            desc[0] = 0x36;
            desc[1] = 0x21;
            ByteBuffer.wrap(desc).order(ByteOrder.LITTLE_ENDIAN).putInt(40, 0x000400BA).putInt(44, 3072 + vendorPad);
            out.put(desc);
        }
        out.put(new byte[] {7, 5, 0x02, 2, 64, 0, 0});
        out.put(new byte[] {7, 5, (byte) 0x82, 2, 64, 0, 0});
        return Arrays.copyOf(out.array(), out.position());
    }

    /** The CCID descriptor walk and the kinds. */
    static void descriptorsFound() {
        CcidDescriptor found = CcidDescriptor.find(descriptors(0x0B, true, 0));
        check(found != null && found.iface == 2 && found.maxMessage == 3072 && found.features == 0x000400BA, "found");
        byte[] facts = found.facts(IoFrame.KIND_USB);
        check(Arrays.equals(facts, new byte[] {2, 0, 12, 0, 0, (byte) 0xBA, 0, 4, 0}), "facts layout");
        check(CcidDescriptor.find(descriptors(0x03, true, 0)) == null, "a class descriptor under another class");
        check(CcidDescriptor.find(descriptors(0x0B, false, 0)) == null, "no class descriptor");
        byte[] raw = descriptors(0x0B, true, 0);
        check(CcidDescriptor.find(Arrays.copyOf(raw, raw.length - 3)) == null, "cut short");
        byte[] zero = raw.clone();
        zero[18] = 0;
        check(CcidDescriptor.find(zero) == null, "a zero length");
        check(CcidDescriptor.find(new byte[0]) == null && CcidDescriptor.find(null) == null, "nothing");
        check(CcidDescriptor.kind(0x1050) == IoFrame.KIND_USB, "Yubico is a contact link");
        check(CcidDescriptor.kind(0x076B) == IoFrame.KIND_USB_READER && CcidDescriptor.kind(0) == IoFrame.KIND_USB_READER,
                "any other reader is not");
        check(Arrays.equals(CcidDescriptor.nfcFacts(261), new byte[] {1, 5, 1, 0, 0}), "nfc facts");
    }

    /** Reader mode only in front and during a card step; tags only during a wait. */
    static void gate() {
        NfcGate<String> gate = new NfcGate<>();
        check(!gate.wanted(0) && !gate.takesTag(), "off at first");
        gate.waiting(true);
        check(!gate.wanted(0) && !gate.takesTag(), "a wait in the background: off");
        gate.front(true);
        check(gate.wanted(0) && gate.takesTag(), "a wait in front: on");
        gate.held(true, 10);
        check(gate.wanted(10) && !gate.takesTag(), "a tag held: no second tag");
        gate.waiting(false);
        gate.held(false, 100);
        check(gate.wanted(100 + NfcGate.LINGER_MS - 1) && !gate.takesTag(), "lingers, takes nothing");
        check(!gate.wanted(100 + NfcGate.LINGER_MS), "then off");
        gate.waiting(true);
        gate.front(false);
        check(!gate.wanted(200) && !gate.takesTag(), "background: off");
        gate.waiting(false);
        gate.waiting(false);
        gate.front(true);
        check(!gate.wanted(100_000) && !gate.takesTag(), "no card step: off");
        // 2026-12-08 A6-3 review: the found tag is kept and taken under the gate's lock.
        check(!gate.offer("idle") && gate.take() == null, "no wait: a tag is not kept");
        gate.waiting(true);
        check(gate.offer("first") && "first".equals(gate.take()), "a wait takes its tag");
        check(!gate.offer("second") && gate.take() == null, "a held tag: no second one");
        gate.held(false, 200_000);
        check(gate.offer("late"), "kept for the running wait");
        gate.waiting(false);
        gate.waiting(true);
        check(gate.take() == null, "a tag found as the wait ends is not taken by the next wait");
        check(gate.offer("before pause"), "kept");
        gate.front(false);
        gate.front(true);
        check(gate.take() == null, "a tag found before a pause is not taken after it");
        check(gate.offer("paused"), "kept");
        gate.front(false);
        check(!gate.offer("background") && gate.take() == null, "nothing kept or taken in the background");
        gate.waiting(false);
        // Pause, resume, no wait: off (after the linger), and no tag.
        gate.front(true);
        check(!gate.wanted(300_000) && !gate.offer("resumed") && gate.take() == null, "resumed with no wait: off");
    }

    /**
     * 2026-12-09 android-a6 phase review (spec/15 §10 'A6 단계 검토의 몫'): a card wait asked from the in-app browser
     * has a wallet Activity in front. The {@code card_wait} frame is read as Rust writes it; the main screen is raised
     * once, when only {@code :browser} is in front (the closing W11 stopped), never while a main-process Activity is
     * started (the main screen's own sends, W11 over the main screen); the tab comes back at the wait's end only after
     * this wait raised the main screen and while no secret or approval window is live, starting or pending.
     */
    static void raise() {
        Object on = UiWire.frame(utf8x02("{\"t\":\"card_wait\",\"on\":true}"));
        Object off = UiWire.frame(utf8x02("{\"t\":\"card_wait\",\"on\":false}"));
        check("card_wait".equals(Json.string(on, "t")) && Boolean.TRUE.equals(Json.bool(on, "on")), "on read");
        check(Boolean.FALSE.equals(Json.bool(off, "on")), "off read");
        // From the tab: W11 still started when the frame comes, then it stops.
        check(CardRaise.blocksKey(true, true, false), "external keyboard Enter and OTP keys");
        check(!CardRaise.blocksKey(false, true, false), "phone volume and system keys share SOURCE_KEYBOARD");
        check(!CardRaise.blocksKey(true, false, false), "external non-keyboard device");
        check(!CardRaise.blocksKey(true, true, true), "Back still works");
        CardRaise raise = new CardRaise();
        check(raise.wait(true, false, false, false) == CardRaise.NONE, "W11 still started: not yet");
        check(raise.waiting(), "hardware keys ignored before raising the main screen");
        check(raise.placed(true, false) == CardRaise.RAISE, "only :browser in front: the main screen comes up");
        check(raise.placed(true, false) == CardRaise.NONE, "once per wait");
        check(raise.placed(false, false) == CardRaise.NONE, "the main screen in front");
        check(raise.wait(true, false, false, false) == CardRaise.NONE, "a resync's repeat raises nothing");
        check(raise.wait(false, false, false, false) == CardRaise.RETURN, "the end brings the tab back");
        check(!raise.waiting(), "accept hardware keys again after the wait");
        check(raise.placed(true, false) == CardRaise.NONE, "no wait: nothing raised");
        // The tab already in front when the frame comes (W11 stopped first).
        check(raise.wait(true, true, false, false) == CardRaise.RAISE, "raised at once");
        check(raise.wait(false, false, true, false) == CardRaise.NONE, "a reopened W11: the tab does not cover it");
        check(raise.wait(true, false, false, false) == CardRaise.NONE, "W11 over the main screen: nothing to raise");
        check(raise.wait(false, false, false, false) == CardRaise.NONE, "not raised by this wait: no return");
        // From the main screen (an app send, WalletConnect): never raised, never returned.
        CardRaise main = new CardRaise();
        check(main.wait(true, false, false, false) == CardRaise.NONE, "main screen started");
        check(main.placed(false, false) == CardRaise.NONE, "still the main screen");
        check(main.wait(false, false, false, false) == CardRaise.NONE, "no tab to bring back");
        // A wait in the background (nothing started) raises nothing.
        // 2026-12-17 (Fold field report): never over the system's USB permission window.
        CardRaise asked = new CardRaise();
        check(asked.wait(true, false, false, false) == CardRaise.NONE, "W11 still started");
        check(asked.placed(true, true) == CardRaise.NONE, "the permission window is open: nothing raised over it");
        check(asked.placed(true, false) == CardRaise.RAISE, "a raise held back is not spent");
        check(asked.wait(false, false, false, false) == CardRaise.RETURN, "and its end brings the tab back");
        CardRaise first = new CardRaise();
        check(first.wait(true, true, false, true) == CardRaise.NONE, "the first frame while it is open: nothing");

        CardRaise away = new CardRaise();
        check(away.wait(true, false, false, false) == CardRaise.NONE && away.placed(false, false) == CardRaise.NONE, "background");
        // SecretWindows.busy: live, starting or pending.
        SecretWindows<FakeWin> windows = new SecretWindows<>();
        check(!windows.busy(), "none");
        check(!windows.launch(7, false) && windows.busy(), "pending");
        check(windows.takePending() == 7 && !windows.busy(), "taken");
        check(windows.launch(7, true) && windows.busy(), "starting");
        FakeWin win = new FakeWin(7);
        windows.created(win);
        check(windows.busy(), "live");
        windows.destroyed(win);
        check(!windows.busy(), "gone");
    }

    private static byte[] utf8x02(String json) {
        byte[] body = json.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] bytes = new byte[body.length + 1];
        bytes[0] = (byte) UiWire.FRAME_UI;
        System.arraycopy(body, 0, bytes, 1, body.length);
        return bytes;
    }

    private static final class FakeWin implements SecretWindows.Win {
        private final long serial;

        FakeWin(long serial) {
            this.serial = serial;
        }

        @Override
        public long serial() {
            return serial;
        }

        @Override
        public int win() {
            return 1;
        }

        @Override
        public void closeFromRust() {}
    }
}