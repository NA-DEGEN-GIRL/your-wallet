package dev.yw.app;

import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The platform services behind the I/O requests (spec/15 §5.2-§5.3, §3.2; 2026-11-25 A2-4b): the Keystore device
 * keys yw.device.v1, v2, ... that wrap each file's 32-byte key, and the memory facts before an Argon2 run.
 *
 * <p>A device key: AES-256-GCM in AndroidKeyStore, no user authentication, not exportable, no StrongBox (§5.2),
 * setUnlockedDeviceRequired(true) (§5.2, N25), setRandomizedEncryptionRequired(true): the Keystore makes every
 * encryption IV and neither Java nor Rust ever supplies one (P0-10); unwrapping gives the IV read from the envelope.
 * AAD = the kind's string.
 *
 * <p>Aliases (spec/15 §5.2, §18 71 D22; 2026-11-26 A3-1b, before the one alias yw.device.v1): a wrap uses the
 * newest alias ({@link IoFrame#newestFirst}), an unwrap tries every present alias newest first
 * ({@link IoFrame#tryNewestFirst}; the GCM tag tells a wrong key), and only the create request
 * ({@link IoFrame#OP_CREATE}, {@link #make}) makes a key, always under a new number ({@link IoFrame#nextNumber},
 * above the newest alias and the highest number this install ever made, which is written before the key is made
 * and, since the 2026-11-26 A3-1b review, raised to the newest alias each wrap or unwrap lists, {@link #remember})
 * and never over an existing alias. Nothing here deletes an alias. A wrap and an unwrap never make a key: no alias
 * at all is KEY_MISSING for both (the files cannot be opened, fail closed, and no new key replaces the lost one
 * silently). Rust sends the create request only when a wrap answered KEY_MISSING or KEY_FAILED and the data folder
 * holds no sealed file (yw-android sealed_files). A key that cannot be made means no wallet (§5.2). (2026-11-25 A2-4b
 * review: before, a wrap made a missing key itself.)
 *
 * <p>Errors are fixed statuses ({@link IoFrame}); no exception's class or message goes anywhere (§3.3). The plain
 * file key: the wrap reads it straight from the request frame (which the I/O thread zeroes after), and the unwrap's
 * result array is zeroed by the I/O thread right after ioComplete (§3.2). Copies inside Cipher, binder and the
 * keystore daemon are the residual of §5.2.
 */
final class DeviceKeys {
    private static final String STORE = "AndroidKeyStore";
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private static final int TAG_BITS = 128;
    /** The private preferences that keep the highest alias number this install made (no secret). */
    private static final String MARKS = "yw.marks";
    private static final String MARK = "made";

    private DeviceKeys() {}

    /** A status and, for OK, the answer body. */
    static final class Answer {
        final int status;
        final byte[] body;

        private Answer(int status, byte[] body) {
            this.status = status;
            this.body = body;
        }

        static Answer of(int status) {
            return new Answer(status, null);
        }

        static Answer ok(byte[] body) {
            return new Answer(IoFrame.OK, body);
        }
    }

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    /** The device-key numbers present, newest first. */
    private static int[] numbers(KeyStore store) throws Exception {
        return IoFrame.newestFirst(Collections.list(store.aliases()));
    }

    /**
     * Raises the highest number this install made to the newest alias the listing found ({@link IoFrame#raisedMark}),
     * best effort: no secret, a failed write changes no answer, and the mark only grows (2026-11-26 A3-1b review;
     * spec/15 §5.2). Before, only {@link #make} wrote it, so a key made before the mark existed had none.
     */
    private static void remember(Context context, int[] numbers) {
        try {
            SharedPreferences marks = context.getSharedPreferences(MARKS, Context.MODE_PRIVATE);
            int raised = IoFrame.raisedMark(numbers, marks.getInt(MARK, 0));
            if (raised != 0) {
                marks.edit().putInt(MARK, raised).commit();
            }
        } catch (Throwable error) {
            // The mark stays as it was.
        }
    }

    /**
     * The key of alias number: KEY_MISSING when the entry is gone (since the listing), KEY_FAILED when it is not a
     * secret key or reading it says it is permanently invalidated (it is never made over), OTHER for any other failure
     * to read it (a passing Keystore failure, {@link #keystoreFailure}; 2026-12-12 A7-7 review: before, KEY_FAILED),
     * else OK with the key in out[0].
     */
    private static int load(KeyStore store, int number, SecretKey[] out) {
        Key key;
        try {
            key = store.getKey(IoFrame.alias(number), null);
        } catch (Throwable error) {
            return keystoreFailure(error);
        }
        if (key == null) {
            return IoFrame.KEY_MISSING;
        }
        if (!(key instanceof SecretKey)) {
            return IoFrame.KEY_FAILED;
        }
        out[0] = (SecretKey) key;
        return IoFrame.OK;
    }

    /** Makes the AES key of a new alias; only {@link #make} calls it, after its checks. */
    private static void create(String alias) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .setUnlockedDeviceRequired(true)
                .build());
        generator.generateKey();
    }

    /**
     * A Keystore call's failure: KEY_FAILED only for a key permanently invalidated (also as a cause), else OTHER
     * ({@link IoFrame#keystoreFailure}; 2026-12-12 A7-7 review).
     */
    private static int keystoreFailure(Throwable error) {
        return IoFrame.keystoreFailure(error, KeyPermanentlyInvalidatedException.class);
    }

    private static int failure(Context context, Throwable error) {
        if (error instanceof AEADBadTagException) {
            return IoFrame.CRYPTO_FAILED;
        }
        if (keystoreFailure(error) == IoFrame.KEY_FAILED) {
            return IoFrame.KEY_FAILED;
        }
        KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
        if (keyguard != null && keyguard.isDeviceLocked()) {
            return IoFrame.DEVICE_LOCKED;
        }
        return IoFrame.OTHER;
    }

    /** Wraps the file key in frame's body for frame's kind with the newest key: GCM iv ‖ ct ‖ tag (60 bytes). */
    static Answer wrap(Context context, byte[] frame) {
        byte[] aad = IoFrame.aad(IoFrame.kind(frame));
        if (aad == null || frame.length != IoFrame.HEADER + IoFrame.KEY_LEN) {
            return Answer.of(IoFrame.BAD_REQUEST);
        }
        KeyStore store;
        int[] numbers;
        try {
            store = store();
            numbers = numbers(store);
        } catch (Throwable error) {
            // 2026-12-12 A7-7 review: a passing failure is OTHER, so no key is made over it (before, KEY_FAILED).
            return Answer.of(keystoreFailure(error));
        }
        if (numbers.length == 0) {
            return Answer.of(IoFrame.KEY_MISSING);
        }
        remember(context, numbers);
        SecretKey[] key = new SecretKey[1];
        int loaded = load(store, numbers[0], key);
        if (loaded != IoFrame.OK) {
            return Answer.of(loaded);
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORM);
            cipher.init(Cipher.ENCRYPT_MODE, key[0]);
            cipher.updateAAD(aad);
            byte[] sealed = cipher.doFinal(frame, IoFrame.HEADER, IoFrame.KEY_LEN);
            byte[] iv = cipher.getIV();
            if (iv == null || iv.length != IoFrame.IV_LEN || sealed.length != IoFrame.WRAPPED_LEN - IoFrame.IV_LEN) {
                return Answer.of(IoFrame.OTHER);
            }
            byte[] out = Arrays.copyOf(iv, IoFrame.WRAPPED_LEN);
            System.arraycopy(sealed, 0, out, IoFrame.IV_LEN, sealed.length);
            return Answer.ok(out);
        } catch (Throwable error) {
            return Answer.of(failure(context, error));
        }
    }

    /** Unwraps frame's body (GCM iv ‖ ct ‖ tag) for frame's kind with every present key in turn: the file key. */
    static Answer unwrap(Context context, byte[] frame) {
        byte[] aad = IoFrame.aad(IoFrame.kind(frame));
        if (aad == null || frame.length != IoFrame.HEADER + IoFrame.WRAPPED_LEN) {
            return Answer.of(IoFrame.BAD_REQUEST);
        }
        KeyStore store;
        int[] numbers;
        try {
            store = store();
            numbers = numbers(store);
        } catch (Throwable error) {
            // 2026-12-12 A7-7 review: opening the store or listing it may fail and pass (OTHER); before, KEY_FAILED.
            return Answer.of(lockedOr(context, keystoreFailure(error)));
        }
        remember(context, numbers);
        byte[][] plain = new byte[1][];
        int status = IoFrame.tryNewestFirst(numbers, number -> {
            SecretKey[] key = new SecretKey[1];
            int loaded = load(store, number, key);
            if (loaded != IoFrame.OK) {
                return loaded;
            }
            try {
                Cipher cipher = Cipher.getInstance(TRANSFORM);
                cipher.init(Cipher.DECRYPT_MODE, key[0], new GCMParameterSpec(TAG_BITS, frame, IoFrame.HEADER, IoFrame.IV_LEN));
                cipher.updateAAD(aad);
                byte[] out = cipher.doFinal(frame, IoFrame.HEADER + IoFrame.IV_LEN, IoFrame.WRAPPED_LEN - IoFrame.IV_LEN);
                if (out.length != IoFrame.KEY_LEN) {
                    Arrays.fill(out, (byte) 0);
                    return IoFrame.CRYPTO_FAILED;
                }
                plain[0] = out;
                return IoFrame.OK;
            } catch (Throwable error) {
                return failure(context, error);
            }
        });
        return status == IoFrame.OK ? Answer.ok(plain[0]) : Answer.of(lockedOr(context, status));
    }

    /**
     * An unwrap's KEY_MISSING or KEY_FAILED only while the phone is unlocked: while it is locked (or its state cannot be
     * read) the answer is DEVICE_LOCKED, a passing failure (2026-12-12 A7-7, spec/15 §5.2, §18 127: the key-lost screen
     * counts only a definite answer given with the phone unlocked; {@link IoFrame#definiteWhileUnlocked}).
     */
    private static int lockedOr(Context context, int status) {
        boolean locked = true;
        try {
            KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
            locked = keyguard == null || keyguard.isDeviceLocked();
        } catch (Throwable error) {
            // Unknown: treated as locked.
        }
        return IoFrame.definiteWhileUnlocked(status, locked);
    }

    /**
     * Makes a new device key (frame: a create request): the next number ({@link IoFrame#nextNumber}) is written as
     * this install's highest before the key is made, and an alias that exists is never made over. Any failure is
     * KEY_FAILED and no key is made.
     */
    static Answer make(Context context, byte[] frame) {
        if (!IoFrame.makesKey(frame)) {
            return Answer.of(IoFrame.BAD_REQUEST);
        }
        try {
            KeyStore store = store();
            SharedPreferences marks = context.getSharedPreferences(MARKS, Context.MODE_PRIVATE);
            int next = IoFrame.nextNumber(numbers(store), marks.getInt(MARK, 0));
            if (next == 0) {
                return Answer.of(IoFrame.KEY_FAILED);
            }
            String alias = IoFrame.alias(next);
            if (store.containsAlias(alias) || !marks.edit().putInt(MARK, next).commit()) {
                return Answer.of(IoFrame.KEY_FAILED);
            }
            create(alias);
            return Answer.of(IoFrame.OK);
        } catch (Throwable error) {
            return Answer.of(IoFrame.KEY_FAILED);
        }
    }

    /** The memory facts now (§5.3): ActivityManager.MemoryInfo and isLowRamDevice(). */
    static Answer memory(Context context) {
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        if (manager == null) {
            return Answer.of(IoFrame.OTHER);
        }
        ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
        manager.getMemoryInfo(info);
        return Answer.ok(IoFrame.memoryFacts(
                info.totalMem, info.availMem, info.threshold, info.lowMemory, manager.isLowRamDevice()));
    }
}
