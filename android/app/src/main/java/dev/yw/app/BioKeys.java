package dev.yw.app;

import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Fingerprint unlock's Keystore key and prompt (spec/15 §6.1-§6.3, §3.2; 2026-12-04 A5-4).
 *
 * <p>The key yw.bio.v1: AES-256-GCM in AndroidKeyStore, a user authentication for every use
 * ({@code setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)}: a Class 3 fingerprint only, never the device PIN
 * or a weaker biometric), invalidated when a fingerprint is added or every one removed
 * ({@code setInvalidatedByBiometricEnrollment(true)}), usable only while the device is unlocked, StrongBox when the
 * device has one (else the TEE; the level goes to Rust, which refuses a software key outside a test build). It wraps
 * the 32-byte bio key Rust makes (the wallet's DEK never comes here, D23); Rust keeps the wrapped bytes in bio.ywb.
 *
 * <p>Ops (IoFrame): {@link IoFrame#OP_BIO_STATUS} and {@link IoFrame#OP_BIO_DELETE} are served on the I/O thread (no
 * person, no prompt). A prompt ({@link IoFrame#OP_BIO_SEAL}, {@link IoFrame#OP_BIO_OPEN}) is handed here by the I/O
 * thread, which returns at once: the key is made and the cipher set up on this class's own thread, the system prompt
 * is shown from the main thread, and the answer goes back with ioComplete when the person acted (correction 24: the
 * I/O thread never waits for a person). A cancel frame for the prompt's id ({@link IoFrame#OP_CANCEL}: a lock, Rust's
 * deadline) closes it; its answer is then late and Rust drops it.
 *
 * <p>A success counts only when it was a biometric ({@code AUTHENTICATION_RESULT_TYPE_BIOMETRIC}) and the cipher of
 * the CryptoObject finished; anything else is BIO_BLOCKED. The negative button, error 5 (canceled) and 10 (user
 * canceled) are BIO_BACK; a lockout (7, 9) and every other error are BIO_BLOCKED; a key that is gone or permanently
 * invalidated is KEY_MISSING and a wrapped key it does not open CRYPTO_FAILED (Rust deletes bio.ywb and the key then).
 * A key or cipher setup that fails before the prompt while the device is locked is DEVICE_LOCKED ("back" in Rust;
 * 2026-12-04 A5-4 review, {@link BioFrame#failure}); a failure after a success stays BIO_BLOCKED.
 * The frame (which holds the plain bio key of a seal) and every answer are zeroed after use. No fixed text: the
 * prompt's three texts come from Rust (spec/15 §3.3). Below API 30 nothing is offered (fail closed).
 *
 * <p>2026-12-04 A5-5 (spec/15 §6.4): fingerprint approval's key yw.confirm.v1, HMAC-SHA256 ({@code PURPOSE_SIGN}) with
 * the same rules (per-use strong-biometric authentication, invalidated by enrolment, unlocked device, StrongBox then the
 * TEE). Its status ({@link IoFrame#OP_CONFIRM_STATUS}: absent, present, invalidated, unknown), make and delete are
 * served on the I/O thread; its prompt ({@link IoFrame#OP_CONFIRM}) runs like the others with a fresh {@code Mac} as the
 * CryptoObject, made for that prompt only. A success counts only when it was a biometric, the CryptoObject's Mac is that
 * Mac and its MAC of the frame's approval digest was computed right then (the answer is level ‖ MAC; Rust uses only its
 * length); the Mac is never kept after it (spec/15 §6.4 decided (1)). It wraps nothing (no DEK, no bio key).
 */
final class BioKeys {
    static final String ALIAS = "yw.bio.v1";
    /** Fingerprint approval's key (2026-12-04 A5-5). */
    static final String CONFIRM_ALIAS = "yw.confirm.v1";
    private static final String MAC = "HmacSHA256";
    private static final String STORE = "AndroidKeyStore";
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private static final int TAG_BITS = 128;
    /** The AAD of the bio key's wrap. */
    private static final byte[] AAD = "yw.bio.v1".getBytes(StandardCharsets.US_ASCII);

    /** The key worker's thread of this class (key generation, cipher setup, the finish after a success). */
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "bio");
        thread.setDaemon(true);
        return thread;
    });

    /** The prompt that is up: its id and its cancel (one at a time; Rust sends no second one). */
    private static final Object LOCK = new Object();
    private static long current;
    private static CancellationSignal signal;

    private BioKeys() {}

    /** The status answer: [strong fingerprint: 0 none enrolled, 1 ready, 2 not usable] [key: 0, 1, 2 unknown]. */
    static DeviceKeys.Answer status(Context context) {
        byte[] out = {2, 2};
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                android.app.KeyguardManager keyguard = context.getSystemService(android.app.KeyguardManager.class);
                BiometricManager manager = context.getSystemService(BiometricManager.class);
                if (keyguard != null && keyguard.isDeviceSecure() && manager != null) {
                    out[0] = (byte) BioFrame.authState(manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG));
                }
            } catch (Throwable error) {
                out[0] = 2;
            }
            try {
                out[1] = (byte) (store().containsAlias(ALIAS) ? 1 : 0);
            } catch (Throwable error) {
                out[1] = 2;
            }
        }
        return DeviceKeys.Answer.ok(out);
    }

    /** Deletes yw.bio.v1 (already gone is fine). */
    static DeviceKeys.Answer delete() {
        try {
            KeyStore store = store();
            if (store.containsAlias(ALIAS)) {
                store.deleteEntry(ALIAS);
            }
            return store.containsAlias(ALIAS) ? DeviceKeys.Answer.of(IoFrame.KEY_FAILED) : DeviceKeys.Answer.of(IoFrame.OK);
        } catch (Throwable error) {
            return DeviceKeys.Answer.of(IoFrame.KEY_FAILED);
        }
    }

    /**
     * Fingerprint approval's key status: one byte, {@link BioFrame#confirmState} (2026-12-04 A5-5). 2026-12-04 (A5-5
     * review): a present key whose init failed while the device is locked (setUnlockedDeviceRequired) answers
     * "locked", which Rust reads as "back" for an "on" approval (before: "unknown", which blocked it and wrote
     * "unknown"); the init's Keystore operation is aborted at once ({@code Mac.reset}), never left to be pruned.
     */
    static DeviceKeys.Answer confirmStatus(Context context) {
        boolean present = false;
        boolean invalidated = false;
        boolean failed = false;
        try {
            KeyStore store = store();
            present = store.containsAlias(CONFIRM_ALIAS);
            if (present) {
                Key key = store.getKey(CONFIRM_ALIAS, null);
                if (key instanceof SecretKey) {
                    Mac mac = Mac.getInstance(MAC);
                    try {
                        // Init only (no operation: a per-use key needs a fingerprint for that); an invalidated key
                        // refuses the init.
                        mac.init(key);
                        abort(mac);
                    } catch (KeyPermanentlyInvalidatedException gone) {
                        invalidated = true;
                    }
                } else {
                    failed = true;
                }
            }
        } catch (Throwable error) {
            failed = true;
        }
        boolean locked = failed && present && deviceLocked(context);
        return DeviceKeys.Answer.ok(new byte[] {(byte) BioFrame.confirmState(present, invalidated, failed, locked)});
    }

    /** Ends the Keystore operation an init began (the status reads only whether the init worked). */
    private static void abort(Mac mac) {
        try {
            mac.reset();
        } catch (Throwable ignored) {
            // The status is known already; a leftover operation is pruned by the Keystore.
        }
    }

    /** A new yw.confirm.v1 over any old one; the answer is its level byte (2026-12-04 A5-5). */
    static DeviceKeys.Answer confirmMake() {
        if (Build.VERSION.SDK_INT < 30) {
            return DeviceKeys.Answer.of(IoFrame.KEY_FAILED);
        }
        try {
            KeyStore store = store();
            if (store.containsAlias(CONFIRM_ALIAS)) {
                store.deleteEntry(CONFIRM_ALIAS);
            }
            SecretKey key;
            try {
                key = generateConfirm(true);
            } catch (StrongBoxUnavailableException none) {
                key = generateConfirm(false);
            }
            return DeviceKeys.Answer.ok(new byte[] {(byte) levelOf(key)});
        } catch (Throwable error) {
            return DeviceKeys.Answer.of(IoFrame.KEY_FAILED);
        }
    }

    /** Deletes yw.confirm.v1 (already gone is fine; 2026-12-04 A5-5). */
    static DeviceKeys.Answer confirmDelete() {
        try {
            KeyStore store = store();
            if (store.containsAlias(CONFIRM_ALIAS)) {
                store.deleteEntry(CONFIRM_ALIAS);
            }
            return store.containsAlias(CONFIRM_ALIAS)
                    ? DeviceKeys.Answer.of(IoFrame.KEY_FAILED)
                    : DeviceKeys.Answer.of(IoFrame.OK);
        } catch (Throwable error) {
            return DeviceKeys.Answer.of(IoFrame.KEY_FAILED);
        }
    }

    /**
     * Takes a prompt frame from the I/O thread and returns at once; this class owns (and zeroes) the frame from here
     * and answers it with ioComplete later.
     */
    static void start(Context context, byte[] frame) {
        long id = IoFrame.id(frame);
        String[] texts = BioFrame.texts(frame);
        if (Build.VERSION.SDK_INT < 30 || texts == null) {
            Arrays.fill(frame, (byte) 0);
            Native.ioComplete(id, IoFrame.BIO_BLOCKED, null);
            return;
        }
        synchronized (LOCK) {
            current = id;
            signal = new CancellationSignal();
        }
        WORKER.execute(() -> prepare(context, frame, id, texts));
    }

    /** A cancel frame for id: closes its prompt if it is the one up. */
    static void cancel(long id) {
        CancellationSignal cancel = null;
        synchronized (LOCK) {
            if (current == id && signal != null) {
                cancel = signal;
                signal = null;
                current = 0;
            }
        }
        if (cancel != null) {
            cancel.cancel();
        }
    }

    private static boolean live(long id) {
        synchronized (LOCK) {
            return current == id && signal != null;
        }
    }

    private static void answer(long id, int status, byte[] body) {
        synchronized (LOCK) {
            if (current == id) {
                current = 0;
                signal = null;
            }
        }
        try {
            Native.ioComplete(id, status, body);
        } finally {
            if (body != null) {
                Arrays.fill(body, (byte) 0);
            }
        }
    }

    /** Whether the device is locked now (as DeviceKeys reads it); false when it cannot be told. */
    private static boolean deviceLocked(Context context) {
        try {
            android.app.KeyguardManager keyguard = context.getSystemService(android.app.KeyguardManager.class);
            return keyguard != null && keyguard.isDeviceLocked();
        } catch (Throwable error) {
            return false;
        }
    }

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    /** On {@link #WORKER}: the key and the cipher (or, for a confirm, the Mac), then the prompt on the main thread. */
    private static void prepare(Context context, byte[] frame, long id, String[] texts) {
        boolean seal = IoFrame.op(frame) == IoFrame.OP_BIO_SEAL;
        boolean confirm = IoFrame.op(frame) == IoFrame.OP_CONFIRM;
        Cipher cipher = null;
        Mac mac = null;
        int level = 3;
        try {
            if (!live(id)) {
                Arrays.fill(frame, (byte) 0);
                return;
            }
            if (confirm) {
                // 2026-12-04 A5-5: a fresh Mac for this prompt only (spec/15 §6.4 decided (1)).
                Key key = store().getKey(CONFIRM_ALIAS, null);
                if (!(key instanceof SecretKey)) {
                    Arrays.fill(frame, (byte) 0);
                    answer(id, IoFrame.KEY_MISSING, null);
                    return;
                }
                level = levelOf((SecretKey) key);
                mac = Mac.getInstance(MAC);
                mac.init(key);
            } else if (seal) {
                SecretKey key = make();
                level = levelOf(key);
                cipher = Cipher.getInstance(TRANSFORM);
                cipher.init(Cipher.ENCRYPT_MODE, key);
            } else {
                Key key = store().getKey(ALIAS, null);
                if (!(key instanceof SecretKey)) {
                    Arrays.fill(frame, (byte) 0);
                    answer(id, IoFrame.KEY_MISSING, null);
                    return;
                }
                cipher = Cipher.getInstance(TRANSFORM);
                cipher.init(Cipher.DECRYPT_MODE, key,
                        new GCMParameterSpec(TAG_BITS, frame, IoFrame.HEADER, IoFrame.IV_LEN));
            }
        } catch (KeyPermanentlyInvalidatedException gone) {
            Arrays.fill(frame, (byte) 0);
            answer(id, IoFrame.KEY_MISSING, null);
            return;
        } catch (Throwable error) {
            Arrays.fill(frame, (byte) 0);
            answer(id, BioFrame.failure(deviceLocked(context), seal), null);
            return;
        }
        int keyLevel = level;
        Cipher theCipher = cipher;
        Mac theMac = mac;
        Executor main = context.getMainExecutor();
        main.execute(() -> show(context, frame, id, texts, theCipher, theMac, seal, keyLevel));
    }

    /** On the main thread: the system prompt (exactly one of cipher and mac is set). */
    private static void show(Context context, byte[] frame, long id, String[] texts, Cipher cipher, Mac mac,
            boolean seal, int level) {
        CancellationSignal cancel;
        synchronized (LOCK) {
            cancel = current == id ? signal : null;
        }
        if (cancel == null) {
            Arrays.fill(frame, (byte) 0);
            return;
        }
        try {
            Executor main = context.getMainExecutor();
            BiometricPrompt prompt = new BiometricPrompt.Builder(context)
                    .setTitle(texts[0])
                    .setSubtitle(texts[1])
                    .setNegativeButton(texts[2], main, (dialog, which) -> {
                        Arrays.fill(frame, (byte) 0);
                        answer(id, IoFrame.BIO_BACK, null);
                    })
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setConfirmationRequired(true)
                    .build();
            BiometricPrompt.CryptoObject crypto = mac != null
                    ? new BiometricPrompt.CryptoObject(mac)
                    : new BiometricPrompt.CryptoObject(cipher);
            prompt.authenticate(crypto, cancel, main,
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            boolean biometric = result != null
                                    && result.getAuthenticationType() == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC
                                    && result.getCryptoObject() != null
                                    && (mac != null
                                            ? result.getCryptoObject().getMac() == mac
                                            : result.getCryptoObject().getCipher() == cipher);
                            if (!biometric) {
                                Arrays.fill(frame, (byte) 0);
                                answer(id, IoFrame.BIO_BLOCKED, null);
                                return;
                            }
                            if (mac != null) {
                                WORKER.execute(() -> finishConfirm(frame, id, mac, level));
                            } else {
                                WORKER.execute(() -> finish(frame, id, cipher, seal, level));
                            }
                        }

                        @Override
                        public void onAuthenticationError(int code, CharSequence ignored) {
                            Arrays.fill(frame, (byte) 0);
                            answer(id, BioFrame.errorStatus(code), null);
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            // One finger not recognised: the prompt stays up and counts towards a lockout.
                        }
                    });
        } catch (Throwable error) {
            Arrays.fill(frame, (byte) 0);
            answer(id, IoFrame.BIO_BLOCKED, null);
        }
    }

    /** On {@link #WORKER} after a fingerprint: the cipher's work and the answer. */
    private static void finish(byte[] frame, long id, Cipher cipher, boolean seal, int level) {
        byte[] out = null;
        int status;
        try {
            // The AAD only after the fingerprint: a per-use key's operation takes nothing before its auth token.
            cipher.updateAAD(AAD);
            if (seal) {
                byte[] sealed = cipher.doFinal(frame, IoFrame.HEADER, IoFrame.KEY_LEN);
                byte[] iv = cipher.getIV();
                if (iv == null || iv.length != IoFrame.IV_LEN || sealed.length != IoFrame.WRAPPED_LEN - IoFrame.IV_LEN) {
                    status = IoFrame.BIO_BLOCKED;
                } else {
                    out = new byte[1 + IoFrame.WRAPPED_LEN];
                    out[0] = (byte) level;
                    System.arraycopy(iv, 0, out, 1, IoFrame.IV_LEN);
                    System.arraycopy(sealed, 0, out, 1 + IoFrame.IV_LEN, sealed.length);
                    status = IoFrame.OK;
                }
                Arrays.fill(sealed, (byte) 0);
            } else {
                out = cipher.doFinal(frame, IoFrame.HEADER + IoFrame.IV_LEN, IoFrame.WRAPPED_LEN - IoFrame.IV_LEN);
                status = out.length == IoFrame.KEY_LEN ? IoFrame.OK : IoFrame.CRYPTO_FAILED;
            }
        } catch (javax.crypto.AEADBadTagException wrong) {
            status = IoFrame.CRYPTO_FAILED;
        } catch (Throwable error) {
            // A failure after a success stays blocked even on a locked device (spec/15 §6.4 decided
            // (2), A5-2 review); only the setup before the prompt is "back" then (prepare).
            status = IoFrame.BIO_BLOCKED;
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
        if (status != IoFrame.OK && out != null) {
            Arrays.fill(out, (byte) 0);
            out = null;
        }
        answer(id, status, out);
    }

    /**
     * On {@link #WORKER} after a fingerprint (2026-12-04 A5-5): the MAC of the frame's approval digest with the
     * prompt's own Mac, used once and dropped; the answer is level ‖ MAC, or BIO_BLOCKED when it was not computed (or
     * the prompt was cancelled meanwhile: a lock wins, nothing is answered then).
     */
    private static void finishConfirm(byte[] frame, long id, Mac mac, int level) {
        byte[] out = null;
        int status;
        if (!live(id)) {
            Arrays.fill(frame, (byte) 0);
            return;
        }
        try {
            mac.update(frame, IoFrame.HEADER, IoFrame.DIGEST_LEN);
            byte[] tag = mac.doFinal();
            out = BioFrame.confirmAnswer(level, tag);
            Arrays.fill(tag, (byte) 0);
            status = out != null ? IoFrame.OK : IoFrame.BIO_BLOCKED;
        } catch (Throwable error) {
            // A failure after a success is blocked (spec/15 §6.4 decided (2)).
            status = IoFrame.BIO_BLOCKED;
        } finally {
            Arrays.fill(frame, (byte) 0);
        }
        answer(id, status, out);
    }

    /** A new yw.confirm.v1 (2026-12-04 A5-5): HMAC-SHA256, the same authentication rules as yw.bio.v1. */
    private static SecretKey generateConfirm(boolean strongBox) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE);
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(CONFIRM_ALIAS, KeyProperties.PURPOSE_SIGN)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setUnlockedDeviceRequired(true)
                .setIsStrongBoxBacked(strongBox);
        generator.init(spec.build());
        return generator.generateKey();
    }

    /** A new yw.bio.v1 over any old one: StrongBox first, then the TEE. */
    private static SecretKey make() throws Exception {
        KeyStore store = store();
        if (store.containsAlias(ALIAS)) {
            store.deleteEntry(ALIAS);
        }
        try {
            return generate(true);
        } catch (StrongBoxUnavailableException none) {
            return generate(false);
        }
    }

    private static SecretKey generate(boolean strongBox) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setUnlockedDeviceRequired(true)
                .setIsStrongBoxBacked(strongBox);
        generator.init(spec.build());
        return generator.generateKey();
    }

    /** The key's level byte for Rust: 0 software, 1 TEE, 2 StrongBox, 3 unknown. */
    private static int levelOf(SecretKey key) {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), STORE);
            KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) {
                return BioFrame.levelByte(info.getSecurityLevel());
            }
            return info.isInsideSecureHardware() ? 1 : 0;
        } catch (Throwable error) {
            return 3;
        }
    }
}
