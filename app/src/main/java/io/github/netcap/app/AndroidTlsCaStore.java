package io.github.netcap.app;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.*;
import java.time.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.SecretKey;

/** Application-private CA storage. Only the public DER certificate may leave this class. */
final class AndroidTlsCaStore {
    private static final String ALIAS = "netcap.tls.ca.wrap.v1";
    private final Context context;
    private final AtomicFile file;
    private static final Object LOCK = new Object();

    AndroidTlsCaStore(Context context) {
        this.context = context.getApplicationContext();
        file = new AtomicFile(new File(this.context.getNoBackupFilesDir(), "tls-ca-v1.gcm"));
    }

    boolean exists() { synchronized (LOCK) {
        // Recover AtomicFile backups before deciding whether creating a new identity is safe.
        try (InputStream ignored = file.openRead()) { return true; }
        catch (FileNotFoundException missing) {
            return file.getBaseFile().exists() || new File(file.getBaseFile().getPath() + ".bak").exists();
        } catch (IOException unreadable) { return true; } // Never rotate an unreadable existing CA.
    } }

    LocalCertificateAuthority.Authority load() throws Exception {
        synchronized (LOCK) {
            byte[] encrypted;
            try (InputStream recovered = file.openRead(); ByteArrayOutputStream bounded = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[4096]; int n;
                while ((n = recovered.read(buffer)) != -1) {
                    if (bounded.size() + n > 65536) throw new IOException("CA storage size invalid");
                    bounded.write(buffer, 0, n);
                }
                encrypted = bounded.toByteArray();
            }
            if (encrypted.length < 32 || encrypted.length > 65536) throw new IOException("CA storage size invalid");
            DataInputStream input = new DataInputStream(new ByteArrayInputStream(encrypted));
            int version = input.readInt();
            if (version != 0x4e434131 && version != 0x4e434132) throw new IOException("CA storage version invalid");
            byte[] iv = new byte[12]; input.readFully(iv);
            byte[] ciphertext = new byte[encrypted.length - 16]; input.readFully(ciphertext);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey(false), new GCMParameterSpec(128, iv));
            cipher.updateAAD((version == 0x4e434131 ? "NetCap CA storage v1" : "NetCap CA storage v2").getBytes(StandardCharsets.US_ASCII));
            byte[] plaintext = cipher.doFinal(ciphertext);
            byte[] key = null;
            try {
                if (version == 0x4e434131) {
                    // Legacy read only: preserve installed CA identity. Old Base64 Strings cannot be wiped;
                    // all newly created stores use binary v2. Never rotate merely to upgrade encoding.
                    org.json.JSONObject legacy = new org.json.JSONObject(new String(plaintext, StandardCharsets.UTF_8));
                    key = android.util.Base64.decode(legacy.getString("privateKey"), android.util.Base64.NO_WRAP);
                    byte[] cert = android.util.Base64.decode(legacy.getString("certificate"), android.util.Base64.NO_WRAP);
                    return LocalCertificateAuthority.restore(key, cert);
                }
                DataInputStream payload = new DataInputStream(new ByteArrayInputStream(plaintext));
                int keyLength = payload.readInt();
                if (keyLength < 1 || keyLength > 16384 || keyLength > payload.available() - 4) throw new IOException("CA key length invalid");
                key = new byte[keyLength]; payload.readFully(key);
                int certLength = payload.readInt();
                if (certLength < 1 || certLength > 16384 || certLength != payload.available()) throw new IOException("CA certificate length invalid");
                byte[] cert = new byte[certLength]; payload.readFully(cert);
                return LocalCertificateAuthority.restore(key, cert);
            } finally {
                Arrays.fill(plaintext, (byte)0);
                if (key != null) Arrays.fill(key, (byte)0);
            }
        }
    }

    LocalCertificateAuthority.Authority create() throws Exception {
        synchronized (LOCK) {
            // Never overwrite a CA whose public certificate may already be installed.
            if (exists()) return load();
            LocalCertificateAuthority.Authority ca = LocalCertificateAuthority.create("device_" + java.util.UUID.randomUUID().toString().substring(0, 8), Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS), Duration.ofDays(365));
            byte[] key = ca.encodePrivateKey();
            byte[] plain = null;
            try {
                byte[] certificate = ca.certificate().getEncoded();
                plain = new byte[8 + key.length + certificate.length];
                java.nio.ByteBuffer payload = java.nio.ByteBuffer.wrap(plain);
                payload.putInt(key.length).put(key).putInt(certificate.length).put(certificate);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, wrappingKey(true));
                cipher.updateAAD("NetCap CA storage v2".getBytes(StandardCharsets.US_ASCII));
                byte[] sealed = cipher.doFinal(plain);
                FileOutputStream output = file.startWrite();
                try {
                    DataOutputStream data = new DataOutputStream(output);
                    data.writeInt(0x4e434132); data.write(cipher.getIV()); data.write(sealed); data.flush();
                    file.finishWrite(output);
                } catch (Exception e) { file.failWrite(output); throw e; }
                return ca;
            } finally {
                Arrays.fill(key, (byte)0);
                if (plain != null) Arrays.fill(plain, (byte)0);
            }
        }
    }

    byte[] publicCertificate() throws Exception { return load().certificate().getEncoded(); }

    String fingerprint() throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(publicCertificate());
        StringBuilder result = new StringBuilder();
        for (byte part : hash) { if (result.length() > 0) result.append(':'); result.append(String.format(java.util.Locale.ROOT, "%02X", part & 255)); }
        return result.toString();
    }

    private SecretKey wrappingKey(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey)store.getKey(ALIAS, null);
        if (!create) throw new GeneralSecurityException("CA wrapping key missing; do not regenerate silently");
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }
}
