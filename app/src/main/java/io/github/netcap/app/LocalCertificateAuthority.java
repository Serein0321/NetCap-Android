package io.github.netcap.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.interfaces.RSAKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Date;
import java.util.Locale;

/** In-memory JCA certificate primitive, not a trust installer or Keystore adapter.
 * CA keys leave Authority ONLY through a package-private persistence hook, whose bytes
 * MUST be encrypted in app-private storage, never logged, exported, or written externally.
 * This class does not implement Android Keystore protection. Leaf keys are returned for TLS setup.
 * Callers must independently validate upstream certificates; this is not trust-all.
 */
public final class LocalCertificateAuthority {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] SHA256_RSA = sequence(oid("1.2.840.113549.1.1.11"), der(5, new byte[0]));
    private LocalCertificateAuthority() {}

    public static final class Identity {
        private final X509Certificate certificate;
        private final PrivateKey privateKey;
        private Identity(X509Certificate certificate, PrivateKey privateKey) {
            this.certificate = certificate;
            this.privateKey = privateKey;
        }
        public X509Certificate certificate() { return certificate; }
        public PrivateKey privateKey() { return privateKey; }
    }

    public static final class Authority {
        private final KeyPair keys;
        private final X509Certificate certificate;
        private final byte[] name;
        private Authority(KeyPair keys, X509Certificate certificate, byte[] name) {
            this.keys = keys;
            this.certificate = certificate;
            this.name = name;
        }
        public X509Certificate certificate() { return certificate; }
        // Sensitive plaintext PKCS#8: app-private encrypted persistence only; caller must wipe bytes.
        byte[] encodePrivateKey() { return keys.getPrivate().getEncoded().clone(); }
        public Identity issueServer(String dnsOrIp, Instant now, Duration validity)
                throws GeneralSecurityException {
            byte[] san = subjectAlternativeName(dnsOrIp);
            Instant end = end(now, validity, 7);
            if (now.isBefore(certificate.getNotBefore().toInstant()) ||
                    end.isAfter(certificate.getNotAfter().toInstant()))
                throw new IllegalArgumentException("Leaf validity outside CA validity");
            certificate.checkValidity(Date.from(now));
            KeyPair leaf = rsa();
            byte[] extensions = sequence(
                    extension("2.5.29.19", true, sequence()),
                    extension("2.5.29.15", true, der(3, new byte[] {5, (byte) 0xa0})),
                    extension("2.5.29.37", false, sequence(oid("1.3.6.1.5.5.7.3.1"))),
                    extension("2.5.29.17", false, sequence(san)));
            // Identity comes from SAN alone, never interpolate user input into an X.500 DN.
            X509Certificate result = sign(leaf, keys.getPrivate(), name,
                    name("NetCap temporary server"), now, end, extensions);
            result.verify(certificate.getPublicKey());
            return new Identity(result, leaf.getPrivate());
        }
    }

    public static Authority create(String instanceLabel, Instant now, Duration validity)
            throws GeneralSecurityException {
        if (instanceLabel == null || !instanceLabel.matches("[A-Za-z0-9_-]{1,40}"))
            throw new IllegalArgumentException("Instance label must be 1..40 safe ASCII characters");
        Instant end = end(now, validity, 3650);
        byte[] name = name("NetCap local CA " + instanceLabel);
        KeyPair keys = rsa();
        byte[] extensions = sequence(
                extension("2.5.29.19", true, sequence(der(1, new byte[] {(byte) 0xff}), integer(BigInteger.ZERO))),
                extension("2.5.29.15", true, der(3, new byte[] {1, 6})));
        X509Certificate ca = sign(keys, keys.getPrivate(), name, name, now, end, extensions);
        ca.verify(keys.getPublic());
        return new Authority(keys, ca, name);
    }

    /** Restore only decrypted app-private bytes; no files, trust installation or key logging.
     * Expiration is checked at issuance using the caller's explicit time, not hidden wall clock.
     */
    static Authority restore(byte[] pkcs8, byte[] x509) throws GeneralSecurityException {
        if (pkcs8 == null || x509 == null || pkcs8.length < 1 || pkcs8.length > 16384 ||
                x509.length < 1 || x509.length > 16384)
            throw new IllegalArgumentException("Invalid CA encoding size");
        ByteArrayInputStream input = new ByteArrayInputStream(x509);
        X509Certificate ca = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        if (input.available() != 0 || !Arrays.equals(ca.getEncoded(), x509))
            throw new IllegalArgumentException("Expected one canonical DER certificate");
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        if (!(key instanceof RSAKey) || !(ca.getPublicKey() instanceof RSAKey) ||
                ((RSAKey) key).getModulus().bitLength() < 2048 ||
                !((RSAKey) key).getModulus().equals(((RSAKey) ca.getPublicKey()).getModulus()))
            throw new IllegalArgumentException("CA RSA key mismatch or too small");
        boolean[] usage = ca.getKeyUsage();
        if (ca.getVersion() != 3 || ca.getBasicConstraints() != 0 || usage == null ||
                usage.length <= 6 || !usage[5] || !usage[6] ||
                !ca.getSubjectX500Principal().equals(ca.getIssuerX500Principal()) ||
                !"1.2.840.113549.1.1.11".equals(ca.getSigAlgOID()) || ca.hasUnsupportedCriticalExtension())
            throw new IllegalArgumentException("Invalid local CA constraints");
        ca.verify(ca.getPublicKey());
        // Prove possession rather than trusting matching public modulus alone.
        byte[] challenge = new byte[32];
        RANDOM.nextBytes(challenge);
        Signature proof = Signature.getInstance("SHA256withRSA");
        proof.initSign(key, RANDOM);
        proof.update(challenge);
        byte[] signed = proof.sign();
        proof.initVerify(ca.getPublicKey());
        proof.update(challenge);
        if (!proof.verify(signed)) throw new GeneralSecurityException("CA key proof failed");
        return new Authority(new KeyPair(ca.getPublicKey(), key), ca, ca.getSubjectX500Principal().getEncoded());
    }

    private static Instant end(Instant now, Duration validity, int maximumDays) {
        if (now == null || validity == null || now.getNano() != 0 || validity.getNano() != 0 ||
                validity.getSeconds() < 1 || validity.getSeconds() > maximumDays * 86400L)
            throw new IllegalArgumentException("Whole-second positive bounded validity required");
        try {
            Instant end = now.plus(validity);
            // Keep DER time formatting bounded and unambiguous on all providers.
            int startYear = now.atOffset(ZoneOffset.UTC).getYear();
            int endYear = end.atOffset(ZoneOffset.UTC).getYear();
            if (startYear < 2000 || endYear > 9999)
                throw new IllegalArgumentException("Unsupported certificate time range");
            return end;
        } catch (java.time.DateTimeException | ArithmeticException e) {
            throw new IllegalArgumentException("Invalid certificate time", e);
        }
    }

    private static KeyPair rsa() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, RANDOM);
        return generator.generateKeyPair();
    }
    private static X509Certificate sign(KeyPair subject, PrivateKey signer, byte[] issuer,
            byte[] subjectName, Instant start, Instant end, byte[] extensions)
            throws GeneralSecurityException {
        BigInteger serial;
        do { serial = new BigInteger(159, RANDOM); } while (serial.signum() <= 0);
        byte[] tbs = sequence(der(0xa0, integer(BigInteger.valueOf(2))), integer(serial), SHA256_RSA,
                issuer, sequence(time(start), time(end)), subjectName, subject.getPublic().getEncoded(),
                der(0xa3, extensions));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(signer, RANDOM);
        signature.update(tbs);
        byte[] signed = sequence(tbs, SHA256_RSA, der(3, concat(new byte[] {0}, signature.sign())));
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(signed));
    }
    private static byte[] subjectAlternativeName(String input) {
        if (input == null || input.length() < 1 || input.length() > 253)
            throw new IllegalArgumentException("Missing or oversized identity");
        if (input.indexOf(':') >= 0) {
            // Only numeric IPv6 characters reach getByName; no DNS lookup or zone identifiers.
            if (!input.matches("[0-9A-Fa-f:.]+")) throw new IllegalArgumentException("Invalid IPv6");
            try {
                byte[] address = InetAddress.getByName(input).getAddress();
                if (address.length != 16) throw new IllegalArgumentException("Mapped IPv6 unsupported");
                return der(0x87, address);
            } catch (java.net.UnknownHostException e) {
                throw new IllegalArgumentException("Invalid IPv6", e);
            }
        }
        if (input.matches("[0-9.]+")) {
            String[] parts = input.split("\\.", -1);
            if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4");
            byte[] address = new byte[4];
            for (int i = 0; i < 4; i++) {
                if (!parts[i].matches("0|[1-9][0-9]{0,2}")) throw new IllegalArgumentException("Invalid IPv4");
                int value = Integer.parseInt(parts[i]);
                if (value > 255) throw new IllegalArgumentException("Invalid IPv4");
                address[i] = (byte) value;
            }
            return der(0x87, address);
        }
        if (!input.matches("[A-Za-z0-9.-]+")) throw new IllegalArgumentException("ASCII DNS name required");
        String dns = input.toLowerCase(Locale.ROOT);
        // No wildcard, trailing dot, IDN conversion, URI, DN, whitespace or shell syntax.
        for (String label : dns.split("\\.", -1))
            if (!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))
                throw new IllegalArgumentException("Invalid DNS name");
        return der(0x82, dns.getBytes(StandardCharsets.US_ASCII));
    }
    private static byte[] time(Instant instant) {
        boolean utc = instant.atOffset(ZoneOffset.UTC).getYear() < 2050;
        String pattern = utc ? "yyMMddHHmmss'Z'" : "uuuuMMddHHmmss'Z'";
        return der(utc ? 0x17 : 0x18, DateTimeFormatter.ofPattern(pattern, Locale.ROOT)
                .withZone(ZoneOffset.UTC).format(instant).getBytes(StandardCharsets.US_ASCII));
    }
    private static byte[] name(String cn) {
        return sequence(der(0x31, sequence(oid("2.5.4.3"), der(12, cn.getBytes(StandardCharsets.UTF_8)))));
    }
    private static byte[] extension(String id, boolean critical, byte[] value) {
        return critical ? sequence(oid(id), der(1, new byte[] {(byte) 0xff}), der(4, value))
                : sequence(oid(id), der(4, value));
    }
    private static byte[] integer(BigInteger n) { return der(2, n.toByteArray()); }
    private static byte[] sequence(byte[]... values) { return der(0x30, concat(values)); }
    private static byte[] oid(String value) {
        String[] parts = value.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(Integer.parseInt(parts[0]) * 40 + Integer.parseInt(parts[1]));
        for (int i = 2; i < parts.length; i++) {
            long n = Long.parseLong(parts[i]);
            byte[] buffer = new byte[10];
            int pos = buffer.length;
            buffer[--pos] = (byte) (n & 127);
            while ((n >>= 7) != 0) buffer[--pos] = (byte) ((n & 127) | 128);
            out.write(buffer, pos, buffer.length - pos);
        }
        return der(6, out.toByteArray());
    }
    private static byte[] concat(byte[]... values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] value : values) out.write(value, 0, value.length);
        return out.toByteArray();
    }
    private static byte[] der(int tag, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        if (value.length < 128) out.write(value.length);
        else {
            int bytes = 0;
            for (int n = value.length; n != 0; n >>>= 8) bytes++;
            out.write(128 | bytes);
            for (int i = bytes - 1; i >= 0; i--) out.write(value.length >>> (8 * i));
        }
        out.write(value, 0, value.length);
        return out.toByteArray();
    }
}
