package io.github.netcap.app;

import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

/** Host-only JDK check, no Android classes or trust-store modifications. */
public final class LocalCertificateAuthorityChecks {
    private static int checks;
    private static void check(boolean condition, String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }
    private interface Attempt { void run() throws Exception; }
    private static void rejects(Attempt attempt, String message) throws Exception {
        try { attempt.run(); } catch (IllegalArgumentException | java.security.GeneralSecurityException expected) {
            checks++; return;
        }
        throw new AssertionError("Accepted invalid input: " + message);
    }
    public static void main(String[] args) throws Exception {
        Instant now = Instant.parse("2026-11-04T00:00:00Z");
        LocalCertificateAuthority.Authority ca = LocalCertificateAuthority.create("host_test", now, Duration.ofDays(30));
        LocalCertificateAuthority.Authority other = LocalCertificateAuthority.create("host_test", now, Duration.ofDays(30));
        X509Certificate root = ca.certificate();
        root.verify(root.getPublicKey());
        root.checkValidity(Date.from(now.plusSeconds(1)));
        check(root.getBasicConstraints() == 0, "CA path length zero");
        check(root.getKeyUsage()[5] && root.getKeyUsage()[6], "CA signing usages");
        check(root.getSerialNumber().signum() > 0, "positive serial");
        check(!Arrays.equals(root.getPublicKey().getEncoded(), other.certificate().getPublicKey().getEncoded()), "fresh CA keys");
        check(!Arrays.equals(root.getEncoded(), other.certificate().getEncoded()), "fresh certificates");
        LocalCertificateAuthority.Identity dns = ca.issueServer("Example.COM", now.plusSeconds(1), Duration.ofDays(1));
        X509Certificate leaf = dns.certificate();
        leaf.verify(root.getPublicKey());
        check(leaf.getBasicConstraints() == -1, "leaf not CA");
        check(leaf.getKeyUsage()[0] && leaf.getKeyUsage()[2] && !leaf.getKeyUsage()[5], "leaf key usage");
        check(leaf.getExtendedKeyUsage().equals(Arrays.asList("1.3.6.1.5.5.7.3.1")), "serverAuth only");
        check(leaf.getSubjectAlternativeNames().iterator().next().equals(Arrays.asList(2, "example.com")), "DNS SAN");
        check(leaf.getSigAlgName().equalsIgnoreCase("SHA256withRSA"), "signature algorithm");
        check(leaf.getCriticalExtensionOIDs().containsAll(Arrays.asList("2.5.29.19", "2.5.29.15")), "critical constraints");
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(dns.privateKey()); signer.update(new byte[] {1, 2, 3});
        byte[] sig = signer.sign();
        signer.initVerify(leaf.getPublicKey()); signer.update(new byte[] {1, 2, 3});
        check(signer.verify(sig), "leaf key matches cert");
        for (String ip : new String[] {"192.0.2.1", "2001:db8::1"}) {
            X509Certificate ipCert = ca.issueServer(ip, now, Duration.ofHours(1)).certificate();
            List<?> san = ipCert.getSubjectAlternativeNames().iterator().next();
            check(san.get(0).equals(7), "IP SAN type");
            check(Arrays.equals(java.net.InetAddress.getByName(ip).getAddress(),
                    java.net.InetAddress.getByName((String) san.get(1)).getAddress()), "IP SAN bytes");
            ipCert.verify(root.getPublicKey());
        }
        for (String bad : new String[] {"", "*.example.com", "a\nCN=evil", "a,OU=evil", "https://example.com", "example.com:443", "éxample.com", "\u212a.example", "a..b", "-bad.com", "bad-.com", "1.2.3", "256.1.2.3", "01.2.3.4", "::1%lo", "[::1]", "example.com.", "."})
            rejects(() -> ca.issueServer(bad, now, Duration.ofHours(1)), bad);
        rejects(() -> ca.issueServer(null, now, Duration.ofHours(1)), "null name");
        rejects(() -> ca.issueServer("good.example", now.minusSeconds(1), Duration.ofHours(1)), "before CA");
        rejects(() -> ca.issueServer("good.example", now.plus(Duration.ofDays(30)), Duration.ofHours(1)), "expired CA");
        rejects(() -> ca.issueServer("good.example", now.plus(Duration.ofDays(29)), Duration.ofDays(2)), "after CA");
        rejects(() -> ca.issueServer("good.example", now, Duration.ofDays(8)), "long leaf");
        rejects(() -> leaf.checkValidity(Date.from(now.plus(Duration.ofDays(2)))), "expired cert");
        rejects(() -> leaf.verify(other.certificate().getPublicKey()), "wrong CA");
        for (Duration duration : new Duration[] {Duration.ZERO, Duration.ofSeconds(-1), Duration.ofNanos(1), Duration.ofDays(3651), Duration.ofSeconds(Long.MAX_VALUE)})
            rejects(() -> LocalCertificateAuthority.create("test", now, duration), "invalid validity");
        rejects(() -> LocalCertificateAuthority.create("test", Instant.MAX, Duration.ofDays(1)), "overflow time");
        rejects(() -> LocalCertificateAuthority.create("test", now.plusNanos(1), Duration.ofDays(1)), "subsecond time");
        rejects(() -> LocalCertificateAuthority.create("bad,CN=evil", now, Duration.ofDays(1)), "DN injection");
        rejects(() -> LocalCertificateAuthority.create("test", now, null), "null validity");
        byte[] keyBytes = ca.encodePrivateKey();
        LocalCertificateAuthority.Authority restored = LocalCertificateAuthority.restore(keyBytes, root.getEncoded());
        check(Arrays.equals(restored.certificate().getEncoded(), root.getEncoded()), "restored same CA");
        restored.issueServer("restored.example", now, Duration.ofHours(1)).certificate().verify(root.getPublicKey());
        checks++;
        rejects(() -> LocalCertificateAuthority.restore(other.encodePrivateKey(), root.getEncoded()), "mismatched restored key");
        rejects(() -> LocalCertificateAuthority.restore(dns.privateKey().getEncoded(), leaf.getEncoded()), "non-CA restore");
        rejects(() -> LocalCertificateAuthority.restore(new byte[] {1, 2}, root.getEncoded()), "bad PKCS8");
        rejects(() -> LocalCertificateAuthority.restore(keyBytes, new byte[] {1, 2}), "bad certificate");
        byte[] trailing = Arrays.copyOf(root.getEncoded(), root.getEncoded().length + 1);
        rejects(() -> LocalCertificateAuthority.restore(keyBytes, trailing), "trailing certificate data");
        byte[] damaged = root.getEncoded(); damaged[damaged.length - 1] ^= 1;
        rejects(() -> LocalCertificateAuthority.restore(keyBytes, damaged), "tampered signature");
        Arrays.fill(keyBytes, (byte) 0);
        System.out.println("LocalCertificateAuthorityChecks: " + checks + " checks passed (host JCA only)");
    }
}
