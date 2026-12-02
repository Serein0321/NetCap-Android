package io.github.netcap.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Pure host checks. Never executes exported installers or changes a trust store.
 * Optional args: output directory; public DER fixture; expected subject_hash_old; SHA256 hex.
 */
public final class CaTrustModuleChecks {
    private static int checks;
    private interface Attempt { void run() throws Exception; }
    private static void check(boolean ok, String why) {
        checks++; if (!ok) throw new AssertionError(why);
    }
    private static void rejects(Attempt work, String why) throws Exception {
        try { work.run(); } catch (IllegalArgumentException | java.security.GeneralSecurityException expected) { checks++; return; }
        throw new AssertionError("Accepted invalid input: " + why);
    }
    private static byte[] join(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length); return out;
    }
    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }
    private static String text(byte[] bytes) { return new String(bytes, StandardCharsets.UTF_8); }
    private static Properties props(byte[] bytes) throws Exception {
        Properties result = new Properties();
        result.load(new ByteArrayInputStream(bytes)); return result;
    }
    private static Map<String, byte[]> unzip(byte[] bytes) throws Exception {
        check(bytes.length <= CaTrustModule.MAX_ZIP_BYTES, "bounded ZIP");
        Map<String, byte[]> out = new LinkedHashMap<String, byte[]>();
        int total = 0;
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(bytes))) {
            ZipEntry e;
            while ((e = zip.getNextEntry()) != null) {
                check(!e.isDirectory() && !e.getName().startsWith("/") && !e.getName().contains("..") &&
                        !e.getName().contains("\\") && !out.containsKey(e.getName()), "safe unique file paths");
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                byte[] buffer = new byte[1024]; int n;
                while ((n = zip.read(buffer)) != -1) {
                    b.write(buffer, 0, n); total += n;
                    check(total <= CaTrustModule.MAX_ZIP_BYTES, "bounded decompressed content");
                }
                out.put(e.getName(), b.toByteArray());
            }
        }
        return out;
    }
    private static void checkZip(byte[] der, byte[] zip) throws Exception {
        Map<String, byte[]> entries = unzip(zip);
        check(entries.keySet().equals(new java.util.LinkedHashSet<String>(Arrays.asList(
                "module.prop", "ca.pem", "manifest.prop", "skip_mount", "verify.sh",
                "customize.sh", "post-fs-data.sh", "META-INF/com/google/android/update-binary",
                "META-INF/com/google/android/updater-script", "README.txt"))), "exact public-only allowlist");
        String fp = hex(MessageDigest.getInstance("SHA-256").digest(der));
        String id = "netcap_ca_" + fp;
        Properties manifest = props(entries.get("manifest.prop"));
        check(manifest.getProperty("sha256").equals(fp), "DER SHA256 manifest");
        check(manifest.getProperty("pemSha256").equals(hex(MessageDigest.getInstance("SHA-256").digest(entries.get("ca.pem")))), "PEM SHA256 manifest");
        check(manifest.getProperty("moduleId").equals(id), "manifest full identity");
        check(props(entries.get("module.prop")).getProperty("id").equals(id), "module identity");
        check(manifest.getProperty("trustStatus").equals("UNVERIFIED"), "never export trust success");
        check(manifest.getProperty("android14Plus").equals("unsupported"), "Android14Plus explicit rejection");
        String pem = text(entries.get("ca.pem"));
        check(pem.startsWith("-----BEGIN CERTIFICATE-----\n") && pem.endsWith("-----END CERTIFICATE-----\n"), "one public PEM");
        byte[] decoded = Base64.getMimeDecoder().decode(pem.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", ""));
        check(Arrays.equals(decoded, der), "PEM exactly input DER");
        X509Certificate ca = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(entries.get("ca.pem")));
        check(Arrays.equals(ca.getEncoded(), der), "independent ZIP certificate parse");
        check(manifest.getProperty("subjectHashOld").equals(CaTrustModule.subjectHashOld(der)), "filename hash matches CA");
        check(entries.get("skip_mount").length == 0, "overlay disabled in exported package");
        String verify = text(entries.get("verify.sh"));
        String install = text(entries.get("customize.sh"));
        String boot = text(entries.get("post-fs-data.sh"));
        check(verify.contains("NC_DER_SHA='" + fp + "'") && verify.contains("NC_ID='" + id + "'"), "fixed non-sourced manifest expectations");
        check(verify.contains("= 33 ]") && verify.contains("= 27000 ]") && verify.contains("KSU_VER_CODE") &&
                verify.contains("APATCH_VER_CODE") && verify.contains("[ ! -e /apex/com.android.conscrypt/cacerts ]"), "strict backend/API/APEX gate");
        check(install.indexOf("nc_environment") < install.indexOf("touch \"$MODPATH/skip_mount\""), "install rejects unknown backend before staging");
        check(install.contains("${BOOTMODE-}") && install.contains("abort 'UNSUPPORTED"), "manager installation only");
        check(verify.contains("$NC_HASH\".*") && verify.contains("nc_collision()"), "entire collision family rejected");
        check(boot.contains("nc_collision \"$MODDIR\" || fail SUBJECT_HASH_COLLISION") &&
                boot.indexOf("nc_collision") < boot.indexOf("cp \""), "collision before single copy");
        check(boot.contains("cp \"$MODDIR/ca.pem\" \"$DEST\" || fail COPY") &&
                boot.contains("$NC_PEM_SHA"), "single exact copy plus integrity check");
        check(boot.endsWith("rm -f \"$MODDIR/skip_mount\" || fail ENABLE_OVERLAY\n"), "enable only final checked step");
        check(boot.contains("OVERLAY_PREPARED_NOT_TRUST_VERIFIED") && install.contains("STAGED_UNVERIFIED_REBOOT_REQUIRED"), "accurate non-success statuses");
        check(verify.contains("! -L") && verify.contains("modules_update/") && verify.contains("nc_tree()"), "strict path and symlink checks");
        String bootstrap = text(entries.get("META-INF/com/google/android/update-binary"));
        check(text(entries.get("META-INF/com/google/android/updater-script")).equals("#MAGISK\n"), "pinned manager ZIP marker");
        check(bootstrap.contains(". /data/adb/magisk/util_functions.sh") && bootstrap.contains("install_module\n") &&
                bootstrap.contains("!= recovery") && bootstrap.contains("= 27000 ]"), "original pinned framework bootstrap");
        check(verify.contains("now=$(date +%s)") && verify.contains("nc_boot_users()") &&
                boot.contains("nc_boot_users || fail UNSUPPORTED_USER_SCOPE"), "boot expiry and user scope checked");
        check(boot.indexOf("touch \"$MODDIR/skip_mount\"") < boot.indexOf(". \"$MODDIR/verify.sh\""), "verifier failure cannot enable overlay");
        for (String file : new String[] {"verify.sh", "customize.sh", "post-fs-data.sh", "META-INF/com/google/android/update-binary"}) {
            String script = text(entries.get(file));
            check(script.startsWith("#!/system/bin/sh\n") && script.indexOf('\r') < 0, "LF scripts");
            for (String forbidden : new String[] {"setenforce", "iptables", "ip6tables", "nft ", "nsenter", "mount -",
                    "umount", "cacerts-added", "/data/misc/user", "rm -rf", "eval ", "curl ", "wget ", "while ", "sleep "})
                check(!script.contains(forbidden), file + " disallows " + forbidden);
            check(!script.contains(".replace'") && !script.contains("touch \"$1/system"), "no whole-bundle replace writes");
        }
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            String value = text(e.getValue());
            check(!value.contains("BEGIN PRIVATE KEY") && !value.contains("BEGIN RSA PRIVATE KEY"), "never private key");
            check(!e.getKey().startsWith("system/") && !e.getKey().endsWith(".der"), "only one CA object, no pre-enabled bundle");
        }
        String readme = text(entries.get("README.txt"));
        check(readme.contains("Android16/API36: REJECTED") && readme.contains("negative test") &&
                readme.contains("No physical device has been verified"), "device trust boundary documented");
    }

    public static void main(String[] args) throws Exception {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        LocalCertificateAuthority.Authority authority = LocalCertificateAuthority.create("module_host", now.minusSeconds(60), Duration.ofDays(30));
        byte[] der = authority.certificate().getEncoded();
        byte[] original = der.clone();
        byte[] zip = CaTrustModule.buildLegacyApi33(der);
        check(Arrays.equals(der, original), "input unmodified");
        check(Arrays.equals(zip, CaTrustModule.buildLegacyApi33(der)), "deterministic same CA export");
        checkZip(der, zip);
        String fp = CaTrustModule.fingerprint(der);
        check(fp.matches("[0-9A-F]{2}(:[0-9A-F]{2}){31}"), "display SHA256 format");
        check(CaTrustModule.moduleId(fp).equals(CaTrustModule.moduleId(fp.replace(":", "").toLowerCase(java.util.Locale.ROOT))), "fingerprint normalization");
        byte[] second = LocalCertificateAuthority.create("module_other", now.minusSeconds(60), Duration.ofDays(30)).certificate().getEncoded();
        check(!CaTrustModule.moduleId(fp).equals(CaTrustModule.moduleId(CaTrustModule.fingerprint(second))), "CA rotation distinct module identity");
        rejects(() -> CaTrustModule.buildLegacyApi33(null), "null");
        rejects(() -> CaTrustModule.buildLegacyApi33(new byte[0]), "empty");
        rejects(() -> CaTrustModule.buildLegacyApi33(new byte[16385]), "oversized");
        rejects(() -> CaTrustModule.buildLegacyApi33(authority.encodePrivateKey()), "PKCS8 private key");
        rejects(() -> CaTrustModule.buildLegacyApi33(text(unzip(zip).get("ca.pem")).getBytes(StandardCharsets.US_ASCII)), "PEM");
        rejects(() -> CaTrustModule.buildLegacyApi33(join(der, new byte[] {0})), "trailing byte");
        rejects(() -> CaTrustModule.buildLegacyApi33(join(der, new byte[] {' ', '\n'})), "trailing whitespace");
        rejects(() -> CaTrustModule.buildLegacyApi33(join(der, second)), "multiple certificates");
        rejects(() -> CaTrustModule.buildLegacyApi33(Arrays.copyOf(der, der.length - 1)), "truncated DER");
        byte[] indefinite = der.clone(); indefinite[1] = (byte) 0x80;
        rejects(() -> CaTrustModule.buildLegacyApi33(indefinite), "BER indefinite outer length");
        byte[] nonminimal = new byte[der.length + 1];
        nonminimal[0] = 0x30; nonminimal[1] = (byte) 0x83; nonminimal[2] = 0;
        System.arraycopy(der, 2, nonminimal, 3, der.length - 2);
        rejects(() -> CaTrustModule.buildLegacyApi33(nonminimal), "nonminimal DER outer length");
        rejects(() -> CaTrustModule.fingerprint(join(der, new byte[] {0})), "fingerprint strict parsing");
        byte[] tampered = der.clone(); tampered[tampered.length - 1] ^= 1;
        rejects(() -> CaTrustModule.buildLegacyApi33(tampered), "wrong self signature");
        rejects(() -> CaTrustModule.buildLegacyApi33(authority.issueServer("example.test", now, Duration.ofDays(1)).certificate().getEncoded()), "leaf certificate");
        rejects(() -> CaTrustModule.buildLegacyApi33(LocalCertificateAuthority.create("expired", now.minus(Duration.ofDays(3)), Duration.ofDays(1)).certificate().getEncoded()), "expired CA");
        rejects(() -> CaTrustModule.buildLegacyApi33(LocalCertificateAuthority.create("future", now.plus(Duration.ofDays(1)), Duration.ofDays(1)).certificate().getEncoded()), "not yet valid CA");
        for (String invalid : new String[] {"", "abc", fp.substring(1), fp + "\n", "$(id)", fp.replace(':', '-')})
            rejects(() -> CaTrustModule.moduleId(invalid), "invalid fingerprint identity");
        rejects(() -> CaTrustModule.moduleId(null), "null fingerprint");
        checkCustomCertificates(now);
        // Fixed Name DER and OpenSSL hash fixture: CN=NetCap local CA module_host
        check(CaTrustModule.subjectHashOld(der).equals("41b31ef0"), "fixed OpenSSL subject_hash_old fixture");
        if (args.length > 0) {
            File out = new File(args[0]); Files.createDirectories(out.toPath());
            Files.write(new File(out, "module.zip").toPath(), zip);
            Files.write(new File(out, "ca.der").toPath(), der);
            for (Map.Entry<String, byte[]> e : unzip(zip).entrySet()) {
                File artifact = new File(out, e.getKey());
                Files.createDirectories(artifact.getParentFile().toPath());
                Files.write(artifact.toPath(), e.getValue());
            }
            System.out.println("Module test artifacts: " + out.getAbsolutePath());
        }
        if (args.length == 4) {
            byte[] fixture = Files.readAllBytes(new File(args[1]).toPath());
            check(CaTrustModule.subjectHashOld(fixture).equals(args[2]), "external OpenSSL hash comparison");
            check(CaTrustModule.fingerprint(fixture).replace(":", "").equalsIgnoreCase(args[3]), "external SHA256 comparison");
            checkZip(fixture, CaTrustModule.buildLegacyApi33(fixture));
        }
        System.out.println("CaTrustModuleChecks: " + checks + " checks passed (host only, no device trust verified)");
    }

    // Exercise certificate semantics with independent parameters while reusing only the local
    // test certificate encoder. Reflection remains test-only and never enters app code.
    private static Object call(String name, Class<?>[] types, Object... args) throws Exception {
        java.lang.reflect.Method method = LocalCertificateAuthority.class.getDeclaredMethod(name, types);
        method.setAccessible(true); return method.invoke(null, args);
    }
    private static byte[] seq(byte[]... values) throws Exception {
        return (byte[]) call("sequence", new Class<?>[] {byte[][].class}, (Object) values);
    }
    private static byte[] tlv(int tag, byte[] bytes) throws Exception {
        return (byte[]) call("der", new Class<?>[] {int.class, byte[].class}, tag, bytes);
    }
    private static byte[] ext(String oid, boolean critical, byte[] bytes) throws Exception {
        return (byte[]) call("extension", new Class<?>[] {String.class, boolean.class, byte[].class}, oid, critical, bytes);
    }
    private static byte[] cert(KeyPair key, PrivateKey signer, byte[] issuer, byte[] subject, byte[] extensions, Instant now) throws Exception {
        X509Certificate result = (X509Certificate) call("sign", new Class<?>[] {KeyPair.class, PrivateKey.class, byte[].class, byte[].class, Instant.class, Instant.class, byte[].class},
                key, signer, issuer, subject, now.minusSeconds(60), now.plusSeconds(3600), extensions);
        return result.getEncoded();
    }
    private static void checkCustomCertificates(Instant now) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); rsa.initialize(2048);
        KeyPair key = rsa.generateKeyPair(), other = rsa.generateKeyPair();
        byte[] subject = (byte[]) call("name", new Class<?>[] {String.class}, "NetCap module semantic test");
        byte[] issuer = (byte[]) call("name", new Class<?>[] {String.class}, "Different issuer");
        byte[] basic = ext("2.5.29.19", true, seq(tlv(1, new byte[] {(byte)255}), tlv(2, new byte[] {0})));
        byte[] usage = ext("2.5.29.15", true, tlv(3, new byte[] {1, 6}));
        byte[] good = seq(basic, usage);
        byte[] valid = cert(key, key.getPrivate(), subject, subject, good, now);
        checkZip(valid, CaTrustModule.buildLegacyApi33(valid));
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, other.getPrivate(), subject, subject, good, now)), "self-issued but not self-signed");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), issuer, subject, good, now)), "issuer differs");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), subject, subject, seq(basic), now)), "missing key usage");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), subject, subject, seq(usage), now)), "missing basic constraints");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), subject, subject, seq(basic, ext("2.5.29.15", true, tlv(3, new byte[] {2, 4}))), now)), "missing CRL-sign usage");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), subject, subject, seq(basic, ext("2.5.29.15", true, tlv(3, new byte[] {1, (byte)134}))), now)), "extra digital-sign usage");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), subject, subject, seq(ext("2.5.29.19", true, seq(tlv(1, new byte[] {(byte)255}))), usage), now)), "unbounded CA path length");
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(key, key.getPrivate(), subject, subject, seq(basic, usage, ext("1.2.3.4.5", true, seq())), now)), "unknown critical extension");
        rsa.initialize(1024); KeyPair weak = rsa.generateKeyPair();
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(weak, weak.getPrivate(), subject, subject, good, now)), "weak RSA");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); ec.initialize(256); KeyPair eckey = ec.generateKeyPair();
        rejects(() -> CaTrustModule.buildLegacyApi33(cert(eckey, key.getPrivate(), subject, subject, good, now)), "non RSA public CA");
    }
}
