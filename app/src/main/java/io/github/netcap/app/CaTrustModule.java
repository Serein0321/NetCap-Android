package io.github.netcap.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Public-only export primitive. Does not execute scripts, install, or assert system trust.
 * Default ZIP is an Android14–16 private-process APEX experimental candidate.
 * No device / mount-namespace compatibility has been established by host tests.
 */
public final class CaTrustModule {
    public static final int MAX_ZIP_BYTES = 256 * 1024;
    private static final int MAX_DER_BYTES = 16384;
    private CaTrustModule() {}

    /** Accept exactly one current self-signed local RSA CA in canonical DER, never a key/PEM. */
    public static byte[] build(byte[] publicDer) throws Exception {
        return CaTrustModuleApex.build(publicDer);
    }

    /** Historical narrow adapter retained for explicit developer regression checks only. */
    public static byte[] buildLegacyApi33(byte[] publicDer) throws Exception {
        byte[] der = copy(publicDer);
        X509Certificate ca = validate(der);
        String fp = hex(MessageDigest.getInstance("SHA-256").digest(der));
        String id = moduleId(fp);
        String hash = subjectHashOld(ca);
        String pem = "-----BEGIN CERTIFICATE-----\n" +
                Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der) +
                "\n-----END CERTIFICATE-----\n";
        String pemHash = hex(MessageDigest.getInstance("SHA-256").digest(utf8(pem)));
        String manifest = "format=netcap-single-ca-v1\n" +
                "certificate=ca.pem\nsha256=" + fp + "\npemSha256=" + pemHash +
                "\nsubjectHashOld=" + hash + "\nmoduleId=" + id +
                "\nadapter=experimental-magisk27000-api33-system-overlay\n" +
                "android14Plus=unsupported\ntrustStatus=UNVERIFIED\n";
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes, StandardCharsets.UTF_8)) {
            entry(zip, "module.prop", "id=" + id + "\nname=NetCap single CA (LAB; NOT Android 14+)\n" +
                    "version=0.1-lab\nversionCode=1\nauthor=NetCap\n" +
                    "description=UNVERIFIED single public CA; API33 Magisk27000 only; reboot and independent trust tests required.\n");
            entry(zip, "ca.pem", pem);
            entry(zip, "manifest.prop", manifest);
            entry(zip, "skip_mount", ""); // Remains disabled unless the bounded boot preflight succeeds.
            entry(zip, "verify.sh", verifier(fp, pemHash, hash, id,
                    ca.getNotBefore().getTime() / 1000L, ca.getNotAfter().getTime() / 1000L));
            entry(zip, "customize.sh", installer());
            entry(zip, "post-fs-data.sh", boot(id));
            entry(zip, "META-INF/com/google/android/update-binary", bootstrap());
            entry(zip, "META-INF/com/google/android/updater-script", "#MAGISK\n");
            entry(zip, "README.txt", readme(fp, hash, id));
        }
        if (bytes.size() > MAX_ZIP_BYTES) throw new IllegalArgumentException("Module ZIP too large");
        return bytes.toByteArray();
    }

    /** Uppercase colon-separated SHA-256, matching AndroidTlsCaStore's display format. */
    public static String fingerprint(byte[] publicDer) throws Exception {
        byte[] der = copy(publicDer);
        validate(der);
        String plain = hex(MessageDigest.getInstance("SHA-256").digest(der));
        StringBuilder out = new StringBuilder(95);
        for (int i = 0; i < plain.length(); i += 2) {
            if (i != 0) out.append(':');
            out.append(plain.substring(i, i + 2).toUpperCase(Locale.ROOT));
        }
        return out.toString();
    }

    /** Full 256-bit identity: rotation never silently overwrites a different CA module. */
    public static String moduleId(String fingerprint) {
        if (fingerprint == null || !(fingerprint.matches("[A-Fa-f0-9]{64}") ||
                fingerprint.matches("[A-Fa-f0-9]{2}(:[A-Fa-f0-9]{2}){31}")))
            throw new IllegalArgumentException("Expected full SHA-256 fingerprint");
        return "netcap_ca_" + fingerprint.replace(":", "").toLowerCase(Locale.ROOT);
    }

    // Android's legacy certificate filename is OpenSSL X509_NAME_hash_old: MD5 of DER
    // subject Name, first four digest octets interpreted little endian (not SHA-256).
    static String subjectHashOld(byte[] publicDer) throws Exception {
        return subjectHashOld(validate(copy(publicDer)));
    }
    private static String subjectHashOld(X509Certificate ca) throws Exception {
        byte[] md5 = MessageDigest.getInstance("MD5").digest(ca.getSubjectX500Principal().getEncoded());
        return String.format(Locale.ROOT, "%02x%02x%02x%02x", md5[3] & 255, md5[2] & 255, md5[1] & 255, md5[0] & 255);
    }

    private static byte[] copy(byte[] der) {
        if (der == null || der.length < 32 || der.length > MAX_DER_BYTES || der[0] != 0x30)
            throw new IllegalArgumentException("Expected one bounded DER public certificate");
        return der.clone();
    }
    private static X509Certificate validate(byte[] der) throws Exception {
        // Check the outer DER length before invoking permissive provider certificate parsers.
        int first = der[1] & 255, offset = 2, length = first;
        if (first >= 128) {
            int count = first & 127;
            if (count < 1 || count > 3 || offset + count >= der.length || der[offset] == 0)
                throw new IllegalArgumentException("Non-canonical DER length");
            length = 0;
            for (int i = 0; i < count; i++) length = (length << 8) | (der[offset++] & 255);
            if (length < 128) throw new IllegalArgumentException("Non-canonical DER length");
        }
        if (length != der.length - offset) throw new IllegalArgumentException("Trailing or truncated DER");
        validateDer(der, 0, der.length, 0);
        ByteArrayInputStream input = new ByteArrayInputStream(der);
        X509Certificate ca = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        if (input.available() != 0 || !Arrays.equals(der, ca.getEncoded()))
            throw new IllegalArgumentException("Expected exactly one canonical DER certificate");
        ca.checkValidity();
        boolean[] ku = ca.getKeyUsage();
        if (ca.getVersion() != 3 || ca.getBasicConstraints() != 0 || ku == null || ku.length <= 6 ||
                !ku[5] || !ku[6] || ca.hasUnsupportedCriticalExtension() ||
                !ca.getSubjectX500Principal().equals(ca.getIssuerX500Principal()) ||
                !"1.2.840.113549.1.1.11".equals(ca.getSigAlgOID()) ||
                !(ca.getPublicKey() instanceof RSAPublicKey))
            throw new IllegalArgumentException("Expected self-signed SHA256/RSA local CA, pathLen=0 and CA key usages");
        RSAPublicKey key = (RSAPublicKey) ca.getPublicKey();
        if (key.getModulus().bitLength() < 2048 || key.getModulus().bitLength() > 8192 ||
                key.getPublicExponent().compareTo(java.math.BigInteger.valueOf(65537)) < 0 ||
                !key.getPublicExponent().testBit(0))
            throw new IllegalArgumentException("Unsafe RSA public key");
        // Match the local CA contract, do not export an unrestricted general-purpose root.
        for (int i = 0; i < ku.length; i++)
            if (ku[i] && i != 5 && i != 6) throw new IllegalArgumentException("Unexpected CA key usage");
        ca.verify(key);
        return ca;
    }

    private static void validateDer(byte[] der, int start, int end, int depth) {
        if (depth > 24) throw new IllegalArgumentException("DER nesting too deep");
        int p = start;
        while (p < end) {
            if (end - p < 2) throw new IllegalArgumentException("Truncated DER object");
            int tag = der[p++] & 255;
            if ((tag & 31) == 31 || tag == 0) throw new IllegalArgumentException("Unsupported DER tag");
            int count = der[p++] & 255, length = count;
            if (count >= 128) {
                count &= 127;
                if (count == 0 || count > 3 || count > end - p || der[p] == 0)
                    throw new IllegalArgumentException("Non-DER length");
                length = 0;
                for (int i = 0; i < count; i++) length = (length << 8) | (der[p++] & 255);
                if (length < 128) throw new IllegalArgumentException("Nonminimal DER length");
            }
            if (length > end - p) throw new IllegalArgumentException("DER object exceeds input");
            int next = p + length;
            if ((tag & 32) != 0) {
                if ((tag & 192) == 0 && tag != 0x30 && tag != 0x31)
                    throw new IllegalArgumentException("Constructed primitive DER");
                validateDer(der, p, next, depth + 1);
            } else {
                if (tag == 0x10 || tag == 0x11) throw new IllegalArgumentException("Primitive DER container");
                if (tag == 1 && (length != 1 || (der[p] != 0 && der[p] != (byte)255)))
                    throw new IllegalArgumentException("Noncanonical DER boolean");
                if (tag == 2 && (length == 0 || (length > 1 &&
                        ((der[p] == 0 && (der[p + 1] & 128) == 0) ||
                         (der[p] == (byte)255 && (der[p + 1] & 128) != 0)))))
                    throw new IllegalArgumentException("Noncanonical DER integer");
                if (tag == 3 && (length == 0 || (der[p] & 255) > 7 ||
                        (length == 1 && der[p] != 0) ||
                        (length > 1 && ((der[next - 1] & 255) & ((1 << der[p]) - 1)) != 0)))
                    throw new IllegalArgumentException("Noncanonical DER bitstring");
                if (tag == 5 && length != 0) throw new IllegalArgumentException("Noncanonical DER null");
            }
            p = next;
        }
    }

    private static void entry(ZipOutputStream zip, String name, String value) throws Exception {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(315532800000L); // Fixed DOS-era timestamp; no host paths or wall-clock metadata.
        zip.putNextEntry(entry);
        zip.write(utf8(value));
        zip.closeEntry();
    }
    private static byte[] utf8(String value) { return value.getBytes(StandardCharsets.UTF_8); }
    private static String hex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte b : value) out.append(String.format(Locale.ROOT, "%02x", b & 255));
        return out.toString();
    }

    private static String verifier(String fp, String pemHash, String hash, String id, long notBefore, long notAfter) {
        return "#!/system/bin/sh\n" +
                "# Independently authored fixed single-CA checks; never source manifest values.\n" +
                "NC_ID='" + id + "'\nNC_DER_SHA='" + fp + "'\nNC_PEM_SHA='" + pemHash + "'\nNC_HASH='" + hash + "'\n" +
                "nc_path() {\n" +
                "  case \"$1\" in /data/adb/modules/\"$NC_ID\"|/data/adb/modules_update/\"$NC_ID\") ;; *) return 1;; esac\n" +
                "  [ -d \"$1\" ] && [ ! -L \"$1\" ] || return 1\n" +
                "  for p in /data /data/adb /data/adb/modules /data/adb/modules_update; do\n" +
                "    [ ! -L \"$p\" ] || return 1\n  done\n}\n" +
                "nc_environment() {\n" +
                "  [ -z \"${KSU-}${KSU_VER_CODE-}${APATCH-}${APATCH_VER_CODE-}\" ] || return 1\n" +
                "  [ \"$(id -u)\" = 0 ] || return 1\n" +
                "  [ \"$(/system/bin/getprop ro.build.version.sdk)\" = 33 ] || return 1\n" +
                "  [ \"$(magisk -V 2>/dev/null)\" = 27000 ] || return 1\n" +
                "  [ ! -e /apex/com.android.conscrypt/cacerts ] || return 1\n" +
                "  [ -d /system/etc/security/cacerts ] && [ ! -L /system/etc/security/cacerts ] || return 1\n" +
                "}\n" +
                "nc_boot_users() {\n" +
                "  # Local metadata only: do not call Android framework services in post-fs-data.\n" +
                "  [ -d /data/system/users/0 ] && [ -f /data/system/users/0.xml ] || return 1\n" +
                "  for p in /data/system/users/[0-9]*; do\n" +
                "    case \"$p\" in /data/system/users/0|/data/system/users/0.xml) ;; *) return 1;; esac\n  done\n}\n" +
                "nc_certificate() {\n" +
                "  now=$(date +%s) || return 1\n" +
                "  case \"$now\" in ''|*[!0-9]*) return 1;; esac\n" +
                "  [ \"${#now}\" -le 11 ] || return 1\n" +
                "  [ \"$now\" -ge " + notBefore + " ] && [ \"$now\" -le " + notAfter + " ] || return 1\n" +
                "  [ -f \"$1/ca.pem\" ] && [ ! -L \"$1/ca.pem\" ] || return 1\n" +
                "  got=$(sha256sum \"$1/ca.pem\") || return 1\n" +
                "  [ \"${got%% *}\" = \"$NC_PEM_SHA\" ] || return 1\n" +
                "  got=$(sed '1d;$d' \"$1/ca.pem\" | base64 -d | sha256sum) || return 1\n" +
                "  [ \"${got%% *}\" = \"$NC_DER_SHA\" ] || return 1\n" +
                "  [ \"$(sed -n 's/^sha256=//p' \"$1/manifest.prop\")\" = \"$NC_DER_SHA\" ] || return 1\n" +
                "  [ \"$(sed -n 's/^id=//p' \"$1/module.prop\")\" = \"$NC_ID\" ] || return 1\n" +
                "}\n" +
                "nc_collision() {\n" +
                "  # Reject the entire subject-hash family, even identical certificates: never overwrite roots.\n" +
                "  for p in /system/etc/security/cacerts/\"$NC_HASH\".*; do\n" +
                "    [ ! -e \"$p\" ] && [ ! -L \"$p\" ] || return 1\n  done\n" +
                "  for p in /data/adb/modules/*/system/etc/security/cacerts/\"$NC_HASH\".* /data/adb/modules_update/*/system/etc/security/cacerts/\"$NC_HASH\".*; do\n" +
                "    case \"$p\" in \"$1/system/etc/security/cacerts/$NC_HASH.0\") continue;; esac\n" +
                "    [ ! -e \"$p\" ] && [ ! -L \"$p\" ] || return 1\n  done\n}\n" +
                "nc_tree() {\n" +
                "  for p in system system/etc system/etc/security system/etc/security/cacerts; do\n" +
                "    [ ! -L \"$1/$p\" ] || return 1\n" +
                "    [ ! -e \"$1/$p/.replace\" ] && [ ! -L \"$1/$p/.replace\" ] || return 1\n  done\n" +
                "  [ ! -L \"$1/skip_mount\" ] && [ ! -L \"$1/status.txt\" ] || return 1\n}\n";
    }

    private static String bootstrap() {
        return "#!/system/bin/sh\n" +
                "# Original tiny adapter, not the third-party module/recovery installer.\n" +
                "# Only the user's already installed Magisk27000 framework can perform extraction.\n" +
                "[ -z \"${KSU-}${KSU_VER_CODE-}${APATCH-}${APATCH_VER_CODE-}\" ] || exit 1\n" +
                "[ \"$(/system/bin/getprop ro.build.version.sdk)\" = 33 ] || exit 1\n" +
                "[ \"$(magisk -V 2>/dev/null)\" = 27000 ] || exit 1\n" +
                "[ ! -e /apex/com.android.conscrypt/cacerts ] || exit 1\n" +
                "[ \"$(/system/bin/getprop ro.bootmode)\" != recovery ] || exit 1\n" +
                "[ \"$(/system/bin/getprop ro.bootmode)\" != sideload ] || exit 1\n" +
                "[ -f /data/adb/magisk/util_functions.sh ] && [ ! -L /data/adb/magisk/util_functions.sh ] || exit 1\n" +
                "OUTFD=$2\nZIPFILE=$3\nexport OUTFD ZIPFILE\n" +
                ". /data/adb/magisk/util_functions.sh\n" +
                "[ \"${MAGISK_VER_CODE-}\" = 27000 ] || exit 1\n" +
                "install_module\n";
    }

    private static String installer() {
        return "#!/system/bin/sh\n" +
                "# Magisk manager customize hook; no recovery installer and no downloaded code.\n" +
                "REPLACE=\n" +
                "[ \"${BOOTMODE-}\" = true ] || abort 'Manager installation only; recovery unsupported'\n" +
                "[ \"${API-}\" = 33 ] || abort 'UNSUPPORTED: Android 14+/APEX and APIs other than 33'\n" +
                "[ \"${MAGISK_VER_CODE-}\" = 27000 ] || abort 'UNSUPPORTED: only experimental Magisk 27000 adapter'\n" +
                "[ -f \"$MODPATH/verify.sh\" ] && [ ! -L \"$MODPATH/verify.sh\" ] || abort 'Missing fixed verifier'\n" +
                ". \"$MODPATH/verify.sh\"\n" +
                "nc_path \"$MODPATH\" && nc_tree \"$MODPATH\" || abort 'Unsafe module path'\n" +
                "nc_environment || abort 'UNSUPPORTED root backend/API/APEX; no system trust change made'\n" +
                "nc_certificate \"$MODPATH\" || abort 'Public CA SHA-256 or manifest mismatch'\n" +
                "nc_collision \"$MODPATH\" || abort 'Subject-hash collision; existing roots preserved'\n" +
                "users=$(/system/bin/pm list users 2>/dev/null) || abort 'Cannot establish single-user scope'\n" +
                "[ \"$(printf '%s\\n' \"$users\" | grep -c 'UserInfo{')\" = 1 ] || abort 'Multiple/unknown users unsupported'\n" +
                "printf '%s\\n' \"$users\" | grep -q 'UserInfo{0:' || abort 'Main user 0 required'\n" +
                "touch \"$MODPATH/skip_mount\" || abort 'Cannot keep overlay disabled'\n" +
                "set_perm \"$MODPATH/post-fs-data.sh\" 0 0 0755 || abort 'Script permissions failed'\n" +
                "set_perm \"$MODPATH/verify.sh\" 0 0 0644 || abort 'Verifier permissions failed'\n" +
                "printf '%s\\n' 'STAGED_UNVERIFIED_REBOOT_REQUIRED' > \"$MODPATH/status.txt\" || abort 'Status write failed'\n" +
                "ui_print 'LAB adapter staged only. Reboot plus independent positive/negative trust tests required.'\n" +
                "ui_print 'Export / script completion does NOT establish system trust; NOT Android16 support.'\n";
    }

    private static String boot(String id) {
        return "#!/system/bin/sh\n" +
                "MODDIR=${0%/*}\n" +
                "# No wait loops, mounts, namespace injection, user-CA scans, policy or firewall changes.\n" +
                "[ \"$MODDIR\" = '/data/adb/modules/" + id + "' ] || exit 1\n" +
                "for p in /data /data/adb /data/adb/modules \"$MODDIR\" \"$MODDIR/skip_mount\"; do [ ! -L \"$p\" ] || exit 1; done\n" +
                "touch \"$MODDIR/skip_mount\" || exit 1\n" +
                "[ -f \"$MODDIR/verify.sh\" ] && [ ! -L \"$MODDIR/verify.sh\" ] || exit 1\n" +
                ". \"$MODDIR/verify.sh\"\n" +
                "nc_path \"$MODDIR\" && nc_tree \"$MODDIR\" || exit 1\n" +
                "touch \"$MODDIR/skip_mount\" || exit 1\n" +
                "fail() { printf '%s\\n' \"FAILED_$1_TRUST_UNVERIFIED\" > \"$MODDIR/status.txt\"; exit 1; }\n" +
                "nc_environment || fail UNSUPPORTED_ENVIRONMENT\n" +
                "nc_boot_users || fail UNSUPPORTED_USER_SCOPE\n" +
                "nc_certificate \"$MODDIR\" || fail CERTIFICATE_INTEGRITY\n" +
                "nc_collision \"$MODDIR\" || fail SUBJECT_HASH_COLLISION\n" +
                "mkdir -p \"$MODDIR/system/etc/security/cacerts\" || fail PREPARE\n" +
                "DEST=\"$MODDIR/system/etc/security/cacerts/$NC_HASH.0\"\n" +
                "[ ! -L \"$DEST\" ] || fail SYMLINK\n" +
                "cp \"$MODDIR/ca.pem\" \"$DEST\" || fail COPY\n" +
                "chown 0:0 \"$DEST\" && chmod 0644 \"$DEST\" || fail PERMISSIONS\n" +
                "chcon u:object_r:system_security_cacerts_file:s0 \"$DEST\" || fail SELINUX_CONTEXT\n" +
                "got=$(sha256sum \"$DEST\") || fail VERIFY\n" +
                "[ \"${got%% *}\" = \"$NC_PEM_SHA\" ] || fail VERIFY\n" +
                "printf '%s\\n' 'OVERLAY_PREPARED_NOT_TRUST_VERIFIED' > \"$MODDIR/status.txt\" || fail STATUS\n" +
                "rm -f \"$MODDIR/skip_mount\" || fail ENABLE_OVERLAY\n";
    }

    private static String readme(String fp, String hash, String id) {
        return "NetCap SINGLE PUBLIC CA - EXPERIMENTAL / DEVICE UNVERIFIED\n\n" +
                "SHA-256 (DER): " + fp + "\nModule ID: " + id + "\nLegacy subject_hash_old: " + hash + "\n\n" +
                "This ZIP contains ONE public CA PEM and fixed local scripts, NEVER a private key.\n" +
                "Generating/exporting this ZIP does not install or change trust on any device.\n" +
                "Use only on your own device/authorized traffic. System CA injection can affect\n" +
                "other apps and profiles: capture UID restrictions do NOT restrict CA trust.\n\n" +
                "ADAPTER: only Android API33 plus Magisk versionCode27000, manager installation.\n" +
                "This is an explicitly narrow TEST adapter, not a certified supported device.\n" +
                "Android14/API34 or later, including Android16/API36: REJECTED, no APEX adapter.\n" +
                "KernelSU (system mounting needs an independently verified metamodule), APatch,\n" +
                "forks, unknown managers, recovery installation, multi-user: UNSUPPORTED.\n" +
                "Manager identity/environment checks are not attestation against malicious root.\n" +
                "No automatic downloads, no APEX/zygote namespace mount/injection, no SELinux\n" +
                "relaxation, no firewall commands, no collection of user-installed CA stores.\n" +
                "No whole-root bundle replacement. Any existing subject-hash family causes failure;\n" +
                "the module never overwrites it or guesses a collision slot. Original roots remain.\n\n" +
                "INSTALL: first confirm the displayed SHA-256 matches this installation's public CA.\n" +
                "Use the existing root manager to install manually, then reboot. Installer completion\n" +
                "means STAGED ONLY. Boot status only means an overlay was prepared, NOT that the\n" +
                "effective Conscrypt / target-process mount namespace trusts this certificate.\n" +
                "No physical device has been verified. Never show READY based on this export,\n" +
                "module directory, status file, or script exit. Re-test after OTA/CA/root changes.\n" +
                "Require independent default-system-trust positive HTTPS via the real proxy AND\n" +
                "an unrelated/untrusted-CA negative test; app-specific trust of this CA is not proof.\n" +
                "Verify reboot, target app process namespace, active fingerprint and original roots.\n" +
                "Custom trust/pinning remains unsupported. An enabled module may affect all apps.\n\n" +
                "ROTATE/REMOVE: full-SHA256 IDs prevent silently replacing another CA instance.\n" +
                "Explicitly disable/uninstall each old NetCap module in its manager, remove that\n" +
                "CA from Android settings if installed there, reboot, and repeat negative trust tests.\n" +
                "Stopping a proxy, deleting a key, or deleting a user CA does not remove system trust.\n" +
                "Use the manager's documented safe-mode/disable recovery; not device-tested here.\n\n" +
                "Design references (official; source review, not device validation):\n" +
                "https://topjohnwu.github.io/Magisk/guides.html\n" +
                "https://kernelsu.org/guide/module.html\n" +
                "https://source.android.com/docs/core/ota/modular-system/conscrypt\n" +
                "https://github.com/google/conscrypt/blob/master/platform/src/main/java/org/conscrypt/TrustedCertificateStore.java\n";
    }
}
