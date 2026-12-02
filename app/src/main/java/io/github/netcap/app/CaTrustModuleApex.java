package io.github.netcap.app;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/** Exportable candidate, not device compatibility certification. Never runs root commands. */
public final class CaTrustModuleApex {
    private CaTrustModuleApex() {}
    public static final String STATUS = "EXPERIMENTAL_CANDIDATE_UNVERIFIED";
    public static final String ADAPTER = "android14-16-private-process-apex-v1";

    /** UI may always offer export; runtime scripts independently reject unknown environments. */
    public static boolean isCandidateApi(int api) { return api >= 34 && api <= 36; }
    public static String guidance() {
        return "Android 14–16 实验候选；Magisk 27000 / KernelSU 11986 原版协议。仅导出单一本机公开CA。" +
                "在已有Root管理器手动安装并重启后，由有经验的用户按README对明确PID/UID手动运行apply.sh。" +
                "需要独立且无共享传播的应用mount namespace；不满足就拒绝，不自动注入zygote。" +
                "安装、目录、脚本完成均不证明授信；必须做目标应用真实代理HTTPS正向及不可信CA负向验证。";
    }

    public static byte[] build(byte[] der) throws Exception {
        // Reuse strict canonical local-CA validation and the deterministic public-only packaging.
        Map<String, String> files = new LinkedHashMap<>();
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(CaTrustModule.buildLegacyApi33(der)))) {
            ZipEntry entry;
            byte[] buffer = new byte[4096];
            while ((entry = zip.getNextEntry()) != null) {
                ByteArrayOutputStream data = new ByteArrayOutputStream();
                int n; while ((n = zip.read(buffer)) != -1) data.write(buffer, 0, n);
                files.put(entry.getName(), new String(data.toByteArray(), StandardCharsets.UTF_8));
            }
        }
        String fp = CaTrustModule.fingerprint(der).replace(":", "").toLowerCase(java.util.Locale.ROOT);
        String id = CaTrustModule.moduleId(fp);
        String verify = files.get("verify.sh");
        int start = verify.indexOf("nc_environment() {");
        int end = verify.indexOf("nc_boot_users() {", start);
        verify = verify.substring(0, start) + environment() + verify.substring(end);
        verify = verify.replace("/system/etc/security/cacerts/\"$NC_HASH\".*", "/apex/com.android.conscrypt/cacerts/\"$NC_HASH\".*");
        files.put("verify.sh", verify);
        files.put("module.prop", "id=" + id + "\nname=NetCap single CA APEX (EXPERIMENTAL candidate)\nversion=0.2-candidate\nversionCode=2\nauthor=NetCap\ndescription=Android14-16 Magisk27000/KernelSU11986; manual private PID namespace only; TRUST UNVERIFIED.\n");
        files.put("manifest.prop", files.get("manifest.prop").replace("experimental-magisk27000-api33-system-overlay", ADAPTER)
                .replace("android14Plus=unsupported", "android14Plus=experimental-candidate-api34-36") +
                "candidateStatus=" + STATUS + "\nrootManagers=Magisk:27000,KernelSU:11986\nnamespace=manual-single-private-process\n");
        files.put("customize.sh", installer());
        files.put("post-fs-data.sh", "#!/system/bin/sh\n# Deliberately no automatic trust or namespace mutation at boot.\nexit 0\n");
        files.put("META-INF/com/google/android/update-binary", files.get("META-INF/com/google/android/update-binary")
                .replace("[ \"$(/system/bin/getprop ro.build.version.sdk)\" = 33 ] || exit 1", "case \"$(/system/bin/getprop ro.build.version.sdk)\" in 34|35|36) ;; *) exit 1;; esac")
                .replace("[ ! -e /apex/com.android.conscrypt/cacerts ] || exit 1", "[ -d /apex/com.android.conscrypt/cacerts ] || exit 1"));
        files.put("apply.sh", apply(id));
        files.put("namespace.sh", namespace());
        files.put("README.txt", readme(fp, id));
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes, StandardCharsets.UTF_8)) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                ZipEntry entry = new ZipEntry(file.getKey()); entry.setTime(315532800000L);
                zip.putNextEntry(entry); zip.write(file.getValue().getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
            }
        }
        if (bytes.size() > CaTrustModule.MAX_ZIP_BYTES) throw new IllegalArgumentException("Module ZIP too large");
        return bytes.toByteArray();
    }

    private static String environment() {
        return "nc_environment() {\n" +
                "  [ \"$(id -u)\" = 0 ] || return 1\n" +
                "  [ -z \"${APATCH-}${APATCH_VER_CODE-}${KSU_NEXT-}\" ] || return 1\n" +
                "  case \"$(/system/bin/getprop ro.build.version.sdk)\" in 34|35|36) ;; *) return 1;; esac\n" +
                "  if [ \"${KSU-}\" = true ]; then\n" +
                "    [ \"${KSU_VER_CODE-}\" = 11986 ] || return 1\n" +
                "  else\n" +
                "    [ -z \"${KSU-}${KSU_VER_CODE-}\" ] || return 1\n" +
                "    [ \"$(magisk -V 2>/dev/null)\" = 27000 ] || return 1\n" +
                "  fi\n" +
                "  [ -d /apex/com.android.conscrypt/cacerts ] && [ ! -L /apex/com.android.conscrypt/cacerts ] || return 1\n" +
                "  [ -x /system/bin/nsenter ] && [ -x /system/bin/mount ] && [ -x /system/bin/umount ] || return 1\n" +
                "}\n";
    }
    private static String installer() {
        return "#!/system/bin/sh\nREPLACE=\n" +
                "[ \"${BOOTMODE-}\" = true ] || abort 'Manager boot-mode install only'\n" +
                "[ -f \"$MODPATH/verify.sh\" ] && [ ! -L \"$MODPATH/verify.sh\" ] || abort 'Missing verifier'\n" +
                ". \"$MODPATH/verify.sh\"\n" +
                "nc_path \"$MODPATH\" && nc_tree \"$MODPATH\" || abort 'Unsafe module path'\n" +
                "nc_environment || abort 'Unsupported API/root manager/APEX/tool capabilities'\n" +
                "nc_boot_users || abort 'Only primary user 0 without profiles supported'\n" +
                "nc_certificate \"$MODPATH\" && nc_collision \"$MODPATH\" || abort 'CA integrity/collision failure'\n" +
                "touch \"$MODPATH/skip_mount\" || abort 'Cannot disable automatic mounting'\n" +
                "for p in apply.sh namespace.sh; do set_perm \"$MODPATH/$p\" 0 0 0700 || abort 'Script permissions failed'; done\n" +
                "printf '%s\\n' 'STAGED_CANDIDATE_TRUST_UNVERIFIED' > \"$MODPATH/status.txt\" || abort 'Status failed'\n" +
                "ui_print 'Candidate staged. No automatic trust change. Read README for manual private-process apply and verification.'\n";
    }
    private static String apply(String id) {
        return "#!/system/bin/sh\nMODDIR=${0%/*}\n" +
                "[ \"$MODDIR\" = '/data/adb/modules/" + id + "' ] || exit 1\n" +
                "[ $# = 2 ] || { echo 'Usage: apply.sh PID UID'; exit 1; }\n" +
                "PID=$1; TARGET_UID=$2\ncase \"$PID:$TARGET_UID\" in *[!0-9:]*|:*|*:) exit 1;; esac\n" +
                "[ \"${#PID}\" -le 7 ] && [ \"${#TARGET_UID}\" -le 5 ] || exit 1\n" +
                "[ \"$PID\" -gt 1 ] && [ \"$TARGET_UID\" -ge 10000 ] && [ \"$TARGET_UID\" -le 19999 ] || exit 1\n" +
                "[ -f \"$MODDIR/verify.sh\" ] && [ ! -L \"$MODDIR/verify.sh\" ] || exit 1\n. \"$MODDIR/verify.sh\"\n" +
                "fail() { printf '%s\\n' \"FAILED_$1_TRUST_UNVERIFIED\" > \"$MODDIR/status.txt\"; exit 1; }\n" +
                "nc_path \"$MODDIR\" && nc_tree \"$MODDIR\" || exit 1\n" +
                "nc_environment && nc_boot_users || fail ENVIRONMENT\n" +
                "nc_certificate \"$MODDIR\" && nc_collision \"$MODDIR\" || fail CERTIFICATE\n" +
                "[ -f \"$MODDIR/namespace.sh\" ] && [ ! -L \"$MODDIR/namespace.sh\" ] || fail HELPER\n" +
                "NS=$(readlink \"/proc/$PID/ns/mnt\") || fail PID\n" +
                "[ -n \"$NS\" ] && [ \"$NS\" != \"$(readlink /proc/1/ns/mnt)\" ] && [ \"$NS\" != \"$(readlink /proc/self/ns/mnt)\" ] || fail SHARED_NAMESPACE\n" +
                "START=$(sed 's/.*) //' \"/proc/$PID/stat\" | awk '{print $20}')\n" +
                "[ -n \"$START\" ] || fail PID\n" +
                "# Reject namespaces shared with ANY other process, including zygote or siblings.\n" +
                "COUNT=0\nfor p in /proc/[0-9]*; do\n" +
                "  COUNT=$((COUNT + 1)); [ \"$COUNT\" -le 4096 ] || fail PROCESS_LIMIT\n" +
                "  [ \"$p\" = \"/proc/$PID\" ] && continue\n" +
                "  other=$(readlink \"$p/ns/mnt\" 2>/dev/null) || { [ ! -d \"$p\" ] && continue; fail NAMESPACE_VISIBILITY; }\n" +
                "  [ \"$other\" != \"$NS\" ] || fail SHARED_NAMESPACE\ndone\n" +
                "printf '%s\\n' 'APPLYING_CANDIDATE_TRUST_UNVERIFIED' > \"$MODDIR/status.txt\" || exit 1\n" +
                "/system/bin/nsenter --mount=\"/proc/$PID/ns/mnt\" -- /system/bin/sh \"$MODDIR/namespace.sh\" \"$MODDIR\" \"$PID\" \"$TARGET_UID\" \"$NS\" \"$START\"\n" +
                "RC=$?\n[ \"$RC\" != 2 ] || { printf '%s\\n' 'FAILED_ROLLBACK_REBOOT_REQUIRED_TRUST_UNVERIFIED' > \"$MODDIR/status.txt\"; exit 2; }\n[ \"$RC\" = 0 ] || fail NAMESPACE_APPLY\n" +
                "printf '%s\\n' \"NAMESPACE_MOUNTED_PID_${PID}_TRUST_UNVERIFIED\" > \"$MODDIR/status.txt\" || exit 1\n";
    }
    private static String namespace() {
        return "#!/system/bin/sh\n[ $# = 5 ] || exit 1\nMODDIR=$1; PID=$2; TARGET_UID=$3; NS=$4; START=$5\n" +
                ". \"$MODDIR/verify.sh\"\nnc_path \"$MODDIR\" && nc_tree \"$MODDIR\" && nc_environment && nc_certificate \"$MODDIR\" || exit 1\n" +
                "APEX=/apex/com.android.conscrypt/cacerts\nVIEW=\"$MODDIR/apex-view\"\n" +
                "identity() {\n" +
                "  [ \"$(readlink /proc/self/ns/mnt)\" = \"$NS\" ] && [ \"$(readlink \"/proc/$PID/ns/mnt\")\" = \"$NS\" ] || return 1\n" +
                "  [ \"$(sed 's/.*) //' \"/proc/$PID/stat\" | awk '{print $20}')\" = \"$START\" ] || return 1\n" +
                "  awk -v uid=\"$TARGET_UID\" '$1==\"Uid:\" {ok=($2==uid && $3==uid && $4==uid && $5==uid)} END {exit !ok}' \"/proc/$PID/status\" || return 1\n" +
                "  # Reject shared AND slave propagation, without changing mount propagation.\n" +
                "  awk '{for(i=7;i<=NF && $i!=\"-\";i++) if($i ~ /^(shared|master|propagate_from):/) bad=1} END {exit bad}' /proc/self/mountinfo\n}\n" +
                "identity && nc_boot_users && nc_collision \"$MODDIR\" || exit 1\n" +
                "# No persistent view reuse: abort on leftovers; manager removal/reboot instructions apply.\n" +
                "[ ! -e \"$VIEW\" ] && [ ! -L \"$VIEW\" ] || exit 1\nmkdir \"$VIEW\" || exit 1\n" +
                "N=0\nfor p in \"$APEX\"/*; do\n" +
                "  [ -f \"$p\" ] && [ ! -L \"$p\" ] || exit 1\n" +
                "  name=${p##*/}; printf '%s\\n' \"$name\" | grep -Eq '^[0-9a-f]{8}\\.[0-9]+$' || exit 1\n" +
                "  N=$((N + 1)); [ \"$N\" -le 1024 ] || exit 1\n" +
                "  cp -p \"$p\" \"$VIEW/$name\" || exit 1\n" +
                "  cmp -s \"$p\" \"$VIEW/$name\" || exit 1\ndone\n[ \"$N\" -gt 0 ] || exit 1\n" +
                "cp \"$MODDIR/ca.pem\" \"$VIEW/$NC_HASH.0\" && chmod 0644 \"$VIEW/$NC_HASH.0\" && chmod 0755 \"$VIEW\" || exit 1\n" +
                "got=$(sha256sum \"$VIEW/$NC_HASH.0\") || exit 1\n[ \"${got%% *}\" = \"$NC_PEM_SHA\" ] || exit 1\n" +
                "identity || exit 1\n" +
                "/system/bin/mount --bind \"$VIEW\" \"$APEX\" || exit 1\n" +
                "rollback() { /system/bin/umount \"$APEX\" || { echo 'ROLLBACK_FAILED: reboot/terminate target; trust UNVERIFIED' >&2; exit 2; }; exit 1; }\n" +
                "trap 'rollback' HUP INT TERM\n" +
                "/system/bin/mount -o remount,bind,ro \"$APEX\" || rollback\n" +
                "identity || rollback\n" +
                "awk -v p=\"$APEX\" '$5==p && $6 ~ /(^|,)ro(,|$)/ {ok=1} END {exit !ok}' /proc/self/mountinfo || rollback\n" +
                "cmp -s \"$APEX/$NC_HASH.0\" \"$MODDIR/ca.pem\" || rollback\n" +
                "for p in \"$VIEW\"/*; do cmp -s \"$p\" \"$APEX/${p##*/}\" || rollback; done\n" +
                "trap - HUP INT TERM\n# Mount visibility only; independent real default-trust positive/negative tests required.\nexit 0\n";
    }
    private static String readme(String fp, String id) {
        return "NetCap SINGLE PUBLIC CA APEX EXPERIMENTAL CANDIDATE / DEVICE UNVERIFIED\n" +
                "SHA256=" + fp + "\nmoduleId=" + id + "\n" + guidance() + "\n\n" +
                "Source-reviewed protocol allowlist: Android API34/35/36; Magisk versionCode27000 or upstream KernelSU KSU=true KSU_VER_CODE=11986.\n" +
                "KernelSU forks/Next/Ultra, APatch, unknown versions, secondary users/profiles are NOT certified and fail known markers. Environment markers are not attestation.\n" +
                "KernelSU installation does not require a metamodule: skip_mount is permanent; no system overlay is requested. Existing manager must process customize.sh; pinned Magisk bootstrap supports manager extraction only; recovery refuses.\n" +
                "Install ZIP manually in your existing manager; reboot. No post-fs-data/service action changes trust.\n" +
                "Manual authorized root shell invocation: sh /data/adb/modules/" + id + "/apply.sh PID UID\n" +
                "KernelSU boot environment variables must be present for this explicit invocation; no automatic manager detection/spoofing.\n" +
                "Use a current primary-user app PID and exact UID10000..19999. PID must already own an independent private mount namespace, shared with no other process; no shared/slave propagation anywhere. Otherwise operation refuses.\n" +
                "No zygote/global namespace injections, all-user CA collection, SELinux policy/label/enforcement changes, firewall changes, downloads or monitors.\n" +
                "Existing APEX roots are copied and compared, subject-hash family collisions rejected, then a read-only bind is attempted only in that process namespace.\n" +
                "SELinux/OEM restrictions may deny access: leave candidate UNVERIFIED; do not relax policy. No physical device has been verified.\n" +
                "Mount and remount errors are checked; verification failure attempts one unmount. ROLLBACK_FAILED requires terminating target/reboot and explicit investigation.\n" +
                "Private namespace checks are conservative but cannot freeze process creation or defeat malicious root; processes spawned by the target can inherit its view. Do not interpret UID routing as CA trust restriction.\n" +
                "Success status means mount visibility ONLY, never system/default-app trust. Runtime Conscrypt caching/pinning/custom stores may still reject CA.\n" +
                "Require real proxy HTTPS positive test using target default trust plus unrelated untrusted-CA negative test and existing public-root test. A NetCap client explicitly trusting its CA proves nothing about system trust.\n" +
                "Do not mark READY from export, installation, directory, exit code or status.txt. Revalidate after OTA/root/APEX/CA changes.\n" +
                "REMOVE: stop/force-stop target (including children) and reboot to end namespace mount, disable/uninstall exact fingerprint module through manager, remove any separately installed user CA, then repeat negative trust test.\n" +
                "Incomplete preparation deliberately refuses retry if apex-view exists; uninstall exact module/reboot and regenerate rather than delete unknown roots. Never install a second CA module over an old identity.\n" +
                "References: local AlwaysTrustUserCerts/service.sh (reviewed, not copied); https://kernelsu.org/guide/module.html ; https://topjohnwu.github.io/Magisk/guides.html ; https://man7.org/linux/man-pages/man7/mount_namespaces.7.html\n";
    }
}
