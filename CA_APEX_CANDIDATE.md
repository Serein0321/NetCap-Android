# 单本机 CA 的 Android 14–16 APEX 候选适配

2026-11-04。已实现可导出 ZIP 和实际固定 shell 脚本；没有安装任何模块，没有设备授信证据。状态始终 `EXPERIMENTAL_CANDIDATE_UNVERIFIED`。

## 父 UI 接口

- `CaTrustModule.build(byte[] publicDer) throws Exception`：默认返回 Android API34–36 candidate ZIP；仅接受现有本机 canonical DER CA，输出一个公开 PEM，无私钥。
- `CaTrustModule.fingerprint(byte[])`、`moduleId(String)` 保持原有语义。
- `CaTrustModuleApex.isCandidateApi(int)`：34、35、36 返回 true；是显示候选说明的帮助函数，不是设备能力证明。
- `CaTrustModuleApex.STATUS`、`ADAPTER`、`guidance()`：可用于候选标签及中文安装/验证说明。
- `CaTrustModule.buildLegacyApi33(byte[])`：原窄版适配，仅保留开发回归；默认用户路径不再 API33-only。

导出 UI 应保留完整 SHA256 指纹。成功导出只能显示“候选 ZIP 已导出，未安装/未验证”；不得推进实际 TLS ready 状态。

## ZIP 与手动执行

管理器安装执行 `customize.sh`，严格检查主用户范围、CA 指纹、当前 Android API/APEX/工具能力。脚本只接受 Magisk versionCode27000，或 `KSU=true` 且 `KSU_VER_CODE=11986` 的协议环境。这个精确 allowlist 是候选边界，不是设备或管理器来源认证；未知衍生版、SUKSU Ultra/Next/APatch 不认证。环境变量不能抵御恶意 root，也无法检测所有保留上游标记的 fork。

`skip_mount` 永久保留，不依赖 KernelSU metamodule，不执行开机自动注入。Magisk ZIP bootstrap 仅复用已安装管理器的固定 util_functions/install_module；Recovery/sideload 拒绝。KernelSU 使用其原有模块安装器处理 customize；没有借用 Magisk bootstrap 来执行 KSU 安装。需要在实际指定版本管理器上验证打包安装语义。

手动安装、重启之后，经验用户可按 ZIP README 以 root 执行：

```sh
sh /data/adb/modules/netcap_ca_<完整指纹>/apply.sh <明确PID> <确切UID>
```

KSU 分支要求管理器对应环境变量存在；不自动伪造或探测一个名字来提升为兼容。PID 仅支持 primary-user UID10000–19999。脚本拒绝 init/self/其他任何进程共享的 namespace，拒绝 mountinfo 中 shared/master/propagate_from 传播，核对 PID starttime 和四个 UID。进程扫描有4096项上限，读不到仍存活进程的 namespace 就拒绝。

进入该 namespace 后重新核对身份、API、单用户与公开 CA，最多复制1024个当前 APEX 原根，逐文件 cmp，拒绝整个 subject_hash_old 冲突族，再加入唯一指定 CA。随后执行受检 bind、受检只读 remount、mountinfo 和全部文件可见性核对。失败尝试单次 umount，失败退出2并写 `FAILED_ROLLBACK_REBOOT_REQUIRED_TRUST_UNVERIFIED`，不能把它吞成普通失败。

没有 zygote 注入、全局 /system tmpfs、全部 user CA 收集、网络/防火墙更改、SELinux label/policy/enforcement 更改、后台监视或下载。参考本地 AlwaysTrustUserCerts 的脚本内容重新实现，没有复制其遍历/监视脚本。

## 实际限制

正常目标进程如果没有已有独立且完全私有的 namespace，脚本会拒绝。候选不为它创建或永久改写 namespace，也不为兼容 OEM 关闭 SELinux。复制到模块目录的证书及目录标签可能被 SELinux 拒绝，保留未验证；不补 policy 掩盖。准备过的 apex-view 故意拒绝复用，失败后的重新安装/重启流程写在 README。

namespace 检查与后续使用之间存在进程创建竞态；新子进程也可能继承视图，因此不是严格单 PID 授信安全边界。挂载路径可见、脚本退出0或模块目录存在，都不能证明 Conscrypt 当前缓存、默认信任或实际目标应用接受 CA。必须另做目标默认信任的真实代理 HTTPS 正向、不相关不可信 CA 负向，以及原公共根仍可用的检查。当前不存在这些真机结果。

停止/强停目标及其子进程并重启才能可靠结束该 namespace 挂载；通过管理器停用/卸载完整指纹模块，另行删除曾手动安装的 user CA，再做负向检查。停止代理或删私钥不等于撤销信任。

## 验证

`tests/run-ca-module-checks.ps1` 编译运行现有 API33 证书/包回归、新候选包检查、实际导出脚本语法和 fake-root 执行。假根目录将所有 /data、/system、/apex、/proc 重映射到一次性临时目录，mount/nsenter/umount 为受控 stub，不触及任何 Android 或真实 trust store。

本轮直接编译：候选 Java131 assertions、旧 Java388 assertions、候选 fake-root20 checks 通过。fake-root 覆盖API33/37拒绝、KSU精确版本、APatch拒绝、共享namespace/传播拒绝、mount失败、只读可见性失败和回滚失败专门状态；不是设备兼容测试。

参考：本地 `AlwaysTrustUserCerts/service.sh`、`post-fs-data.sh` 和 `TLS_SINGLE_DEVICE_PLAN.md`。官方文档链接为进一步核对入口：https://kernelsu.org/guide/module.html 、https://topjohnwu.github.io/Magisk/guides.html 、https://man7.org/linux/man-pages/man7/mount_namespaces.7.html 。本轮 web_fetch 这些站点遇到解析为非公网地址限制，未声称成功获取其全文；搜索索引结果不代替源码/真机验证。
