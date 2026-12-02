param(
    [string]$SdkPath = 'D:\Android\SDK',
    [string]$JdkPath = 'D:\Android\Android studio\jbr',
    [string]$Serial = 'emulator-5556',
    [switch]$BuildOnly
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$out = Join-Path $root 'build/package-target-ui-check'
$bt = Join-Path $SdkPath 'build-tools/36.0.0'
$android = Join-Path $SdkPath 'platforms/android-36/android.jar'
function Run([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Check failed: $Program ($LASTEXITCODE)" }
}
if (-not (Test-Path -LiteralPath "$root/build/classes.jar")) { throw 'Build the current application first.' }
New-Item -ItemType Directory -Force "$out/classes", "$out/dex" | Out-Null
Run "$JdkPath/bin/javac.exe" @('-encoding','UTF-8','-source','8','-target','8','-Xlint:-options',
    '-bootclasspath',"$android;$bt/core-lambda-stubs.jar",'-classpath',"$root/build/classes",'-d',"$out/classes",
    "$PSScriptRoot/PackageTargetUiChecks.java")
Run "$JdkPath/bin/jar.exe" @('cf',"$out/test-classes.jar",'-C',"$out/classes",'io/github/netcap/app/PackageTargetUiChecks.class')
Run "$JdkPath/bin/java.exe" @('-cp',"$bt/lib/d8.jar",'com.android.tools.r8.D8','--min-api','33','--lib',$android,
    '--classpath',"$root/build/classes.jar",'--output',"$out/dex", "$out/test-classes.jar")
Run "$bt/aapt2.exe" @('link','-I',$android,'--manifest',"$PSScriptRoot/package-target-ui/AndroidManifest.xml",'-o',"$out/base.apk")
Copy-Item -LiteralPath "$out/base.apk" -Destination "$out/unsigned.apk" -Force
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open("$out/unsigned.apk", [IO.Compression.ZipArchiveMode]::Update)
try { [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,"$out/dex/classes.dex",'classes.dex') | Out-Null }
finally { $zip.Dispose() }
Run "$bt/zipalign.exe" @('-f','4',"$out/unsigned.apk","$out/aligned.apk")
Run "$JdkPath/bin/java.exe" @('-jar',"$bt/lib/apksigner.jar",'sign','--ks',"$root/build/signing/development.jks",
    '--ks-pass','pass:android','--key-pass','pass:android','--out',"$out/package-target-ui-check.apk","$out/aligned.apk")
if (-not $BuildOnly) {
    if ($Serial -notmatch '^emulator-[0-9]+$') { throw 'Only a disposable Android emulator can run this test.' }
    $emulated = & "$SdkPath/platform-tools/adb.exe" -s $Serial shell getprop ro.kernel.qemu
    if ($LASTEXITCODE -ne 0 -or "$emulated".Trim() -ne '1') { throw 'Device is not a recognized emulator.' }
    Run "$SdkPath/platform-tools/adb.exe" @('-s',$Serial,'install','-r',"$out/package-target-ui-check.apk")
    Run "$SdkPath/platform-tools/adb.exe" @('-s',$Serial,'shell','appops','set','io.github.netcap.app','SYSTEM_ALERT_WINDOW','allow')
    Run "$SdkPath/platform-tools/adb.exe" @('-s',$Serial,'shell','pm','grant','io.github.netcap.app','android.permission.POST_NOTIFICATIONS')
    $result = & "$SdkPath/platform-tools/adb.exe" -s $Serial shell am instrument -w io.github.netcap.packagetargettests/io.github.netcap.app.PackageTargetUiChecks
    $exitCode = $LASTEXITCODE
    $result | Set-Content -LiteralPath "$out/instrumentation-result.log" -Encoding UTF8
    $result | Write-Output
    if ($exitCode -ne 0 -or ($result -join "`n") -notmatch 'PackageTargetUiChecks PASS [0-9]+;' -or ($result -join "`n") -match 'PackageTargetUiChecks FAIL|INSTRUMENTATION_FAILED|INSTRUMENTATION_ABORTED') {
        throw 'Package target instrumentation failed; inspect instrumentation-result.log.'
    }
}
Write-Output "Test APK: $out/package-target-ui-check.apk"
