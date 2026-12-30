#Requires -Version 7.4
# Run in a fresh pwsh process. The unsigned mode is exclusively for the
# protected tag workflow. Candidate and offline results cannot be promoted.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('msvc','mingw')][string]$Variant,
    [Parameter(Mandatory)][string]$Output,
    [ValidateSet('validation','unsigned','local')][string]$Mode = 'validation'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
. "$PSScriptRoot/agent_checks.ps1"

function Require-Pin([string]$Path, [string]$Pattern) {
    $values = [regex]::Matches([IO.File]::ReadAllText($Path), $Pattern)
    if ($values.Count -ne 1) { throw "Unclear version in $Path" }
    return $values[0].Groups[1].Value
}
function Expand-Verified([string]$Uri, [string]$Digest, [string]$Name) {
    $archive = Join-Path $tools "$Name.zip"
    Invoke-WebRequest -Uri $Uri -OutFile $archive -TimeoutSec 300
    if ((Get-Sha $archive) -cne $Digest) { throw "Unexpected $Name archive hash." }
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $tools)
}
function Assert-Source {
    if ($commit -isnot [string] -or $tree -isnot [string] -or
        $commit -cnotmatch '^[0-9a-f]{40}$' -or $tree -cnotmatch '^[0-9a-f]{40}$' -or
        (git rev-parse --verify HEAD) -cne $commit -or (git rev-parse --verify 'HEAD^{tree}') -cne $tree -or
        (git status --porcelain=v1 --untracked-files=all --ignored) -or
        (git hash-object --no-filters Cargo.lock) -cne (git rev-parse 'HEAD:Cargo.lock')) {
        throw 'Checkout must be pristine and use repository line endings.'
    }
}

if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use an isolated Windows x64 runner.' }
$hosted = $Mode -cne 'local'
$root = (Get-PlainItem (Join-Path $PSScriptRoot '../..') $true).FullName
if ($PWD.ProviderPath -ine $root) { throw 'Start in the source root.' }
if (![IO.Path]::IsPathFullyQualified($Output) -or (Test-Path -LiteralPath $Output) -or
    $Output -match '[\r\n\[\]*?]' -or (Test-Path -LiteralPath 'target')) { throw 'Fresh absolute output and clean source required.' }
$pin = Require-Pin "$root/rust-toolchain.toml" '(?m)^channel\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$'
$version = Require-Pin "$root/crates/agent/Cargo.toml" '(?m)^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$'
$lock = Get-Sha "$root/Cargo.lock"
$rustHost = 'x86_64-pc-windows-msvc'
$toolchain = "$pin-$rustHost"
$target = if ($Variant -ceq 'msvc') { $rustHost } else { 'x86_64-pc-windows-gnu' }
Assert-CleanEnvironment (Get-ChildItem Env:).Name
$commit = $tree = $null
if ($hosted) {
    $commit = git rev-parse --verify HEAD
    $tree = git rev-parse --verify 'HEAD^{tree}'
    Assert-Source
    if ($Mode -ceq 'unsigned') {
        Assert-ReleaseIdentity ([Environment]::GetEnvironmentVariables()) $version $commit
    } elseif ($env:GITHUB_EVENT_NAME -cnotin @('pull_request','push','workflow_dispatch')) { throw 'Unexpected validation event.' }
    if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_ARCH -cne 'X64' -or
        $env:GITHUB_SHA -cne $commit -or $env:GITHUB_WORKFLOW_SHA -cne $commit -or
        $env:GITHUB_RUN_ID -cnotmatch '^[1-9][0-9]{0,19}$' -or $env:GITHUB_RUN_ATTEMPT -cnotmatch '^[1-9][0-9]{0,8}$' -or
        $env:ImageVersion -cnotmatch '^[0-9.]+$' -or $env:ImageOS -cnotmatch '^win25(-vs2026)?$') {
        throw 'Unrecognized runner, source or workflow identity.'
    }
    $temp = (Get-PlainItem $env:RUNNER_TEMP $true).FullName
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Output)) -ine $temp.TrimEnd('\')) {
        throw 'Output must be directly under RUNNER_TEMP.'
    }
} else {
    if ($env:GITHUB_ACTIONS -or $Variant -cne 'msvc') { throw 'Offline mode requires local MSVC.' }
    $env:CARGO_NET_OFFLINE = 'true'
    $temp = [IO.Directory]::CreateTempSubdirectory('trueid-local-').FullName
}
$tools = Join-Path $temp 'trueid-tools'
if (Test-Path -LiteralPath $tools) { throw 'Tool or build output collision.' }
$null = New-Item -ItemType Directory -Path $tools
$null = New-Item -ItemType Directory -Path $Output
$null = Get-PlainItem $Output $true
$env:CARGO_TERM_COLOR = 'never'
$env:CARGO_TARGET_DIR = "$tools/target"
if ($hosted) {
    rustup toolchain install $toolchain --profile minimal --component rust-docs --target $target --no-self-update
    $env:RUSTUP_TOOLCHAIN = $toolchain
    if ((rustup show active-toolchain) -cnotmatch "^$([regex]::Escape($toolchain))\s") { throw 'Unexpected Rust toolchain.' }
    $env:CARGO_HOME = "$tools/cargo"
}
$rustc = rustc --version
$cargo = cargo --version
$details = @(rustc -vV)
$pinPattern = [regex]::Escape($pin) + ' \([0-9a-f]+ [0-9]{4}-[0-9]{2}-[0-9]{2}\)$'
if ($rustc -isnot [string] -or $cargo -isnot [string] -or
    $details -cnotcontains "host: $rustHost" -or $details -cnotcontains "release: $pin" -or
    $cargo -cnotmatch "^cargo $pinPattern" -or $rustc -cnotmatch "^rustc $pinPattern") { throw 'Toolchain identity mismatch.' }
if ($hosted) {
    Expand-Verified 'https://www.nasm.us/pub/nasm/releasebuilds/2.16.03/win64/nasm-2.16.03-win64.zip' '3ee4782247bcb874378d02f7eab4e294a84d3d15f3f6ee2de2f47a46aa7226e6' nasm
    $assembler = Join-Path $tools 'nasm-2.16.03/nasm.exe'
} else { $assembler = @(Get-Command nasm.exe -CommandType Application)[0].Source }
$assemblerHash = 'a93276636266516421cc9b422f47476c21f7a2949f1ae251556b2f1d33a3be04'
if ((Get-Sha $assembler) -cne $assemblerHash) { throw 'Unverified NASM binary.' }
if ($Variant -ceq 'msvc') {
    $vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio/Installer/vswhere.exe'
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (!$vs) { throw 'The Visual C++ x64 toolset is required.' }
    Import-Module "$vs/Common7/Tools/Microsoft.VisualStudio.DevShell.dll"
    Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null
    $cc = Get-PlainItem @(Get-Command cl.exe -CommandType Application)[0].Source
    $link = Get-PlainItem (Join-Path $cc.DirectoryName 'link.exe')
    $rc = Get-PlainItem @(Get-Command rc.exe -CommandType Application)[0].Source
    if ($cc.DirectoryName -notmatch '\\Hostx64\\x64$' -or $rc.DirectoryName -notmatch '\\x64$') { throw 'Expected x64 Visual C++ and Windows SDK.' }
    $compiler = 'cl.exe ' + $cc.VersionInfo.FileVersionRaw.ToString()
    $linker = 'link.exe ' + $link.VersionInfo.FileVersionRaw.ToString()
    $resource = 'rc.exe ' + $rc.VersionInfo.FileVersionRaw.ToString()
    foreach ($toolVersion in $compiler, $linker, $resource) {
        if ($toolVersion -cnotmatch '^(cl|link|rc)\.exe [1-9][0-9]*(\.[0-9]+){3}$') {
            throw 'Missing or invalid compiler, linker or resource compiler version.'
        }
    }
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $link.FullName
    $env:CC_x86_64_pc_windows_msvc = $cc.FullName
} else {
    $url = 'https://github.com/brechtsanders/winlibs_mingw/releases/download/16.2.0posix-14.0.0-ucrt-r2/winlibs-x86_64-posix-seh-gcc-16.2.0-mingw-w64ucrt-14.0.0-r2.zip'
    Expand-Verified $url 'd5dbafc4a170e762ca6143151ec918fb9e2c72736fb14cd704abebc6bdd5276a' mingw
    $bin = Join-Path $tools 'mingw64/bin'
    $env:PATH = "$bin;$env:PATH"
    $cc = $link = Get-PlainItem "$bin/gcc.exe"
    $rc = Get-PlainItem "$bin/windres.exe"
    if ((Get-Sha $cc.FullName) -cne '206f9fc067234f48ae077550658dae06bd75d99110c1b3166887b7090cbd7fa0' -or
        (Get-Sha $rc.FullName) -cne '0618039a96041d2d2b66a277c03c1c9fe7c251834609b058c26583f8d902dfdc' -or
        (& $cc.FullName -dumpmachine) -cne 'x86_64-w64-mingw32' -or
        (& $cc.FullName -dumpfullversion) -cne '16.2.0') { throw 'Unexpected MinGW-w64 compiler.' }
    $compiler = $linker = 'WinLibs GCC 16.2.0 POSIX SEH MinGW-w64 14.0.0 UCRT r2'
    $resource = @(& $rc.FullName --version)[0]
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $cc.FullName
    $env:CC_x86_64_pc_windows_gnu = $cc.FullName
    $env:CXX_x86_64_pc_windows_gnu = "$bin/g++.exe"
    $env:AR_x86_64_pc_windows_gnu = "$bin/ar.exe"
}
$env:TRUEID_RESOURCE_COMPILER = $rc.FullName
$env:AWS_LC_SYS_PREBUILT_NASM = '0'
$env:AWS_LC_SYS_CMAKE_BUILDER = '0'
$env:AWS_LC_SYS_USE_SYSTEM = '0'
$env:TRUEID_PINNED_NASM = $assembler
$env:TRUEID_NASM_TRACE = "$tools/test.trace"
$adapter = Join-Path $tools 'nasm.exe'
rustc --edition 2021 -D warnings scripts/windows/nasm_audit.rs -o $adapter
$env:PATH = "$tools;$env:PATH"
if (@(Get-Command nasm.exe -CommandType Application)[0].Source -ine $adapter -or
    (nasm.exe -version) -cnotmatch '^NASM version 2\.16\.03\b') { throw 'NASM adapter not selected.' }

$graph = Join-Path $Output 'tree.txt'
cargo tree --locked -p net-identity-agent --target $target -e normal,build --prefix depth --format '{p}|{f}' > $graph
$metadata = Join-Path $Output 'metadata.json'
# Keep host-only build edges. The package reconciler selects the precise
# platform graph using the locked tree, not the workspace-wide package list.
cargo metadata --locked --format-version 1 > $metadata
$packages = (Get-Content -LiteralPath $metadata -Raw | ConvertFrom-Json -AsHashtable -Depth 100).packages
$aws = @($packages | Where-Object name -CEQ 'aws-lc-sys')
if ($aws.Count -ne 1 -or $aws[0].version -cne '0.44.0') { throw 'Review changed AWS-LC builder before proceeding.' }
cargo test --locked --target $target -p net-identity-agent -p trueid-agent-wire
$release = Join-Path $env:CARGO_TARGET_DIR "$target/release"
if (Test-Path -LiteralPath $release) { throw 'Release output must be absent before building.' }
$env:TRUEID_NASM_TRACE = "$tools/release.trace"
cargo build --locked --release --target $target -p net-identity-agent --bin net-identity-agent
$null = Get-PlainItem $env:CARGO_TARGET_DIR $true
$null = Get-PlainItem (Join-Path $env:CARGO_TARGET_DIR $target) $true
$null = Get-PlainItem $release $true
$awsOut = @(Get-Item -Path "$release/build/aws-lc-sys-*/out" -ErrorAction Stop)
if ($awsOut.Count -ne 1) { throw 'Ambiguous AWS-LC build output.' }
$null = Get-PlainItem $awsOut[0].FullName $true
$objects = @(Assert-NasmObjects $env:TRUEID_NASM_TRACE $awsOut[0].FullName (Split-Path $aws[0].manifest_path))
if ((Get-Sha $assembler) -cne $assemblerHash) { throw 'NASM executable changed during build.' }
$binary = Get-PlainItem "$release/net-identity-agent.exe"
if ($binary.Length -le 0) { throw 'Empty agent executable.' }
$copy = Join-Path $Output $binary.Name
$inputFile = [IO.File]::Open($binary.FullName, 'Open', 'Read', 'Read')
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $digest = [Convert]::ToHexString($sha.ComputeHash($inputFile)).ToLowerInvariant()
    $inputFile.Position = 0
    $outFile = [IO.File]::Open($copy, 'CreateNew', 'Write', 'None')
    try { $inputFile.CopyTo($outFile); $outFile.Flush($true) }
    finally { $outFile.Dispose() }
    $inputFile.Position = 0
    if ([Convert]::ToHexString($sha.ComputeHash($inputFile)).ToLowerInvariant() -cne $digest) { throw 'Source changed during copy.' }
} finally { $sha.Dispose(); $inputFile.Dispose() }
if ((Get-Sha $copy) -cne $digest -or (Get-PlainItem $copy).Length -ne $binary.Length) { throw 'Staged copy mismatch.' }
$smokeFile = "$tools/smoke.json"
& "$PSScriptRoot/test_agent.ps1" -Executable $copy -Version $version -Sha256 $digest -Report $smokeFile
$smoke = Get-Content -LiteralPath $smokeFile -Raw | ConvertFrom-Json -AsHashtable
if ($smoke.binary_sha256 -cne $digest -or $smoke.binary_bytes -ne $binary.Length -or
    $smoke.signature -cne 'NotSigned' -or $smoke.lifecycle -cne 'not-run' -or
    ($smoke.dry_run_native_exit -isnot [long] -and $smoke.dry_run_native_exit -isnot [int])) {
    throw 'Unexpected smoke identity or exit type.'
}
$smoke.dry_run_native_exit = [int]$smoke.dry_run_native_exit
Assert-DryRun $smoke
if ($hosted) { Assert-Source }
if ((Get-Sha $copy) -cne $digest -or (Get-Sha "$root/Cargo.lock") -cne $lock) { throw 'Executable or lockfile drift.' }
$purpose = switch ($Mode) {
    'unsigned' { 'unsigned-release-input' }
    'validation' { 'ci-build-candidate-only' }
    'local' { 'offline-test-only' }
}
$receipt = [ordered]@{
    schema_version = 2; purpose = $purpose; variant = $Variant; mode = $Mode
    target = $target; host = $rustHost; version = $version
    rustc = $rustc; cargo = $cargo; toolchain = $toolchain
    c_compiler = $compiler; linker = $linker; linker_sha256 = Get-Sha $link.FullName
    resource_compiler = $resource; runner = $env:ImageOS; runner_version = $env:ImageVersion
    checkout_commit = $commit; checkout_tree = $tree; cargo_lock_sha256 = $lock
    ref = $env:GITHUB_REF; run_id = $env:GITHUB_RUN_ID; run_attempt = $env:GITHUB_RUN_ATTEMPT
    workflow_ref = $env:GITHUB_WORKFLOW_REF; workflow_sha = $env:GITHUB_WORKFLOW_SHA; job = $env:GITHUB_JOB
    powershell_version = $PSVersionTable.PSVersion.ToString()
    dotnet_framework_description = [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
    tree_sha256 = Get-Sha $graph
    nasm = [ordered]@{ version='2.16.03'; sha256=$assemblerHash; aws_lc_sys=$aws[0].version
        prebuilt=$false; source_assembly=$true; object_count=$objects.Count; objects=$objects }
}
foreach ($key in $smoke.Keys) { $receipt.Add($key, $smoke[$key]) }
Write-New (Join-Path $Output 'build.json') (($receipt | ConvertTo-Json -Depth 8) + [Environment]::NewLine)
$entries = @(Get-ChildItem -LiteralPath $Output -Force)
if (($entries.Name | Sort-Object) -join ',' -cne 'build.json,metadata.json,net-identity-agent.exe,tree.txt') {
    throw 'Unexpected staging contents.'
}
foreach ($entry in $entries) { $null = Get-PlainItem $entry.FullName }
Write-Host "Verified $Variant unsigned version $version $digest"
