#Requires -Version 7.4
# Offline synthetic refusal tests. No real service or network calls.
[CmdletBinding()]
param([string]$Executable)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/agent_checks.ps1"
function Expect-Failure([scriptblock]$Test) {
    try { & $Test } catch { return }
    throw "Invalid fixture accepted: $Test"
}
function Settle([string]$State, $Code, [bool]$Closed) {
    Assert-DryRun @{
        dry_run_termination=$State
        dry_run_native_exit=$Code
        dry_run_process_closed=$Closed
    }
}
Settle NATURAL_ZERO 0 $true
Settle STOP_REQUESTED_SETTLED_SENTINEL (-1) $true
Expect-Failure { Settle NATURAL_ZERO (-1) $true }
Expect-Failure { Settle STOP_REQUESTED_SETTLED_SENTINEL 0 $true }
Expect-Failure { Settle STOP_REQUESTED_SETTLED_SENTINEL '-1' $true }
Expect-Failure { Settle NATURAL_ZERO 0 $false }
Expect-Failure { Settle UNKNOWN 0 $true }
$pe = @{
    ProductName='TrueID'; FileDescription='TrueID Identity Agent'
    CompanyName='TadeuszWolfGang'; LegalCopyright='Copyright (c) 2025-2026 TadeuszWolfGang'
    OriginalFilename='net-identity-agent.exe'; InternalName='net-identity-agent'
    FileMajorPart=1; FileMinorPart=2; FileBuildPart=3; FilePrivatePart=0
    ProductMajorPart=1; ProductMinorPart=2; ProductBuildPart=3; ProductPrivatePart=0
    ProductVersion='1.2.3.0'; FileVersion='1.2.3.0'
}
Assert-VersionInfo $pe '1.2.3'
foreach ($key in $pe.Keys) {
    $changed = $pe.Clone()
    $changed[$key] = 'wrong'
    Expect-Failure { Assert-VersionInfo $changed '1.2.3' }
}
if ($Executable) {
    $names = @(Get-DirectImports $Executable)
    if ($names -notcontains 'kernel32.dll') { throw 'Unexpected real PE fixture.' }
    Write-Host "$($names.Count) direct imports checked"
}
$ref = 'refs/tags/v1.2.3'
$sha = 'a' * 40
$identity = @{
    GITHUB_EVENT_NAME='workflow_dispatch'; GITHUB_REF=$ref
    GITHUB_SHA=$sha; GITHUB_WORKFLOW_SHA=$sha
    GITHUB_WORKFLOW_REF="TadeuszWolfGang/TrueIDv2/.github/workflows/release.yml@$ref"
    RUNNER_ENVIRONMENT='github-hosted'; GITHUB_REPOSITORY='TadeuszWolfGang/TrueIDv2'
    GITHUB_RUN_ID='123'; GITHUB_RUN_ATTEMPT='1'
    GITHUB_REF_PROTECTED='true'; RELEASE_MODE='unsigned'
}
Assert-ReleaseIdentity $identity '1.2.3' $sha
foreach ($key in $identity.Keys) {
    $changed = $identity.Clone()
    $changed[$key] = 'wrong'
    Expect-Failure { Assert-ReleaseIdentity $changed '1.2.3' $sha }
}
Expect-Failure { Assert-ReleaseIdentity $identity '1.2.4' $sha }
Expect-Failure { Assert-ReleaseIdentity $identity '1.2.3' ('b' * 40) }
$repeat = $identity.Clone()
$repeat.GITHUB_RUN_ATTEMPT='2'
Expect-Failure { Assert-ReleaseIdentity $repeat '1.2.3' $sha }
Assert-CleanEnvironment @('TEMP','Path')
foreach ($key in 'CARGO_BUILD_TARGET','CARGO_TARGET_DIR','RUSTC','RUSTC_WRAPPER','AWS_LC_SYS_PREBUILT_NASM','TRUEID_RESOURCE_COMPILER','CC_x86_64_pc_windows_gnu','RUSTFLAGS','CARGO_PROFILE_RELEASE_LTO') {
    Expect-Failure { Assert-CleanEnvironment @($key) }
}
$work = [IO.Directory]::CreateTempSubdirectory('NASM source test ').FullName
try {
    $cargo = Join-Path $work 'aws-lc-sys'
    $out = Join-Path $work 'out'
    foreach ($directory in $out,"$cargo/aws-lc","$cargo/builder/cc_builder") {
        $null = [IO.Directory]::CreateDirectory($directory)
    }
    $sources = 1..26 | ForEach-Object { "source-$_.asm" }
    $list = "$cargo/builder/cc_builder/win_x86_64.rs"
    Write-New $list ('"' + ($sources -join '","') + '"')
    Expect-Failure { Write-New $list 'overwrite' }
    $records = @(foreach ($source in $sources) {
        $original = "$cargo/aws-lc/$source"
        $object = "$out/" + [IO.Path]::ChangeExtension($source,'.obj')
        Write-New $original 'fixture source'
        Write-New $object 'fixture object'
        "$original`t$object"
    })
    $trace = "$work/release.trace"
    Write-New $trace ($records -join "`n")
    if (@(Assert-NasmObjects $trace $out $cargo).Count -ne 26) { throw 'NASM inventory mismatch.' }
    Write-New "$work/partial" ($records[1..25] -join "`n")
    Expect-Failure { Assert-NasmObjects "$work/partial" $out $cargo }
    Write-New "$work/repeated" (($records + $records[0]) -join "`n")
    Expect-Failure { Assert-NasmObjects "$work/repeated" $out $cargo }
    Expect-Failure { Assert-NasmObjects $trace $work $cargo }
    [IO.File]::WriteAllText($object,'')
    Expect-Failure { Assert-NasmObjects $trace $out $cargo }
    # No Windows calls here. Use the same registration and cleanup checks
    # against a simulated SCM, exercising both ownership and failure paths.
    $application = 'C:\Program Files\test agent\net-identity-agent.exe'
    $config = "$work/synthetic config.toml"
    Write-New $config 'synthetic'
    $service = @{
        PathName = '"{0}" --config "{1}" service' -f $application,$config
        StartMode = 'Auto'; StartName = 'LocalSystem'; State = 'Stopped'
        DisplayName = 'TrueID Identity Agent'
    }
    $mock = @{ current=$null; updates=0; reject=$false }
    $observe = { $mock.current }
    $run = {
        param([string[]]$Arguments)
        if ($Arguments -join ' ' -ceq "--config $config install") {
            $mock.current = $service
            $mock.updates++
            if ($mock.reject) { throw 'Synthetic failure after registration' }
            return "WARNING administrator TrueIDAgent automatic LocalSystem $config queue_path mTLS uninstall"
        }
        if ($Arguments.Count -ne 1 -or $Arguments[0] -cne 'uninstall') { throw 'Unexpected command' }
        $mock.current = $null
        $mock.updates++
    }
    Invoke-LifecycleChecks $application $config $observe $run
    if ($mock.updates -ne 2 -or $mock.current) { throw 'Bad simulated service cleanup.' }
    $mock.reject = $true
    Expect-Failure { Invoke-LifecycleChecks $application $config $observe $run }
    if ($mock.updates -ne 4 -or $mock.current) { throw 'Failed registration was not cleaned up.' }
    $mock.current = $service
    Expect-Failure { Invoke-LifecycleChecks $application $config $observe $run }
    if ($mock.updates -ne 4) { throw 'Pre-existing service was modified.' }
    $mock.current = $null
    $mock.reject = $false
    $service.PathName = 'C:\other.exe'
    Expect-Failure { Invoke-LifecycleChecks $application $config $observe $run }
    if ($mock.updates -ne 5 -or !$mock.current) { throw 'Unknown service was removed.' }
    if ($Executable) {
        $bytes = [IO.File]::ReadAllBytes($Executable)
        $base = [BitConverter]::ToInt32($bytes, 60)
        $bytes[$base + 24 + 144] = 1
        [IO.File]::WriteAllBytes("$work/stale.exe", $bytes)
        Expect-Failure { Get-DirectImports "$work/stale.exe" }
    }
} finally {
    [IO.Directory]::Delete($work, $true)
}
Write-Host 'Windows build and settlement contract tests passed.'
