#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][string]$Report,
    [switch]$Lifecycle
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/agent_checks.ps1"

if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use x64 Windows PowerShell Core.' }
if (Test-Path -LiteralPath $Report) { throw 'A fresh report path is required.' }
$binary = Get-PlainItem $Executable
if ($binary.Name -cne 'net-identity-agent.exe' -or (Get-Sha $binary.FullName) -cne $Sha256) {
    throw 'Unexpected executable name or digest.'
}
if (@(Get-ChildItem -LiteralPath $binary.DirectoryName -Filter '*.dll' -Force).Count) {
    throw 'Local DLLs are forbidden.'
}
$imports = @(Get-DirectImports $binary.FullName)
Assert-VersionInfo $binary.VersionInfo $Version
if ((Get-AuthenticodeSignature -LiteralPath $binary.FullName).Status.ToString() -cne 'NotSigned') {
    throw 'This pre-approval path accepts only unsigned files.'
}
$system = [Environment]::SystemDirectory
$work = [IO.Directory]::CreateTempSubdirectory('TrueID agent smoke ').FullName
$config = Join-Path $work 'synthetic settings.toml'
$bad = Join-Path $work 'malformed.toml'
$modules = @{}
$receipt = [ordered]@{
    binary_sha256 = $Sha256; binary_bytes = $binary.Length
    signature = 'NotSigned'; dlls = $imports; lifecycle = 'not-run'
    graceful_exit_proven = $false; termination_cause_proven = $false
}

function Invoke-Agent([string[]]$Arguments, [switch]$Dry, [switch]$Reject) {
    $psi = [Diagnostics.ProcessStartInfo]::new($binary.FullName)
    $psi.UseShellExecute = $false
    $psi.WorkingDirectory = $work
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Environment.Clear()
    foreach ($key in 'SystemRoot','windir','ComSpec') {
        $psi.Environment[$key] = [Environment]::GetEnvironmentVariable($key)
    }
    $psi.Environment['PATH'] = "$system;$env:SystemRoot"
    $psi.Environment['TEMP'] = $work
    $psi.Environment['TMP'] = $work
    $psi.Environment['RUST_LOG'] = 'info'
    foreach ($argument in $Arguments) { $psi.ArgumentList.Add($argument) }
    $p = [Diagnostics.Process]::Start($psi)
    $settled = $false
    $handle = $null
    $stopRequested = $false
    try {
        $handle = $p.SafeHandle
        if (!$handle -or $handle.IsInvalid -or $handle.IsClosed) { throw 'Owned process handle unavailable.' }
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        $wait = if ($Dry) { 3000 } else { 10000 }
        if ($p.WaitForExit($wait) -or $p.HasExited) {
            $settled = $true
            $code = $p.ExitCode
            if ($code -ne [int]$Reject.IsPresent) { throw "Unexpected agent exit: $code" }
            $termination = 'NATURAL_ZERO'
        } elseif ($Dry) {
            # Include loaded transitive dependencies on this clean-path run.
            foreach ($m in $p.Modules) {
                if ($m.FileName -eq $binary.FullName) { continue }
                if ([IO.Path]::GetDirectoryName($m.FileName) -ine $system) {
                    throw "Non-system module: $($m.ModuleName)"
                }
                $modules[$m.ModuleName.ToLowerInvariant()] = $m.FileName
            }
            $stopRequested = $true
            $p.Kill()
            if (!$p.WaitForExit(5000)) { throw 'Dry run did not settle after stop.' }
            $settled = $true
            $code = $p.ExitCode
            $termination = 'STOP_REQUESTED_SETTLED_SENTINEL'
        } else { throw 'Agent command timed out.' }
        if (!$stdout.Wait(5000) -or !$stderr.Wait(5000)) { throw 'Agent pipes did not close.' }
        $text = $stdout.Result + $stderr.Result
        if ($Dry) {
            $receipt.dry_run_termination = $termination
            $receipt.dry_run_native_exit = $code
            $receipt.dry_run_process_closed = $settled
            Assert-DryRun $receipt
            foreach ($marker in 'Sample AD syslog','Sample DHCP syslog','Dry-run complete') {
                if (!$text.Contains($marker)) { throw "Missing marker: $marker" }
            }
        }
        return $text
    } finally {
        try {
            if (!$settled) {
                if (!$handle -or $handle.IsInvalid -or $handle.IsClosed) { throw 'Owned process closure unknown.' }
                if (!$p.HasExited -and !$stopRequested) { $p.Kill() }
                if (!$p.WaitForExit(5000)) { throw 'Owned process cleanup failed.' }
            }
        } finally { $p.Dispose() }
    }
}

function Test-ServiceRegistration {
    if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -and $env:TRUEID_DISPOSABLE_WINDOWS -cne '1') {
        throw 'Lifecycle checks require an explicitly disposable Windows host.'
    }
    Invoke-LifecycleChecks $binary.FullName $config {
        Get-CimInstance -ClassName Win32_Service -Filter "Name='TrueIDAgent'" -ErrorAction Stop
    } {
        param([string[]]$Arguments)
        Invoke-Agent $Arguments
    }
    $receipt.lifecycle = 'passed'
}

try {
    Write-New $config @'
[target]
server = "127.0.0.1"
ad_port = 5615
dhcp_port = 5617
[tls]
ca_cert = "absent-ca.pem"
client_cert = "absent-client.pem"
client_key = "absent-key.pem"
[agent]
hostname = "synthetic.invalid"
mode = "ad"
buffer_size = 100
'@
    Write-New $bad '[malformed'
    if ((Invoke-Agent @('--help')) -notmatch 'TrueID Identity Agent') { throw 'Missing CLI help.' }
    if ((Invoke-Agent @('--version')).Trim() -cne "net-identity-agent $Version") { throw 'CLI version mismatch.' }
    if ((Invoke-Agent @('--config',$bad,'run','--dry-run') -Reject) -notmatch 'parsing config.toml') {
        throw 'Malformed configuration not rejected at the expected stage.'
    }
    $null = Invoke-Agent @('--config',$config,'run','--dry-run') -Dry
    if ($Lifecycle) { Test-ServiceRegistration }
    if ((Get-Sha $binary.FullName) -cne $Sha256) { throw 'Executable changed during smoke test.' }
    $receipt.transitive_dlls = @(foreach ($name in ($modules.Keys | Sort-Object)) {
        $file = Get-Item -LiteralPath $modules[$name]
        $fileVersion = if ($file.VersionInfo.FileVersion) { $file.VersionInfo.FileVersionRaw.ToString() }
        [ordered]@{ name = $name; version = $fileVersion; sha256 = Get-Sha $file.FullName }
    })
    Write-New $Report (($receipt | ConvertTo-Json -Depth 6) + [Environment]::NewLine)
} finally {
    # Never recursively delete a directory that could contain a real queue.
    foreach ($path in $config,$bad) { [IO.File]::Delete($path) }
    [IO.Directory]::Delete($work, $false)
}
