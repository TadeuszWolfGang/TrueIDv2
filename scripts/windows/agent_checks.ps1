# Shared by the build and post-extraction gates. No network or signing services.
function Get-PlainItem([string]$Path, [bool]$Directory = $false) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected an ordinary file or directory.'
    }
    return $item
}

function Get-Sha([string]$Path) {
    return (Get-FileHash -LiteralPath (Get-PlainItem $Path).FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-New([string]$Path, [string]$Text) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text)
    $stream = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}

# Read IMAGE_IMPORT_DESCRIPTOR names without executing tools from the build PATH.
function Get-DirectImports([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ([BitConverter]::ToUInt16($bytes, 0) -ne 0x5A4D) { throw 'Missing MZ header.' }
    $pe = [BitConverter]::ToInt32($bytes, 60)
    if ([BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550 -or
        [BitConverter]::ToUInt16($bytes, $pe + 4) -ne 0x8664 -or
        [BitConverter]::ToUInt16($bytes, $pe + 24) -ne 0x20b) { throw 'Expected PE32+ AMD64.' }
    if ([BitConverter]::ToUInt32($bytes, $pe + 24 + 108) -lt 5 -or
        [BitConverter]::ToUInt64($bytes, $pe + 24 + 144) -ne 0) {
        throw 'Missing or nonempty PE certificate directory.'
    }
    $count = [BitConverter]::ToUInt16($bytes, $pe + 6)
    $sections = $pe + 24 + [BitConverter]::ToUInt16($bytes, $pe + 20)
    if (!$count -or $count -gt 96) { throw 'Unexpected PE sections.' }
    function Offset([int64]$Rva) {
        for ($i = 0; $i -lt $count; $i++) {
            $s = $sections + (40 * $i)
            $relative = $Rva - [BitConverter]::ToUInt32($bytes, $s + 12)
            if ($relative -ge 0 -and $relative -lt [BitConverter]::ToUInt32($bytes, $s + 16)) {
                return [int]($relative + [BitConverter]::ToUInt32($bytes, $s + 20))
            }
        }
        throw 'Import reference outside PE sections.'
    }
    $descriptor = Offset ([BitConverter]::ToUInt32($bytes, $pe + 24 + 120))
    $imports = for ($index = 0; $index -lt 256; $index++) {
        $rva = [BitConverter]::ToUInt32($bytes, $descriptor + ($index * 20) + 12)
        if (!$rva) { break }
        $start = Offset $rva
        $length = [Array]::IndexOf($bytes, [byte]0, $start) - $start
        if ($length -lt 5 -or $length -gt 255) { throw 'Invalid PE import name.' }
        $dll = [Text.Encoding]::ASCII.GetString($bytes, $start, $length).ToLowerInvariant()
        if ($dll -notmatch '^[a-z0-9._-]+\.dll$' -or $dll -match '^(libgcc|libwinpthread|libstdc)') {
            throw "Unexpected runtime dependency: $dll"
        }
        $dll
    }
    if ($index -eq 256 -or !$imports) { throw 'Invalid PE import directory.' }
    $imports | Sort-Object -Unique
}

function Assert-VersionInfo($Info, [string]$Version) {
    if ($Version -cnotmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') { throw 'Invalid version.' }
    $expected = @{
        ProductName = 'TrueID'; FileDescription = 'TrueID Identity Agent'
        OriginalFilename = 'net-identity-agent.exe'; InternalName = 'net-identity-agent'
        CompanyName = 'TadeuszWolfGang'; LegalCopyright = 'Copyright (c) 2025-2026 TadeuszWolfGang'
        FileVersion = "$Version.0"; ProductVersion = "$Version.0"
    }
    foreach ($key in $expected.Keys) {
        if ($Info.$key -cne $expected[$key]) { throw "PE VERSIONINFO mismatch: $key" }
    }
    foreach ($kind in 'File','Product') {
        $parts = foreach ($part in 'Major','Minor','Build','Private') { $Info."$kind$($part)Part" }
        if (($parts -join '.') -cne "$Version.0") { throw "Wrong fixed $kind version." }
    }
}

function Assert-DryRun($Result) {
    if ($Result.dry_run_process_closed -isnot [bool] -or !$Result.dry_run_process_closed -or
        $Result.dry_run_native_exit -isnot [int] -or
        !(($Result.dry_run_termination -ceq 'NATURAL_ZERO' -and $Result.dry_run_native_exit -eq 0) -or
          ($Result.dry_run_termination -ceq 'STOP_REQUESTED_SETTLED_SENTINEL' -and $Result.dry_run_native_exit -eq -1))) {
        throw 'Dry-run settlement receipt is invalid.'
    }
}

function Assert-ReleaseIdentity($Context, [string]$Version, [string]$Commit) {
    $repository = 'TadeuszWolfGang/TrueIDv2'
    $ref = "refs/tags/v$Version"
    if ($Context.RUNNER_ENVIRONMENT -cne 'github-hosted' -or
        $Context.GITHUB_REPOSITORY -cne $repository -or
        $Context.GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
        $Context.GITHUB_REF -cne $ref -or $Commit -cnotmatch '^[a-f0-9]{40}$' -or
        $Context.GITHUB_SHA -cne $Commit -or $Context.GITHUB_WORKFLOW_SHA -cne $Commit -or
        $Context.GITHUB_WORKFLOW_REF -cne "$repository/.github/workflows/release.yml@$ref" -or
        $Context.GITHUB_RUN_ID -cnotmatch '^[1-9][0-9]{0,19}$' -or
        $Context.GITHUB_RUN_ATTEMPT -cne '1' -or
        $Context.GITHUB_REF_PROTECTED -cne 'true' -or
        $Context.RELEASE_MODE -cne 'unsigned') {
        throw 'Untrusted release source, workflow or run.'
    }
}

function Assert-CleanEnvironment([string[]]$Names) {
    foreach ($key in $Names) {
        if ($key -match '^(RUSTC($|_)|RUSTFLAGS$|CARGO_(TARGET_|PROFILE_|BUILD_|ENCODED_|CONFIG_|RUSTC)|AWS_LC_|TRUEID_RESOURCE_COMPILER|CC($|_)|CXX($|_)|AR($|_)|CFLAGS($|_)|CXXFLAGS($|_)|LDFLAGS($|_)|CMAKE_TOOLCHAIN_FILE|_?CL_$|CL$|LINK$|_LINK_$|NASMENV)') {
            throw "Build override forbidden: $key"
        }
    }
}

function Assert-NasmObjects([string]$Trace, [string]$OutDir, [string]$Crate) {
    # cc_builder/win_x86_64.rs lists every Windows AMD64 assembly source.
    # Require a fresh, successful assembler invocation for every object.
    $sources = Join-Path $Crate 'builder/cc_builder/win_x86_64.rs'
    $expected = @{}
    foreach ($match in [regex]::Matches([IO.File]::ReadAllText($sources), '"([^"]+\.asm)"')) {
        $path = (Get-PlainItem (Join-Path $Crate "aws-lc/$($match.Groups[1].Value)")).FullName
        $expected.Add($path, [IO.Path]::GetFileNameWithoutExtension($path) + '.obj')
    }
    if ($expected.Count -ne 26) { throw 'Review changed AWS-LC assembly inventory.' }
    $objects = foreach ($line in [IO.File]::ReadAllLines($Trace)) {
        $pair = @($line -split "\t")
        if ($pair.Count -ne 2) { throw 'Invalid NASM record.' }
        $source = (Get-PlainItem $pair[0]).FullName
        $object = Get-PlainItem $pair[1]
        if (!$expected.ContainsKey($source) -or $expected[$source] -cne $object.Name -or
            $object.DirectoryName -ine $OutDir -or !$object.Length) { throw 'Unexpected NASM source/object.' }
        $expected.Remove($source)
        [ordered]@{ name = $object.Name; sha256 = Get-Sha $object.FullName }
    }
    if ($expected.Count -ne 0) { throw 'NASM source evidence is incomplete.' }
    return $objects
}

function Invoke-LifecycleChecks([string]$Application, [string]$Config, [scriptblock]$Observe, [scriptblock]$Run) {
    if (& $Observe) { throw 'TrueIDAgent already exists. Refusing any change.' }
    $configDigest = Get-Sha $config
    $app = if ($Application -match '\s') { '"' + $Application + '"' } else { $Application }
    $expectedCommand = '{0} --config "{1}" service' -f $app,$config
    function Assert-OwnedService($Service) {
        if (!$Service -or $Service.PathName -ine $expectedCommand -or $Service.State -ne 'Stopped') {
            throw 'Service absent, running or ownership uncertain. Refusing to modify it.'
        }
    }
    try {
        $notice = & $Run @('--config',$config,'install')
        $service = & $Observe
        Assert-OwnedService $service
        if ($service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem' -or
            $service.DisplayName -cne 'TrueID Identity Agent') { throw 'Unexpected service configuration.' }
        foreach ($marker in 'WARNING','TrueIDAgent','automatic','LocalSystem','administrator',$config,'queue_path','mTLS','uninstall') {
            if (!$notice.Contains($marker)) { throw "Install notice missing: $marker" }
        }
    } finally {
        $service = & $Observe
        if ($service) {
            Assert-OwnedService $service
            $null = & $Run @('uninstall')
            for ($n=0; $n -lt 30 -and (& $Observe); $n++) { Start-Sleep -Milliseconds 200 }
            if (& $Observe) { throw 'Service removal failed.' }
        }
    }
    if ((Get-Sha $config) -cne $configDigest) { throw 'Config changed during lifecycle.' }
}
