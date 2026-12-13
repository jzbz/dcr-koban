# Fails if a Windows binary imports the Visual C++ runtime (VCRUNTIME140 / MSVCP140).
#
#   pwsh packaging/windows-imports.ps1 target\release\dcr-koban.exe

param(
    [Parameter(Mandatory = $true)]
    [string] $Binary,

    [string] $Dumpbin
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
    Write-Output "::error::no binary at $Binary"
    exit 1
}

if (-not $Dumpbin) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) {
        Write-Output "::error::no vswhere.exe at $vswhere, so dumpbin cannot be found"
        exit 1
    }
    $Dumpbin = & $vswhere -latest -products * `
        -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Select-Object -First 1
    if (-not $Dumpbin) {
        Write-Output "::error::vswhere found no dumpbin.exe in any Visual Studio installation"
        exit 1
    }
}

$output = & $Dumpbin /nologo /dependents $Binary
if ($LASTEXITCODE -ne 0) {
    $output | Write-Output
    Write-Output "::error::dumpbin failed with $LASTEXITCODE reading $Binary"
    exit 1
}

$imports = @($output | ForEach-Object {
    if ($_ -match '^\s+(\S+\.dll)\s*$') { $Matches[1] }
})

if ($imports.Count -eq 0) {
    $output | Write-Output
    Write-Output "::error::read no imports from $Binary; dumpbin's output was not understood"
    exit 1
}

Write-Output "$Binary imports:"
$imports | ForEach-Object { Write-Output "  $_" }

$runtime = @($imports | Where-Object { $_ -match '^(vcruntime140|msvcp140)' })
if ($runtime.Count -gt 0) {
    Write-Output "::error::$Binary imports the Visual C++ runtime: $($runtime -join ', ')"
    Write-Output "::error::Build with RUSTFLAGS='-C target-feature=+crt-static' so it starts on clean Windows installs."
    exit 1
}

Write-Output "No Visual C++ runtime imports."
