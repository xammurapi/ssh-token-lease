# SSH_ASKPASS helper: prints the cached Rutoken PIN.
# Uses raw DPAPI (System.Security assembly) - no PowerShell modules needed.
# Fails (no output, exit 1) if the PIN was not cached or has expired (3 hours).

$ttlHours = 3
$pinFile  = Join-Path $env:TEMP "rutoken-pin.dat"

if (-not (Test-Path $pinFile)) { exit 1 }
if ((Get-Item $pinFile).LastWriteTime -lt (Get-Date).AddHours(-$ttlHours)) { exit 1 }

Add-Type -AssemblyName System.Security
$bytes = [IO.File]::ReadAllBytes($pinFile)
$plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $bytes, $null,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
try {
    [Console]::Out.Write([Text.Encoding]::UTF8.GetString($plainBytes))
} finally {
    [Array]::Clear($plainBytes, 0, $plainBytes.Length)
}
