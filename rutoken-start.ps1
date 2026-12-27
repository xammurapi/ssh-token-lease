# Open a temporary PKCS#11 SSH session: verify PIN against the token,
# then cache it DPAPI-encrypted (CurrentUser) for 3 hours.
# Keep TTL in sync with rutoken-askpass.ps1.

param(
    [string]$Slot = "",
    [string]$DllPath = "C:\Windows\System32\rtPKCS11ECP.dll",
    [string]$Pkcs11ToolPath = "C:\Program Files\OpenSC Project\OpenSC\tools\pkcs11-tool.exe"
)

$pinFile = Join-Path $env:TEMP "rutoken-pin.dat"
$ttl     = 3   # hours (keep in sync with rutoken-askpass.ps1)
$askpass = Join-Path $PSScriptRoot "rutoken-askpass.cmd"

# 0. Pre-flight checks
if (-not (Test-Path $DllPath)) {
    Write-Host "ERROR: PKCS#11 library not found: $DllPath" -ForegroundColor Red
    Write-Host "Install Rutoken drivers / PKCS#11 library (x64) or pass -DllPath <path>." -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Path $Pkcs11ToolPath)) {
    Write-Host "ERROR: pkcs11-tool.exe not found: $Pkcs11ToolPath" -ForegroundColor Red
    Write-Host "Install OpenSC (x64) so the PIN can be verified before caching, or pass -Pkcs11ToolPath <path>." -ForegroundColor Yellow
    exit 1
}

# 1. Check the token is visible to OpenSSH
$global:LASTEXITCODE = 1
& ssh-keygen -D $DllPath > $null 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Token not visible to ssh-keygen. Is it inserted and SCardSvr running?" -ForegroundColor Red
    exit 1
}

# 2. Ask the PIN once (hidden input)
$sec = Read-Host "Enter Rutoken PIN" -AsSecureString
if ($null -eq $sec -or $sec.Length -eq 0) {
    Write-Host "ERROR: Empty PIN." -ForegroundColor Red
    exit 1
}
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $pin = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

# 3. Verify the PIN against the token BEFORE caching
#    (prevents caching a typo that would burn the retry counter on agent calls)
$p11Args = @("--module", $DllPath)
if ($Slot -ne "") {
    $p11Args += @("--slot", $Slot)
}
$p11Args += @("--login", "--pin", $pin, "--list-objects")

$global:LASTEXITCODE = 1
$p11Out = & $Pkcs11ToolPath @p11Args 2>&1
$verifyExit = $LASTEXITCODE

if ($verifyExit -ne 0) {
    $pin = $null
    Write-Host "ERROR: PIN verification failed (wrong PIN or wrong slot). Cache NOT created." -ForegroundColor Red
    $errLines = $p11Out | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() }
    if ($errLines) {
        Write-Host ("Details: " + ($errLines -join "; ")) -ForegroundColor Yellow
    }
    Write-Host "Check remaining PIN attempts in Rutoken Control Center before retrying." -ForegroundColor Yellow
    exit 1
}
Write-Host "PIN verified against token." -ForegroundColor Green

# 4. Cache PIN DPAPI-encrypted (CurrentUser) as raw bytes
Add-Type -AssemblyName System.Security
$plainBytes = [Text.Encoding]::UTF8.GetBytes($pin)
$pin = $null
try {
    $enc = [System.Security.Cryptography.ProtectedData]::Protect(
        $plainBytes, $null,
        [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
} finally {
    [Array]::Clear($plainBytes, 0, $plainBytes.Length)
}
[IO.File]::WriteAllBytes($pinFile, $enc)

# 5. Report the window
$from = Get-Date
$to   = $from.AddHours($ttl)
Write-Host ""
Write-Host ("Session activated: {0:dd.MM.yyyy HH:mm}   expires: {1:dd.MM.yyyy HH:mm}" -f $from, $to) -ForegroundColor Green

# 6. Agent cheat sheet
Write-Host @"

-------------------------- AGENT CHEAT SHEET --------------------------------
cmd.exe:
  set "SSH_ASKPASS=$askpass" && set "SSH_ASKPASS_REQUIRE=force" && ssh -I "$DllPath" -o ConnectTimeout=15 user@<HOST> "<command>"

PowerShell:
  `$env:SSH_ASKPASS="$askpass"; `$env:SSH_ASKPASS_REQUIRE="force"
  ssh -I "$DllPath" -o ConnectTimeout=15 user@<HOST> "<command>"

Rules:
 - do NOT add -o IdentitiesOnly=yes (breaks PKCS#11 in Win32-OpenSSH)
 - "Permission denied" / "PKCS#11 login failed" = window expired or token
   unplugged -> ask owner to run rutoken-start.cmd; do NOT retry in a loop
 - run ssh calls SEQUENTIALLY (one hardware token); batch long jobs
 - scp does not work with PKCS#11 token: transfer files via pipe
   ssh ... "cat > /tmp/file" < local  /  ssh ... "cat /remote" > local
 - window expires at $($to.ToString('HH:mm')) or on rutoken-stop.cmd / reboot
-----------------------------------------------------------------------------
"@
