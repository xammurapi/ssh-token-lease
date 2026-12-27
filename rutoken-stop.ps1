# Revoke access: delete the cached PIN. New ssh logins will fail until
# rutoken-start.cmd is run again. (Existing connections are not killed.)

$pinFile = Join-Path $env:TEMP "rutoken-pin.dat"
Remove-Item $pinFile -ErrorAction SilentlyContinue
Write-Host "PIN cache deleted. Token access revoked for new connections."
