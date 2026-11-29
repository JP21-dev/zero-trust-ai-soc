<#
.SYNOPSIS
  Encrypted backup of the SOC Hub: passkeys, audit log, history, releases, secrets and .env.

.DESCRIPTION
  Copies the Hub's data out of the running container, adds secrets\*.txt and .env,
  and writes one AES-256 encrypted file (see orchestrator/app/backup.py). Encryption
  runs in a throwaway container with no network. The unencrypted copy only ever sits
  in your own temp folder and is deleted at the end.

  The passphrase is in secrets\backup_passphrase.txt, created on the first run. Save
  it in your password manager too: if this machine dies, you need it to restore.

  The default destination is OneDrive\SOC-Backups, so a copy leaves this machine.
  The Detective's memory (ChromaDB) isn't included; it rebuilds itself.

.PARAMETER Destination
  Folder for the backups. Default: OneDrive\SOC-Backups (or .\backups without OneDrive).

.PARAMETER Keep
  How many backups to keep. Default 14.

.PARAMETER Register
  Also schedule it daily at 03:30 (runs when you're signed in, since Docker Desktop
  needs that; a missed run happens at the next sign-in).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tools\backup-hub.ps1 -Register
#>
[CmdletBinding()]
param(
    [string]$Destination,
    [int]$Keep = 14,
    [switch]$Register,
    [string]$Container = "soc-orchestrator"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$image = "soc-orchestrator:local"
if (-not $Destination) {
    $Destination = if ($env:OneDrive -and (Test-Path $env:OneDrive)) { Join-Path $env:OneDrive "SOC-Backups" } else { Join-Path $root "backups" }
}
$passFile = Join-Path $root "secrets\backup_passphrase.txt"

if (-not (Test-Path $passFile)) {
    $bytes = [byte[]]::new(24); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pass = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    Set-Content -NoNewline -Encoding ascii -LiteralPath $passFile -Value $pass
    Write-Host ""
    Write-Host "New backup passphrase (also saved in secrets\backup_passphrase.txt):" -ForegroundColor Magenta
    Write-Host "  $pass"
    Write-Host "Save it in your password manager now. Without it, the backups can't be restored." -ForegroundColor Magenta
    Write-Host ""
}

if ($Register) {
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument (
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$($MyInvocation.MyCommand.Path)`" -Destination `"$Destination`" -Keep $Keep")
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName "SOC Hub backup" -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At 3:30am) `
        -Settings $settings -Principal (New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive) -Force | Out-Null
    Write-Host "Scheduled daily at 03:30 as 'SOC Hub backup'. Running one now..."
}

docker info *> $null
if ($LASTEXITCODE) { throw "Docker isn't running, so there's nothing to back up." }
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$stage = Join-Path $env:TEMP ("socbak-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    docker cp "${Container}:/var/lib/soc" (Join-Path $stage "data") | Out-Null
    if ($LASTEXITCODE) { throw "Couldn't copy the Hub's data out of the container (is it running?)." }
    New-Item -ItemType Directory -Path (Join-Path $stage "secrets") | Out-Null
    Get-ChildItem (Join-Path $root "secrets") -Filter *.txt | Where-Object Name -ne "backup_passphrase.txt" |
        Copy-Item -Destination (Join-Path $stage "secrets")
    if (Test-Path (Join-Path $root ".env")) { Copy-Item (Join-Path $root ".env") (Join-Path $stage ".env") }
    $name = "soc-hub-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".socbak"
    docker run --rm --network none -w /srv -v "${stage}:/in:ro" -v "${Destination}:/out" -v "${passFile}:/pass:ro" `
        --entrypoint python $image -m app.backup create --src /in --out "/out/$name" --passfile /pass
    if ($LASTEXITCODE) { throw "Encryption failed (exit $LASTEXITCODE)." }
    Get-ChildItem $Destination -Filter "soc-hub-*.socbak" | Sort-Object LastWriteTime -Descending |
        Select-Object -Skip $Keep | Remove-Item -Force
    Write-Host "Saved $Destination\$name" -ForegroundColor Green
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
