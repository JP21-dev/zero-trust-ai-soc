<#
.SYNOPSIS
  Restore the SOC Hub from an encrypted backup made by backup-hub.ps1.

.DESCRIPTION
  1. Decrypts the backup into a temp folder (asks for the passphrase if
     secrets\backup_passphrase.txt isn't there).
  2. Puts back secrets\*.txt and .env (the current ones are kept as *.before-restore).
  3. Stops the Hub, copies the data into its volume, and starts it again.

  Run it from a normal PowerShell on the Hub after `docker compose up -d` has created
  the containers at least once (on a new machine: clone, add .env, compose up, restore).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\tools\restore-hub.ps1 -File "$env:OneDrive\SOC-Backups\soc-hub-20261128-033000.socbak"
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$File, [string]$Container = "soc-orchestrator")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$image = "soc-orchestrator:local"
$File = (Resolve-Path $File).Path
$passFile = Join-Path $root "secrets\backup_passphrase.txt"
$tempPass = $null
if (-not (Test-Path $passFile)) {
    $sec = Read-Host "Backup passphrase" -AsSecureString
    $tempPass = Join-Path $env:TEMP ("socpass-" + [guid]::NewGuid().ToString("N"))
    [IO.File]::WriteAllText($tempPass, [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)))
    $passFile = $tempPass
}
# Find the Hub's data volume first, so nothing is changed if it isn't there.
# (JSON, not a --format template: Windows PowerShell mangles quotes in native arguments.)
$mounts = docker inspect $Container --format "{{json .Mounts}}" | ConvertFrom-Json
$volume = ($mounts | Where-Object { $_.Destination -eq "/var/lib/soc" } | Select-Object -First 1).Name
if (-not $volume) { throw "Can't find the Hub's data volume; run 'docker compose up -d' once first." }
$out = Join-Path $env:TEMP ("socrestore-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $out | Out-Null
try {
    docker run --rm --network none -w /srv -v "$(Split-Path $File):/in:ro" -v "${out}:/out" -v "${passFile}:/pass:ro" `
        --entrypoint python $image -m app.backup restore --file "/in/$(Split-Path $File -Leaf)" --out /out --passfile /pass
    if ($LASTEXITCODE) { throw "Couldn't decrypt the backup (wrong passphrase, or a damaged file)." }

    foreach ($f in Get-ChildItem (Join-Path $out "secrets") -Filter *.txt) {
        $dest = Join-Path $root "secrets\$($f.Name)"
        if (Test-Path $dest) { Copy-Item $dest "$dest.before-restore" -Force }
        Copy-Item $f.FullName $dest -Force
    }
    if (Test-Path (Join-Path $out ".env")) {
        if (Test-Path (Join-Path $root ".env")) { Copy-Item (Join-Path $root ".env") (Join-Path $root ".env.before-restore") -Force }
        Copy-Item (Join-Path $out ".env") (Join-Path $root ".env") -Force
    }

    docker stop $Container | Out-Null
    docker run --rm --network none --user 0 -v "${volume}:/dst" -v "$(Join-Path $out 'data'):/src:ro" --entrypoint sh $image `
        -c "cp -a /src/. /dst/ && chown -R 10001:10001 /dst"
    if ($LASTEXITCODE) { throw "Copying the data into the volume failed." }
    docker start $Container | Out-Null
    Write-Host "Restored. The Hub is starting with the backed-up passkeys, history and secrets." -ForegroundColor Green
} finally {
    Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
    if ($tempPass) { Remove-Item -LiteralPath $tempPass -Force -ErrorAction SilentlyContinue }
}
