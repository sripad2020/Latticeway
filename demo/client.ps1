<#
  Latticeway demo - CLIENT side (a staff device).

  Run it in a second PowerShell window (server.ps1 should be running in the first):
      powershell -ExecutionPolicy Bypass -File client.ps1
  A second device (to try files between colleagues and calls) in a third window:
      powershell -ExecutionPolicy Bypass -File client.ps1 -Name teller-02

  What it does, all automatically:
    1. Creates this device's identity and enrollment request the first time.
    2. Hands the request to the server and waits for the capsule, then imports it.
    3. Connects and pings the gateway (post-quantum session).
    4. Sends a test file to the gateway and checks the signed receipt.
    5. Device to device: if another demo device is online, sends it a file
       (end-to-end encrypted; that device's window asks to accept it), and an
       end-to-end encrypted message; shows notices and messages for this device.
    6. Stays online, ready to receive files from colleagues, until Ctrl-C.

  The device key is created in this PC's TPM 2.0 chip (use -LabKeys on a PC
  without TPM; the server then needs -AllowLabKeys).

  Options:
      -Name <device>         device name (default teller-01); one folder per device
      -Reset                 delete this device's identity and enroll again
      -Dir <path>            demo folder (default C:\lw-demo; must match server.ps1)
      -Exchange <path>       where requests and capsules are exchanged (must match server.ps1)
      -Gateway <host:port>   dial this address instead of the ones in the capsule
                             (e.g. 192.168.1.50:7443 when the gateway is another PC)
      -EnrolKey <ztenrol1:…> enrol with the key from the enrolment website instead of
                             exchanging files with server.ps1
      -LabKeys               software device key instead of the TPM (labs only)
#>
param(
    [string]$Name = 'teller-01',
    [string]$Dir = 'C:\lw-demo',
    [string]$Exchange = '',
    [string]$Gateway = '',
    [string]$Passphrase = 'demo-passphrase-123',
    [string]$EnrolKey = '',
    [switch]$LabKeys,
    [switch]$Reset
)
$ErrorActionPreference = 'Continue'

function Find-Exe($exe) {
    foreach ($p in @("$PSScriptRoot\$exe", "$PSScriptRoot\..\dist\client\$exe", "$PSScriptRoot\..\target\release\$exe", "$PSScriptRoot\..\dist\cli\$exe")) {
        if (Test-Path $p) { return (Resolve-Path $p).Path }
    }
    Write-Host "Cannot find $exe next to this script or in dist\client." -ForegroundColor Red
    exit 1
}
$clExe = Find-Exe 'lwclient.exe'
if (-not $Exchange) { $Exchange = Join-Path $Dir 'exchange' }

$env:ZT_KEY_PASSPHRASE = $Passphrase
if ($Gateway) { $env:ZT_SERVER_ADDR = $Gateway }
$clDir   = Join-Path (Join-Path $Dir 'clients') $Name
$cfg     = Join-Path $clDir 'client.toml'
$request = Join-Path $Exchange "$Name.request.json"
$capsule = Join-Path $Exchange "$Name.capsule.json"

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Fail($text) { Write-Host "FAILED: $text" -ForegroundColor Red; exit 1 }
function Show($lines) {
    # Print native output; skip blank stderr lines that PowerShell turns into "RemoteException".
    $lines | ForEach-Object { "$_" } | Where-Object { $_.Trim() -and $_ -ne 'System.Management.Automation.RemoteException' } |
        ForEach-Object { Write-Host "  $_" }
}
function Result($ok, $text) {
    if ($ok) { Write-Host "  PASS  $text" -ForegroundColor Green }
    else     { Write-Host "  FAIL  $text" -ForegroundColor Red; $script:failures++ }
}
$failures = 0

if ($Reset) {
    Step "Reset: deleting the identity of $Name"
    $devFile = Join-Path $clDir 'device.json'
    if (Test-Path $devFile) {
        $dev = Get-Content $devFile -Raw | ConvertFrom-Json
        if ($dev.kind -eq 'tpm' -and $dev.key_name) {
            certutil -csp "Microsoft Platform Crypto Provider" -user -delkey "$($dev.key_name)" | Out-Null
            Write-Host "  removed the device key from the TPM"
        }
    }
    Remove-Item $clDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $request, $capsule -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force $Exchange | Out-Null

# ---------------------------------------------------------------- 1. identity
if (-not (Test-Path $cfg)) {
    Step "1. Creating device identity `"$Name`""
    & $clExe init --dir $clDir --name $Name --device-key $(if ($LabKeys) { 'software' } else { 'tpm' })
    if ($LASTEXITCODE) { Fail 'lwclient init (no TPM 2.0? use -LabKeys, and -AllowLabKeys on the server)' }
    Remove-Item $capsule -Force -ErrorAction SilentlyContinue
    if (-not $EnrolKey) {
        Copy-Item (Join-Path $clDir 'enrollment-request.json') $request -Force
        Write-Host "Enrollment request handed to the server ($request)."
    }
} else {
    Step "1. Device identity `"$Name`" already exists, reusing it"
}

# ---------------------------------------------------------------- 2. capsule
$installed = Join-Path $clDir 'capsule.json'
$needImport = (-not (Test-Path $installed)) -or
              ((Test-Path $capsule) -and ((Get-Item $capsule).LastWriteTime -gt (Get-Item $installed).LastWriteTime))
if ($EnrolKey -and -not (Test-Path $installed)) {
    Step '2. Enrolling with the key from the enrolment website'
    & $clExe enrol-key -c $cfg $EnrolKey
    if ($LASTEXITCODE) { Fail 'lwclient enrol-key' }
} elseif ($needImport) {
    Step '2. Waiting for the server to approve us (is server.ps1 running?)'
    while (-not (Test-Path $capsule)) { Start-Sleep -Seconds 1 }
    Start-Sleep -Seconds 1
    & $clExe import -c $cfg --capsule $capsule
    if ($LASTEXITCODE) { Fail 'lwclient import' }
} else {
    Step '2. Capsule already installed'
}
$services = (Get-Content $installed -Raw | ConvertFrom-Json).services

# ---------------------------------------------------------------- 3. ping
Step '3. Connecting to the gateway'
$ok = $false
for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
    $out = & $clExe ping -c $cfg 2>&1
    if ($LASTEXITCODE -eq 0) { $ok = $true; Show $out }
    else { if ($i -eq 0) { Write-Host '  gateway not reachable yet, retrying...' }; Start-Sleep -Seconds 2 }
}
if (-not $ok) { Show $out; Fail 'could not connect to the gateway (is server.ps1 running? UDP reachable?)' }
Result $true 'post-quantum session established'

# ---------------------------------------------------------------- 4. file to the gateway
$file = Join-Path $clDir 'statement.txt'
"Account 4411 statement from $Name, generated $(Get-Date -Format s)" | Set-Content -Encoding ascii $file
if ($services -contains 'ztop') {
    Step '4. Sending a test file to the gateway'
    $out = & $clExe send -c $cfg $file 2>&1
    Show $out
    Result ($LASTEXITCODE -eq 0 -and "$out" -match 'receipt verified') 'file stored on gateway with verified receipt'
} else {
    Step '4. File transfer not granted to this device; skipped'
}

# ---------------------------------------------------------------- 5. device to device
if ($services -contains 'ztop') {
    Step '5. Files between colleagues (ZTOP Direct, end-to-end encrypted)'
    $peers = & $clExe peers -c $cfg 2>&1
    Show $peers
    $online = $peers | ForEach-Object { "$_" } | Where-Object { $_ -match '^zt1\S+\s+(\S+)\s+online$' } | ForEach-Object { ($_ -split '\s+')[1] }
    $target = $online | Select-Object -First 1
    if ($target) {
        Write-Host "  Sending a file to $target; accept it in $target's window..." -ForegroundColor Yellow
        $out = & $clExe send -c $cfg --to $target $file 2>&1
        Show $out
        Result ($LASTEXITCODE -eq 0 -and "$out" -match 'delivered') "file delivered to $target, receipt signed by $target's device"
    } else {
        Write-Host "  No other device online. Run 'client.ps1 -Name teller-02' in another window to try this." -ForegroundColor DarkGray
    }
}

if ($services -contains 'messages' -and $target) {
    Step "5b. End-to-end encrypted message to $target"
    $out = & $clExe message -c $cfg --to $target "Hello from $Name at $(Get-Date -Format t). This message was encrypted on my computer for yours." 2>&1
    Show $out
    Result ($LASTEXITCODE -eq 0) "message encrypted for $target and handed to the gateway"
}
Step '5c. Notices and messages for this device'
Show (& $clExe messages -c $cfg --wait 2 --read 2>&1)

Write-Host ''
if ($failures) { Write-Host "$failures check(s) failed." -ForegroundColor Red }
else           { Write-Host 'All checks passed.' -ForegroundColor Green }

# ---------------------------------------------------------------- 6. stay online
Step "6. $Name is online  -  Ctrl-C to disconnect"
if ($services -contains 'voquic') {
    Write-Host 'Calls: in another window run' -ForegroundColor Yellow
    Write-Host "  & '$clExe' call -c '$cfg' --new          (prints a room code to share)"
    Write-Host "  & '$clExe' call -c '$cfg' <room code>    (join a room; /help inside)"
    Write-Host '  or use Calls in the Latticeway Client app.'
}
Write-Host 'Messages: in another window run' -ForegroundColor Yellow
Write-Host "  & '$clExe' messages -c '$cfg'                 (notices and messages; ack <id> to confirm a notice)"
Write-Host "  & '$clExe' message -c '$cfg' --to <name> `"text`""
if ($services -contains 'ztop') {
    Write-Host 'Files from colleagues: you will be asked to accept each one.' -ForegroundColor Yellow
    & $clExe receive -c $cfg --dir (Join-Path $clDir 'received')
}
