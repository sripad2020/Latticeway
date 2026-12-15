<#
  Latticeway demo - SERVER side (the gateway).

  Run it in one PowerShell window:
      powershell -ExecutionPolicy Bypass -File server.ps1

  What it does, all automatically:
    1. Creates the gateway (keys, TLS certificate, server.toml) the first time.
    2. Approves every client that drops an enrollment request in the exchange folder
       (any number of clients, also while the gateway is running).
    3. Runs the gateway until you press Ctrl-C, with the health and metrics
       endpoint on http://127.0.0.1:9478 (/healthz, /metrics), and with -Portal
       the enrolment website (sign-up, approval, one-time enrolment keys).

  Options:
      -Reset                 delete the demo folder and start from scratch
      -Dir <path>            demo folder (default C:\lw-demo; must match client.ps1)
      -Exchange <path>       folder where requests and capsules are exchanged
                             (default <Dir>\exchange; use a shared folder such as
                             \\server\lw-exchange when clients are on other PCs)
      -Listen <ip:port>      UDP address to listen on (default 127.0.0.1:7443;
                             use 0.0.0.0:7443 to accept other PCs)
      -PublicAddr <host:port>  address clients dial, written into capsules
                             (default: the -Listen address; use the server's LAN IP,
                             DNS name or public/NAT address for other PCs)
      -LocalAddr <host:port> LAN address of this gateway, written into capsules before
                             -PublicAddr (devices try both and keep the first that answers)
      -Services <list>       services granted to each client (default ztop,voquic,messages)
      -Portal                run the enrolment website on -PortalListen (default
                             127.0.0.1:8443) for addresses at -Domain (default example.org);
                             emails are written to gw\portal\outbox (lab mail mode)
      -AllowLabKeys          accept devices created with client.ps1 -LabKeys (no TPM)
      -Lab                   enable the VoQUIC network-impairment lab (testing only)

  Example for a LAN demo (server PC 192.168.1.50):
      server.ps1 -Reset -Listen 0.0.0.0:7443 -PublicAddr 192.168.1.50:7443 -Exchange \\server\lw-exchange
#>
param(
    [string]$Dir = 'C:\lw-demo',
    [string]$Exchange = '',
    [string]$Passphrase = 'demo-passphrase-123',
    [string]$Listen = '127.0.0.1:7443',
    [string]$PublicAddr = '',
    [string]$Services = 'ztop,voquic,messages',
    [string]$LocalAddr = '',
    [switch]$Portal,
    [string]$PortalListen = '127.0.0.1:8443',
    [string]$Domain = 'example.org',
    [switch]$AllowLabKeys,
    [switch]$Lab,
    [switch]$Reset
)
$ErrorActionPreference = 'Continue'

function Find-Exe($name) {
    foreach ($p in @("$PSScriptRoot\$name", "$PSScriptRoot\..\dist\server\$name", "$PSScriptRoot\..\target\release\$name", "$PSScriptRoot\..\dist\cli\$name")) {
        if (Test-Path $p) { return (Resolve-Path $p).Path }
    }
    Write-Host "Cannot find $name next to this script or in dist\server." -ForegroundColor Red
    exit 1
}
$gwExe = Find-Exe 'lwgateway.exe'
if (-not $PublicAddr) { $PublicAddr = $Listen }
if (-not $Exchange) { $Exchange = Join-Path $Dir 'exchange' }

$env:ZT_KEY_PASSPHRASE = $Passphrase
$gwDir = Join-Path $Dir 'gw'
$cfg   = Join-Path $gwDir 'server.toml'

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Fail($text) { Write-Host "FAILED: $text" -ForegroundColor Red; exit 1 }

if ($Reset -and (Test-Path $Dir)) {
    Step "Reset: deleting $Dir"
    Remove-Item $Dir -Recurse -Force
}
New-Item -ItemType Directory -Force $Exchange | Out-Null

# ---------------------------------------------------------------- 1. create gateway
if (-not (Test-Path $cfg)) {
    Step "1. Creating the gateway (listen $Listen, clients dial $PublicAddr)"
    $initArgs = @('init', '--dir', $gwDir, '--name', 'gw-1.demo.local', '--listen', $Listen, '--public-addr', $PublicAddr)
    if ($LocalAddr) { $initArgs += @('--local-addr', $LocalAddr) }
    & $gwExe @initArgs
    if ($LASTEXITCODE) { Fail 'lwgateway init' }

    # ------------------------------------------------------------ demo settings
    $toml = [IO.File]::ReadAllText($cfg)
    $toml = $toml -replace '(?m)^metrics_listen = ""', 'metrics_listen = "127.0.0.1:9478"'
    if ($Lab) { $toml = $toml -replace '(?m)^lab = false', 'lab = true' }
    if ($AllowLabKeys) { $toml = $toml -replace '(?m)^allow_software_device_keys = false', 'allow_software_device_keys = true' }
    if ($Portal) {
        $toml = $toml -replace '(?ms)(\[portal\]\s*\r?\n)enabled = false', '$1enabled = true'
        $toml = $toml -replace '(?m)^listen = "0\.0\.0\.0:8443"', "listen = `"$PortalListen`""
        $toml = $toml -replace '(?m)^organisation = ""', 'organisation = "Demo Organisation"'
        $toml = $toml -replace '(?m)^allowed_email_domains = \[\]', "allowed_email_domains = [`"$Domain`"]"
    }
    [IO.File]::WriteAllText($cfg, $toml, (New-Object Text.UTF8Encoding $false))
    if ($Portal) {
        $host_ = $PortalListen.Split(':')[0]
        & $gwExe portal init-cert -c $cfg --name "localhost,$host_" | Out-Null
        $setup = Get-ChildItem "$PSScriptRoot\*Client*setup.exe", "$PSScriptRoot\..\dist\client\*Client*setup.exe", "$PSScriptRoot\..\client\*Client*setup.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($setup) { Copy-Item $setup.FullName (Join-Path $gwDir 'portal\Latticeway-Client-setup.exe') }
    }
} else {
    Step '1. Gateway already exists, reusing it'
    & $gwExe migrate-config -c $cfg | Out-Null
}
& $gwExe check -c $cfg
if ($LASTEXITCODE) { Fail 'configuration check' }

if ($Listen.StartsWith('0.0.0.0') -or -not $Listen.StartsWith('127.')) {
    $port = $Listen.Split(':')[-1]
    Write-Host "Other PCs connect over UDP $port. If they cannot reach this gateway, allow it (as Administrator):" -ForegroundColor Yellow
    Write-Host "  New-NetFirewallRule -DisplayName 'Latticeway Gateway' -Direction Inbound -Protocol UDP -LocalPort $port -Action Allow" -ForegroundColor Yellow
}

# ---------------------------------------------------------------- 3. approvals
# A background job approves every <name>.request.json that has no newer <name>.capsule.json.
Step "2. Approving clients from $Exchange (services: $Services)"
Write-Host '>>> Open another PowerShell window and run client.ps1 (use -Name teller-02 for a second device) <<<' -ForegroundColor Yellow
$approver = Start-Job -ArgumentList $gwExe, $cfg, $Exchange, $Services, $Passphrase -ScriptBlock {
    param($gwExe, $cfg, $Exchange, $Services, $Passphrase)
    $env:ZT_KEY_PASSPHRASE = $Passphrase
    while ($true) {
        foreach ($req in Get-ChildItem $Exchange -Filter '*.request.json' -ErrorAction SilentlyContinue) {
            $name = $req.Name -replace '\.request\.json$', ''
            $cap = Join-Path $Exchange "$name.capsule.json"
            if (-not (Test-Path $cap) -or $req.LastWriteTime -gt (Get-Item $cap).LastWriteTime) {
                Start-Sleep -Milliseconds 500
                $out = & $gwExe approve -c $cfg --request $req.FullName --services $Services -o $cap 2>&1
                "[approval] $name : $out"
            }
        }
        Start-Sleep -Seconds 1
    }
}

if ($Portal) {
    Step "Enrolment website: https://$PortalListen  (lab certificate: the browser warns once)"
    Write-Host "  Sign up with an address @$Domain; the code is in $gwDir\portal\outbox (newest .eml)." -ForegroundColor Yellow
    Write-Host "  Approve from another window:  & '$gwExe' portal list -c '$cfg'" -ForegroundColor Yellow
    Write-Host "                                & '$gwExe' portal approve -c '$cfg' <email>" -ForegroundColor Yellow
    Write-Host "  Then: client.ps1 -Name <device> -EnrolKey <key from the page>" -ForegroundColor Yellow
}
Write-Host "Send a notice to every device:  & '$gwExe' notify -c '$cfg' --title 'Hello' --body 'Welcome to Latticeway' --require-ack" -ForegroundColor DarkGray

# ---------------------------------------------------------------- 3. run gateway
Step "3. Gateway running on $Listen  (Ctrl-C to stop)"
Write-Host "Live status from another window:  & '$gwExe' status -c '$cfg'" -ForegroundColor DarkGray
Write-Host "Health:  & '$gwExe' health -c '$cfg'     Metrics: http://127.0.0.1:9478/metrics" -ForegroundColor DarkGray
Write-Host "Or manage it in the Latticeway Gateway Console: open $gwDir" -ForegroundColor DarkGray
$gw = Start-Process -FilePath $gwExe -ArgumentList 'run', '-c', "`"$cfg`"" -NoNewWindow -PassThru
try {
    while (-not $gw.HasExited) {
        Receive-Job $approver | ForEach-Object { Write-Host $_ -ForegroundColor Green }
        Start-Sleep -Seconds 1
    }
} finally {
    Stop-Job $approver -ErrorAction SilentlyContinue; Remove-Job $approver -Force -ErrorAction SilentlyContinue
    if (-not $gw.HasExited) { Stop-Process -Id $gw.Id -Force -ErrorAction SilentlyContinue }
    Write-Host "`nGateway stopped." -ForegroundColor Cyan
}
