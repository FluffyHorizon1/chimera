<#
.SYNOPSIS
  Reference install of the Chimera sensor and shipper as Windows services (best-effort platform, docs/DEPLOYMENT.md).

.DESCRIPTION
  Run in an elevated PowerShell on the host. Reference only: it is not published, not run by CI, and it does not
  download anything. You supply the two program files and a WinSW service wrapper executable (https://github.com/winsw/winsw).
  It installs both services under virtual service accounts (never LocalSystem), creates the data folders with
  owner-only permissions, and does not start anything: edit the two configuration files first (loopback listeners
  stay the default; see docs/DEPLOYMENT.md and docs/OPERATIONS.md).

.PARAMETER Wrapper
  Path to the WinSW executable (for example WinSW-x64.exe). It is copied, once per service, next to the service XML.

.PARAMETER Programs
  Folder that contains chimera-sensor.exe and chimera-ship.exe (copied to C:\Program Files\Chimera).

.PARAMETER SkipShipper
  Install only the sensor.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Wrapper,
    [Parameter(Mandatory = $true)][string]$Programs,
    [switch]$SkipShipper
)

$ErrorActionPreference = 'Stop'

$system32 = Join-Path $env:SystemRoot 'System32'
$icacls = Join-Path $system32 'icacls.exe'
$sc = Join-Path $system32 'sc.exe'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$programDir = 'C:\Program Files\Chimera'
$dataDir = 'C:\ProgramData\Chimera'
$services = @('chimera-sensor')
if (-not $SkipShipper) { $services += 'chimera-ship' }

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

# 1. Program files and the service wrappers (read-only for the service accounts, as Program Files is).
New-Item -ItemType Directory -Force -Path $programDir, "$programDir\svc" | Out-Null
foreach ($name in $services) {
    Copy-Item -LiteralPath (Join-Path $Programs "$name.exe") -Destination "$programDir\$name.exe" -Force
    Copy-Item -LiteralPath $Wrapper -Destination "$programDir\svc\$name.exe" -Force
    Copy-Item -LiteralPath (Join-Path $here "winsw\$name.xml") -Destination "$programDir\svc\$name.xml" -Force
}

# 2. Data folders. Each program resets its own state and spool folders to owner-only ACLs at every start; these
#    grants only let the service account in (inheritance from C:\ProgramData is removed).
$layout = @{
    'chimera-sensor' = @('sensor', 'sensor\state', 'sensor\spool', 'sensor\logs')
    'chimera-ship'   = @('ship', 'ship\ship-state', 'ship\logs')
}
foreach ($name in $services) {
    foreach ($sub in $layout[$name]) { New-Item -ItemType Directory -Force -Path "$dataDir\$sub" | Out-Null }
}

# 3. Install the services, then give them virtual accounts. The accounts exist only once the services do.
foreach ($name in $services) {
    Invoke-Native "$programDir\svc\$name.exe" @('install')
    Invoke-Native $sc @('config', $name, 'obj=', "NT SERVICE\$name", 'start=', 'demand')
    Invoke-Native $sc @('failure', $name, 'reset=', '3600', 'actions=', 'restart/10000/restart/30000/restart/60000')
}

# 4. Permissions: the service account and Administrators only; nothing for Users or Everyone.
foreach ($name in $services) {
    $top = if ($name -eq 'chimera-sensor') { "$dataDir\sensor" } else { "$dataDir\ship" }
    Invoke-Native $icacls @($top, '/inheritance:r', '/grant:r', "NT SERVICE\${name}:(OI)(CI)M",
        '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/Q')
}
if (-not $SkipShipper) {
    # The shipper reads the sensor's spool and sensor-id (not signing-key); the sensor reads the shipper's cursor.
    # Run with share_with_group = true in both configuration files so the programs keep these grants.
    Invoke-Native $icacls @("$dataDir\sensor", '/grant', 'NT SERVICE\chimera-ship:(RX)', '/Q')
    Invoke-Native $icacls @("$dataDir\sensor\state", '/grant', 'NT SERVICE\chimera-ship:(RX)', '/Q')
    Invoke-Native $icacls @("$dataDir\sensor\spool", '/grant', 'NT SERVICE\chimera-ship:(OI)(CI)R', '/Q')
    Invoke-Native $icacls @("$dataDir\ship", '/grant', 'NT SERVICE\chimera-sensor:(RX)', '/Q')
    Invoke-Native $icacls @("$dataDir\ship\ship-state", '/grant', 'NT SERVICE\chimera-sensor:(OI)(CI)R', '/Q')
}

Write-Host @"
Installed: $($services -join ', '). Nothing has been started.

Next:
  1. Copy chimera.example.toml to $dataDir\sensor\chimera.toml and set [sensor] state_dir, [spool] dir and
     ship_state_dir to the folders above, and share_with_group = true (when the shipper is installed).
     Keep every listen address on loopback unless the exposure decision (docs/OPERATIONS.md) says otherwise.
  2. For the shipper, copy chimera-ship.example.toml to $dataDir\ship\chimera-ship.toml, set its folders and
     certificate paths, and restrict the TLS client key to NT SERVICE\chimera-ship (inheritance off).
  3. After the sensor has started once, grant NT SERVICE\chimera-ship Read on $dataDir\sensor\state\sensor-id only.
  4. Start the services: Start-Service chimera-sensor, chimera-ship.
  5. Apply the Windows Firewall rules in docs/DEPLOYMENT.md (Egress control).
"@
