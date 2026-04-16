#Requires -Version 3.0
<#
.SYNOPSIS
    IIS Diagnostic Tool - Standalone diagnostic tool for IIS applications
.DESCRIPTION
    Checks IIS installation, websites, application pools, SSL certificates,
    event logs, disk space, and other common IIS issues. Generates an HTML report.
.NOTES
    Run as Administrator for full diagnostics.
    No additional components required - uses built-in Windows features.
#>

param(
    [string]$ReportPath = "",
    [bool]$OpenReport = $true
)

# Resolve report output path – prefer Desktop, fall back to script directory
if (-not $ReportPath) {
    $desktopPath = [Environment]::GetFolderPath("Desktop")
    if ($desktopPath -and (Test-Path $desktopPath -ErrorAction SilentlyContinue)) {
        $ReportPath = "$desktopPath\IIS-Diagnostic-Report.html"
    } else {
        $ReportPath = "$PSScriptRoot\IIS-Diagnostic-Report.html"
    }
}

# ─────────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────────

function Get-StatusBadge {
    param([string]$Status)
    switch ($Status.ToLower()) {
        { $_ -in "started","running","ok","healthy","valid","pass" } {
            return "<span class='badge badge-ok'>$Status</span>"
        }
        { $_ -in "stopped","error","failed","critical","expired","fail" } {
            return "<span class='badge badge-error'>$Status</span>"
        }
        { $_ -in "warning","expiring soon","unknown","disabled" } {
            return "<span class='badge badge-warn'>$Status</span>"
        }
        default {
            return "<span class='badge badge-info'>$Status</span>"
        }
    }
}

function Get-IssueRow {
    param([string]$Severity, [string]$Category, [string]$Message, [string]$Detail = "")
    $icon = switch ($Severity) {
        "Critical" { "&#10060;" }
        "Warning"  { "&#9888;" }
        "Info"     { "&#8505;" }
        default    { "&#8505;" }
    }
    $cls = switch ($Severity) {
        "Critical" { "row-critical" }
        "Warning"  { "row-warning" }
        default    { "row-info" }
    }
    return "<tr class='$cls'><td>$icon $Severity</td><td>$Category</td><td>$Message</td><td>$Detail</td></tr>"
}

function Get-ACLStatus {
    param([string]$Path, [string]$Account)
    if (-not (Test-Path $Path -ErrorAction SilentlyContinue)) { return "Path Not Found" }
    try {
        $acl    = Get-Acl -Path $Path -ErrorAction Stop
        $matched = $acl.Access | Where-Object {
            $_.IdentityReference.ToString() -like "*$Account*" -and
            $_.AccessControlType -eq "Allow"
        }
        if ($matched) {
            $rights = ($matched | ForEach-Object { $_.FileSystemRights.ToString() }) -join " | "
            return "Granted: $rights"
        }
        return "Not in ACL"
    } catch {
        return "Cannot read ACL"
    }
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ─────────────────────────────────────────────
# DATA COLLECTION
# ─────────────────────────────────────────────

$issues        = [System.Collections.Generic.List[string]]::new()
$isAdmin       = Test-IsAdmin
$reportDate    = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$computerName  = $env:COMPUTERNAME
$osInfo        = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$osCaption     = if ($osInfo) { $osInfo.Caption } else { "Unknown" }

# ── 1. IIS Feature Check ──────────────────────
$iisInstalled  = $false
$iisVersion    = "Not Installed"
$iisFeatureRows = ""

# Always check the registry first — works without elevation
$iisRegPath = "HKLM:\SOFTWARE\Microsoft\InetStp"
if (Test-Path $iisRegPath) {
    $iisReg = Get-ItemProperty -Path $iisRegPath -ErrorAction SilentlyContinue
    if ($iisReg) {
        $iisVersion   = "$($iisReg.VersionString) (Build $($iisReg.BuildVersion))"
        $iisInstalled = $true
    }
}

try {
    $iisFeatures = Get-WindowsOptionalFeature -Online -ErrorAction Stop |
        Where-Object { $_.FeatureName -like "IIS*" -or $_.FeatureName -like "*WebServer*" }

    if ($iisFeatures) {
        $iisInstalled = $true
        foreach ($f in $iisFeatures) {
            $stateCell = Get-StatusBadge -Status $f.State
            $iisFeatureRows += "<tr><td>$($f.FeatureName)</td><td>$stateCell</td></tr>"
        }
    }
} catch {
    $iisFeatureRows = "<tr><td colspan='2'><em>Could not enumerate Windows features (requires elevation)</em></td></tr>"
}

if (-not $iisInstalled) {
    $issues.Add((Get-IssueRow "Critical" "IIS Installation" "IIS does not appear to be installed on this system." ""))
}

# ── 2. Windows Services ──────────────────────
$serviceChecks = @("W3SVC","WAS","IISADMIN","WMSvc")
$serviceRows   = ""
foreach ($svcName in $serviceChecks) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) {
        $statusBadge = Get-StatusBadge -Status $svc.Status
        $startType   = $svc.StartType
        $serviceRows += "<tr><td>$($svc.DisplayName)</td><td>$($svc.Name)</td><td>$statusBadge</td><td>$startType</td></tr>"
        if ($svc.Status -ne "Running" -and $svcName -in @("W3SVC","WAS")) {
            $issues.Add((Get-IssueRow "Critical" "Service" "Critical IIS service '$($svc.DisplayName)' is $($svc.Status)." "Start-Service $svcName"))
        }
    }
}

# ── 3. Websites ──────────────────────────────
$websiteRows = ""
$webConfigIssues = [System.Collections.Generic.List[hashtable]]::new()

try {
    Import-Module WebAdministration -ErrorAction Stop

    $websites = Get-Website -ErrorAction Stop
    foreach ($site in $websites) {
        $state       = $site.State
        $stateBadge  = Get-StatusBadge -Status $state
        $physPath    = $site.PhysicalPath
        $pathExists  = if ($physPath) { Test-Path $physPath } else { $false }
        $pathStatus  = if ($pathExists) { Get-StatusBadge "ok" } else { Get-StatusBadge "error" }
        $bindings    = ($site.Bindings.Collection | ForEach-Object { $_.bindingInformation + " (" + $_.protocol + ")" }) -join "<br>"

        $websiteRows += "<tr>"
        $websiteRows += "<td>$($site.Name)</td>"
        $websiteRows += "<td>$($site.ID)</td>"
        $websiteRows += "<td>$stateBadge</td>"
        $websiteRows += "<td>$($site.ApplicationPool)</td>"
        $websiteRows += "<td style='font-size:0.85em'>$bindings</td>"
        $websiteRows += "<td title='$physPath'>$(if($physPath.Length -gt 40){'...'+$physPath.Substring($physPath.Length-40)}else{$physPath}) $pathStatus</td>"
        $websiteRows += "</tr>"

        if ($state -ne "Started") {
            $issues.Add((Get-IssueRow "Critical" "Website" "Website '$($site.Name)' is $state." "Site ID: $($site.ID)"))
        }
        if (-not $pathExists -and $physPath) {
            $issues.Add((Get-IssueRow "Critical" "Website" "Physical path does not exist for site '$($site.Name)'." $physPath))
        }
    }
} catch {
    $websiteRows = "<tr><td colspan='6'><em>WebAdministration module unavailable. Run as Administrator with IIS installed.</em></td></tr>"
    $issues.Add((Get-IssueRow "Warning" "WebAdministration" "Cannot load WebAdministration module. Some checks skipped." $_.Exception.Message))
}

# ── 4. Application Pools ─────────────────────
$appPoolRows = ""
try {
    $pools = Get-WebConfiguration -Filter "system.applicationHost/applicationPools/add" -ErrorAction Stop
    foreach ($pool in $pools) {
        $state      = (Get-WebAppPoolState -Name $pool.Name -ErrorAction SilentlyContinue).Value
        if (-not $state) { $state = "Unknown" }
        $stateBadge = Get-StatusBadge -Status $state
        $netVer     = $pool.managedRuntimeVersion
        $pipeline   = $pool.managedPipelineMode
        $identity   = $pool.processModel.userName
        if (-not $identity -or $identity -eq "") { $identity = $pool.processModel.identityType }
        $autoStart  = $pool.autoStart

        $appPoolRows += "<tr>"
        $appPoolRows += "<td>$($pool.Name)</td>"
        $appPoolRows += "<td>$stateBadge</td>"
        $appPoolRows += "<td>$netVer</td>"
        $appPoolRows += "<td>$pipeline</td>"
        $appPoolRows += "<td>$identity</td>"
        $appPoolRows += "<td>$(if($autoStart){'Yes'}else{Get-StatusBadge 'Disabled'})</td>"
        $appPoolRows += "</tr>"

        if ($state -eq "Stopped") {
            $issues.Add((Get-IssueRow "Critical" "App Pool" "Application pool '$($pool.Name)' is Stopped." "Check Event Viewer for recycling errors"))
        }
        if ($state -eq "Unknown" -or -not $state) {
            $issues.Add((Get-IssueRow "Warning" "App Pool" "Cannot determine state for pool '$($pool.Name)'." ""))
        }
        if (-not $autoStart) {
            $issues.Add((Get-IssueRow "Warning" "App Pool" "Application pool '$($pool.Name)' has AutoStart disabled." "Pool will not restart after server reboot"))
        }
        if ($netVer -eq "v2.0") {
            $issues.Add((Get-IssueRow "Warning" "App Pool" "Pool '$($pool.Name)' uses .NET v2.0 (deprecated)." "Consider upgrading to v4.0 or .NET Core"))
        }
    }
} catch {
    $appPoolRows = "<tr><td colspan='6'><em>Could not retrieve application pools.</em></td></tr>"
}

# ── 5. SSL Certificate Check ─────────────────
$sslRows = ""
$today   = Get-Date
try {
    $certs = Get-ChildItem -Path "Cert:\LocalMachine\My" -ErrorAction Stop
    foreach ($cert in $certs) {
        $daysLeft   = ($cert.NotAfter - $today).Days
        $subject    = $cert.Subject
        $thumbprint = $cert.Thumbprint.Substring(0, 8) + "..."
        $expiry     = $cert.NotAfter.ToString("yyyy-MM-dd")
        $issuer     = $cert.Issuer -replace "CN=", "" -replace ",.*", ""
        $hasPrivKey = $cert.HasPrivateKey

        if ($daysLeft -lt 0) {
            $status = "Expired"
            $issues.Add((Get-IssueRow "Critical" "SSL Certificate" "Certificate expired: $subject" "Expired $([Math]::Abs($daysLeft)) days ago"))
        } elseif ($daysLeft -lt 30) {
            $status = "Expiring Soon"
            $issues.Add((Get-IssueRow "Warning" "SSL Certificate" "Certificate expiring in $daysLeft days: $subject" "Expires: $expiry"))
        } else {
            $status = "Valid"
        }

        $statusBadge = Get-StatusBadge -Status $status
        $sslRows += "<tr>"
        $sslRows += "<td style='font-size:0.8em'>$subject</td>"
        $sslRows += "<td>$issuer</td>"
        $sslRows += "<td>$expiry</td>"
        $sslRows += "<td>$(if($daysLeft -lt 0){0}else{$daysLeft})</td>"
        $sslRows += "<td>$statusBadge</td>"
        $sslRows += "<td>$(if($hasPrivKey){'Yes'}else{'<span style="color:red">No</span>'})</td>"
        $sslRows += "</tr>"
    }
    if (-not $certs) {
        $sslRows = "<tr><td colspan='6'><em>No certificates found in LocalMachine\My store.</em></td></tr>"
    }
} catch {
    $sslRows = "<tr><td colspan='6'><em>Could not read certificate store.</em></td></tr>"
}

# ── 6. Disk Space Check ──────────────────────
$diskRows = ""
try {
    $disks = Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue |
        Where-Object { $_.Used -ne $null }
    foreach ($disk in $disks) {
        $totalGB = [Math]::Round(($disk.Used + $disk.Free) / 1GB, 2)
        $usedGB  = [Math]::Round($disk.Used / 1GB, 2)
        $freeGB  = [Math]::Round($disk.Free / 1GB, 2)
        if ($totalGB -eq 0) { continue }
        $pct     = [Math]::Round(($usedGB / $totalGB) * 100, 1)
        $barColor = if ($pct -gt 90) { "#e74c3c" } elseif ($pct -gt 75) { "#f39c12" } else { "#27ae60" }
        $bar     = "<div style='background:#ddd;border-radius:4px;height:16px;width:120px'><div style='background:$barColor;width:$($pct)%;height:16px;border-radius:4px'></div></div>"

        $diskRows += "<tr>"
        $diskRows += "<td>$($disk.Name):\</td>"
        $diskRows += "<td>$totalGB GB</td>"
        $diskRows += "<td>$usedGB GB</td>"
        $diskRows += "<td>$freeGB GB</td>"
        $diskRows += "<td>$pct% $bar</td>"
        $diskRows += "</tr>"

        if ($pct -gt 90) {
            $issues.Add((Get-IssueRow "Critical" "Disk Space" "Drive $($disk.Name):\ is $pct% full ($freeGB GB free)." "Low disk space can cause IIS log failures and crashes"))
        } elseif ($pct -gt 80) {
            $issues.Add((Get-IssueRow "Warning" "Disk Space" "Drive $($disk.Name):\ is $pct% full ($freeGB GB free)." "Monitor disk usage"))
        }
    }
} catch {
    $diskRows = "<tr><td colspan='5'><em>Could not retrieve disk information.</em></td></tr>"
}

# ── 7. Event Log – IIS/System Errors ─────────
$eventRows = ""
$eventCount = 0
try {
    $cutoff = (Get-Date).AddHours(-24)
    $sources = @("W3SVC","WAS","IIS-W3SVC","Microsoft-Windows-IIS*","ASP.NET*")
    $events = Get-WinEvent -FilterHashtable @{
        LogName   = @("System","Application")
        Level     = @(1,2,3)
        StartTime = $cutoff
    } -MaxEvents 200 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ProviderName -like "*IIS*" -or
            $_.ProviderName -like "*W3SVC*" -or
            $_.ProviderName -like "*WAS*" -or
            $_.ProviderName -like "*ASP.NET*" -or
            $_.ProviderName -like "*HttpEvent*"
        }

    foreach ($evt in $events | Select-Object -First 50) {
        $levelName = switch ($evt.Level) {
            1 { "Critical" }
            2 { "Error"    }
            3 { "Warning"  }
            default { "Info" }
        }
        $levelBadge = Get-StatusBadge -Status $levelName
        $msg = ($evt.Message -replace "<[^>]+>","").Trim()
        if ($msg.Length -gt 150) { $msg = $msg.Substring(0,150) + "..." }
        $eventRows += "<tr>"
        $eventRows += "<td>$($evt.TimeCreated.ToString('MM-dd HH:mm'))</td>"
        $eventRows += "<td>$levelBadge</td>"
        $eventRows += "<td>$($evt.ProviderName)</td>"
        $eventRows += "<td>$($evt.Id)</td>"
        $eventRows += "<td style='font-size:0.82em'>$msg</td>"
        $eventRows += "</tr>"
        $eventCount++
    }
    if ($eventCount -eq 0) {
        $eventRows = "<tr><td colspan='5'><em>No IIS-related errors found in the last 24 hours.</em></td></tr>"
    }
    if ($eventCount -gt 10) {
        $issues.Add((Get-IssueRow "Warning" "Event Log" "$eventCount IIS-related errors found in the last 24 hours." "Review Event Viewer > Application/System logs"))
    }
} catch {
    $eventRows = "<tr><td colspan='5'><em>Could not read event logs.</em></td></tr>"
}

# ── 8. HTTP.sys / Port Binding Conflicts ─────
$bindingRows = ""
try {
    $netstatRaw = & netstat -ano 2>$null
    $listenLines = $netstatRaw | Where-Object { $_ -match "LISTENING" -and ($_ -match ":80\s" -or $_ -match ":443\s" -or $_ -match ":8080\s") }
    foreach ($line in $listenLines) {
        $parts   = $line.Trim() -split "\s+"
        $netPid  = $parts[-1]
        $netProc = Get-Process -Id $netPid -ErrorAction SilentlyContinue
        $proc    = if ($netProc) { $netProc.Name } else { "Unknown" }
        $bindingRows += "<tr><td>$($parts[1])</td><td>$($parts[0])</td><td>$netPid</td><td>$proc</td></tr>"
    }
    if (-not $bindingRows) {
        $bindingRows = "<tr><td colspan='4'><em>No listeners found on ports 80, 443, 8080.</em></td></tr>"
    }
} catch {
    $bindingRows = "<tr><td colspan='4'><em>Could not enumerate port bindings.</em></td></tr>"
}

# ── 9. IIS Log Location & Size ───────────────
$logRows = ""
try {
    $logPaths = @(
        "$env:SystemDrive\inetpub\logs\LogFiles",
        "C:\Windows\System32\LogFiles\W3SVC1"
    )
    foreach ($lp in $logPaths) {
        if (Test-Path $lp -ErrorAction SilentlyContinue) {
            $files   = Get-ChildItem -Path $lp -Recurse -File -ErrorAction SilentlyContinue
            $count   = $files.Count
            $sizeGB  = [Math]::Round(($files | Measure-Object -Property Length -Sum).Sum / 1GB, 3)
            $newestFile = $files | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            $newest     = if ($newestFile) { $newestFile.LastWriteTime.ToString("yyyy-MM-dd") } else { "N/A" }
            $logRows += "<tr><td>$lp</td><td>$count files</td><td>$sizeGB GB</td><td>$newest</td></tr>"

            if ($sizeGB -gt 5) {
                $issues.Add((Get-IssueRow "Warning" "IIS Logs" "IIS log folder is large: $sizeGB GB at $lp" "Consider log rotation or archiving"))
            }
        }
    }
    if (-not $logRows) {
        $logRows = "<tr><td colspan='4'><em>Default IIS log paths not found.</em></td></tr>"
    }
} catch {
    $logRows = "<tr><td colspan='4'><em>Could not assess log files.</em></td></tr>"
}

# ── 11. ASP.NET WebService Permission Checks ─────

# 11a. .NET Framework installation (registry)
$dotnetRows = ""
$dotnetRegPaths = @(
    @{ Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"; Label = ".NET 4.x Full" },
    @{ Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";    Label = ".NET 3.5"    },
    @{ Path = "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v2.0.50727"; Label = ".NET 2.0" }
)
foreach ($entry in $dotnetRegPaths) {
    if (Test-Path $entry.Path) {
        $reg = Get-ItemProperty -Path $entry.Path -ErrorAction SilentlyContinue
        if ($reg.Release) {
            $ver = switch ($reg.Release) {
                { $_ -ge 533320 } { "4.8.1+" }
                { $_ -ge 528040 } { "4.8"    }
                { $_ -ge 461808 } { "4.7.2"  }
                { $_ -ge 461308 } { "4.7.1"  }
                { $_ -ge 460798 } { "4.7"    }
                { $_ -ge 394802 } { "4.6.2"  }
                { $_ -ge 394254 } { "4.6.1"  }
                default           { "4.x (Release: $($reg.Release))" }
            }
        } elseif ($reg.Version) {
            $ver = $reg.Version
        } else {
            $ver = "Unknown"
        }
        $installed = if ($reg.Install -eq 1) { "Installed" } else { "Not Installed" }
        $dotnetRows += "<tr><td>$($entry.Label)</td><td>$ver</td><td>$(Get-StatusBadge $installed)</td></tr>"
    } else {
        $dotnetRows += "<tr><td>$($entry.Label)</td><td>N/A</td><td>$(Get-StatusBadge 'Not Installed')</td></tr>"
    }
}
if (-not $dotnetRows) {
    $dotnetRows = "<tr><td colspan='3'><em>No .NET Framework registry entries found.</em></td></tr>"
}

# 11b. ASP.NET registration – ISAPI DLL / ASPX handler presence
$aspnetDllRows = ""
$aspnetDlls = @(
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\aspnet_isapi.dll",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\aspnet_regiis.exe",
    "$env:windir\Microsoft.NET\Framework64\v2.0.50727\aspnet_isapi.dll"
)
foreach ($dll in $aspnetDlls) {
    $exists    = Test-Path $dll
    $shortPath = $dll -replace [regex]::Escape($env:windir), "%windir%"
    $aspnetDllRows += "<tr><td style='font-size:0.85em'>$shortPath</td><td>$(Get-StatusBadge $(if($exists){'ok'}else{'error'}))</td></tr>"
    if (-not $exists -and $dll -like "*Framework64*v4*isapi*") {
        $issues.Add((Get-IssueRow "Warning" "ASP.NET" "ASP.NET v4 ISAPI DLL missing (64-bit)." "Run: %windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_regiis.exe -i"))
    }
}

# Check ASP.NET handler mapping registered in IIS
$aspxHandlerOk = $false
try {
    $handlers = Get-WebConfiguration -Filter "system.webServer/handlers/add" -ErrorAction Stop |
        Where-Object { $_.path -eq "*.aspx" -or $_.name -like "*ASPX*" -or $_.name -like "*ASP.NET*" }
    $aspxHandlerOk = ($null -ne $handlers)
} catch { }
$aspnetDllRows += "<tr><td>*.aspx handler mapping in IIS</td><td>$(Get-StatusBadge $(if($aspxHandlerOk){'ok'}else{'warning'}))</td></tr>"
if (-not $aspxHandlerOk) {
    $issues.Add((Get-IssueRow "Warning" "ASP.NET" "*.aspx handler not found in IIS handler mappings." "Run aspnet_regiis -i or enable ASP.NET feature in Windows Features"))
}

# 11c. Temp ASP.NET Files folder permissions
$tempPermRows = ""
$tempAspPaths = @(
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files"
)
foreach ($tmpPath in $tempAspPaths) {
    $shortPath = $tmpPath -replace [regex]::Escape($env:windir), "%windir%"
    if (-not (Test-Path $tmpPath)) {
        $tempPermRows += "<tr><td style='font-size:0.85em'>$shortPath</td><td colspan='3'><em>Directory not found - may need aspnet_regiis -i</em> $(Get-StatusBadge 'warning')</td></tr>"
        $issues.Add((Get-IssueRow "Warning" "ASP.NET Temp" "Temp ASP.NET Files directory missing." "Run aspnet_regiis -i: $shortPath"))
        continue
    }
    foreach ($acct in @("IIS_IUSRS", "NETWORK SERVICE", "SYSTEM")) {
        $status = Get-ACLStatus -Path $tmpPath -Account $acct
        $badge  = Get-StatusBadge $(if ($status -like "Granted*") { "ok" } else { "warning" })
        $tempPermRows += "<tr><td style='font-size:0.85em'>$shortPath</td><td>$acct</td><td>$badge</td><td style='font-size:0.85em'>$status</td></tr>"
    }
    $iisStatus = Get-ACLStatus -Path $tmpPath -Account "IIS_IUSRS"
    if ($iisStatus -notlike "Granted*") {
        $issues.Add((Get-IssueRow "Critical" "ASP.NET Temp" "IIS_IUSRS lacks permissions on Temp ASP.NET Files." $shortPath))
    }
}

# 11d. Windows\Temp folder permissions
$winTempPath   = "$env:windir\Temp"
$winTempRows   = ""
foreach ($acct in @("IIS_IUSRS", "NETWORK SERVICE")) {
    $status    = Get-ACLStatus -Path $winTempPath -Account $acct
    $badge     = Get-StatusBadge $(if ($status -like "Granted*") { "ok" } else { "warning" })
    $winTempRows += "<tr><td>$winTempPath</td><td>$acct</td><td>$badge</td><td style='font-size:0.85em'>$status</td></tr>"
    if ($status -notlike "Granted*") {
        $issues.Add((Get-IssueRow "Warning" "Permissions" "Account '$acct' lacks access to Windows Temp folder. ASP.NET may fail to compile." $winTempPath))
    }
}

# 11e. Per-site physical path permissions + web.config validity
$sitePermRows = ""
try {
    Import-Module WebAdministration -ErrorAction Stop
    $sitesForPerm = Get-Website -ErrorAction Stop
    foreach ($site in $sitesForPerm) {
        $physPath = $site.PhysicalPath
        $poolName = $site.ApplicationPool

        if (-not $physPath -or -not (Test-Path $physPath)) {
            $sitePermRows += "<tr><td><strong>$($site.Name)</strong></td><td colspan='3'><em>Physical path not found: $physPath</em></td></tr>"
            continue
        }

        foreach ($acct in @("IIS_IUSRS", "IUSR", $poolName)) {
            $label  = if ($acct -eq $poolName) { "IIS AppPool\$poolName" } else { $acct }
            $status = Get-ACLStatus -Path $physPath -Account $acct
            $badge  = Get-StatusBadge $(if ($status -like "Granted*") { "ok" } elseif ($status -eq "Path Not Found") { "error" } else { "warning" })
            $sitePermRows += "<tr><td><strong>$($site.Name)</strong><br><small style='opacity:0.6'>$physPath</small></td><td>$label</td><td>$badge</td><td style='font-size:0.85em'>$status</td></tr>"

            if ($acct -eq $poolName -and $status -notlike "Granted*") {
                $issues.Add((Get-IssueRow "Critical" "Site Permissions" "App pool identity 'IIS AppPool\$poolName' may lack Read &amp; Execute on site root." $physPath))
            }
            if ($acct -eq "IIS_IUSRS" -and $status -notlike "Granted*") {
                $issues.Add((Get-IssueRow "Warning" "Site Permissions" "IIS_IUSRS lacks explicit permissions on '$($site.Name)' root." $physPath))
            }
        }

        # web.config check
        $webConfigPath = Join-Path $physPath "web.config"
        if (Test-Path $webConfigPath) {
            try {
                [xml](Get-Content $webConfigPath -Raw -ErrorAction Stop) | Out-Null
                $wcStatus = "Valid XML"
                $wcBadge  = Get-StatusBadge "ok"
            } catch {
                $wcStatus = "Invalid XML: $($_.Exception.Message)"
                $wcBadge  = Get-StatusBadge "error"
                $issues.Add((Get-IssueRow "Critical" "web.config" "Invalid XML in web.config for site '$($site.Name)'." $webConfigPath))
            }
        } else {
            $wcStatus = "Not found"
            $wcBadge  = Get-StatusBadge "warning"
            $issues.Add((Get-IssueRow "Warning" "web.config" "No web.config found for site '$($site.Name)'." $physPath))
        }
        $sitePermRows += "<tr><td></td><td>web.config</td><td>$wcBadge</td><td style='font-size:0.85em'>$wcStatus</td></tr>"
    }
} catch {
    $sitePermRows = "<tr><td colspan='4'><em>WebAdministration module unavailable - run as Administrator with IIS installed.</em></td></tr>"
}

# 11f. App pool advanced settings relevant to ASP.NET
$poolAdvRows = ""
try {
    $poolsAdv = Get-WebConfiguration -Filter "system.applicationHost/applicationPools/add" -ErrorAction Stop
    foreach ($pool in $poolsAdv) {
        $loadProfile  = $pool.processModel.loadUserProfile
        $enable32Bit  = $pool.enable32BitAppOnWin64
        $idleTimeout  = $pool.processModel.idleTimeout.TotalMinutes
        $rapidFail    = $pool.failure.rapidFailProtection
        $maxCrashes   = $pool.failure.rapidFailProtectionMaxCrashes
        $recycleMinutes = $pool.recycling.periodicRestart.time.TotalMinutes

        $lpBadge = Get-StatusBadge $(if ($loadProfile) { "ok" } else { "warning" })
        $rfBadge = Get-StatusBadge $(if ($rapidFail -and $maxCrashes -le 2) { "warning" } else { "ok" })

        $poolAdvRows += "<tr>"
        $poolAdvRows += "<td>$($pool.Name)</td>"
        $poolAdvRows += "<td>$lpBadge</td>"
        $poolAdvRows += "<td>$(if($enable32Bit){'Yes (32-bit)'}else{'No (64-bit)'})</td>"
        $poolAdvRows += "<td>$idleTimeout min</td>"
        $poolAdvRows += "<td>$recycleMinutes min</td>"
        $poolAdvRows += "<td>$rfBadge $(if($rapidFail){"Max $maxCrashes"}else{'Disabled'})</td>"
        $poolAdvRows += "</tr>"

        if (-not $loadProfile) {
            $issues.Add((Get-IssueRow "Warning" "App Pool Config" "Load User Profile is OFF for pool '$($pool.Name)'. ASP.NET temp compilation may fail." "Enable in IIS Manager > App Pool > Advanced Settings"))
        }
        if ($idleTimeout -gt 0 -and $idleTimeout -lt 10) {
            $issues.Add((Get-IssueRow "Warning" "App Pool Config" "Idle timeout for pool '$($pool.Name)' is very low ($idleTimeout min). App will shut down frequently." "Consider setting to 0 (never) or a higher value"))
        }
        if ($rapidFail -and $maxCrashes -le 2) {
            $issues.Add((Get-IssueRow "Warning" "App Pool Config" "Rapid Fail Protection for '$($pool.Name)' may stop pool after only $maxCrashes crash(es)." "Increase rapidFailProtectionMaxCrashes if false positives occur"))
        }
    }
} catch {
    $poolAdvRows = "<tr><td colspan='6'><em>Could not retrieve app pool advanced settings.</em></td></tr>"
}

# ── 10. Summary counts ──────────────────────
$critCount = ($issues | Where-Object { $_ -like "*row-critical*" }).Count
$warnCount = ($issues | Where-Object { $_ -like "*row-warning*" }).Count
$infoCount = ($issues | Where-Object { $_ -like "*row-info*" }).Count
$totalIssues = $issues.Count

if ($critCount -gt 0) {
    $overallStatus = "Critical"
    $overallColor  = "#e74c3c"
} elseif ($warnCount -gt 0) {
    $overallStatus = "Warnings Detected"
    $overallColor  = "#f39c12"
} else {
    $overallStatus = "Healthy"
    $overallColor  = "#27ae60"
}

# ─────────────────────────────────────────────
# BUILD HTML REPORT
# ─────────────────────────────────────────────

$issuesBody = if ($issues.Count -gt 0) {
    $issues -join "`n"
} else {
    "<tr class='row-info'><td colspan='4' style='text-align:center'>&#10004; No issues detected</td></tr>"
}

$adminWarning = if (-not $isAdmin) {
    "<div class='admin-warn'>&#9888; <strong>Not running as Administrator.</strong> Some diagnostics may be incomplete. Right-click the script and select <em>Run as Administrator</em> for full results.</div>"
} else { "" }

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IIS Diagnostic Report - $computerName</title>
<style>
  :root {
    --ok:   #27ae60; --warn: #f39c12; --err: #e74c3c;
    --info: #2980b9; --bg: #f4f6f9; --card: #fff;
    --text: #2c3e50; --border: #dde1e7;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', Tahoma, sans-serif; background: var(--bg); color: var(--text); font-size: 14px; }
  header { background: linear-gradient(135deg, #1a252f 0%, #2c3e50 100%); color: #fff; padding: 24px 32px; }
  header h1 { font-size: 1.6em; font-weight: 600; }
  header p  { opacity: 0.75; margin-top: 4px; font-size: 0.9em; }
  .container { max-width: 1300px; margin: 0 auto; padding: 24px; }
  .admin-warn { background: #fff3cd; border: 1px solid #f39c12; border-radius: 6px; padding: 12px 16px; margin-bottom: 20px; }

  /* Summary cards */
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 28px; }
  .card { background: var(--card); border-radius: 10px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.07); border-left: 5px solid var(--border); }
  .card.critical { border-left-color: var(--err); }
  .card.warning  { border-left-color: var(--warn); }
  .card.ok       { border-left-color: var(--ok); }
  .card.info     { border-left-color: var(--info); }
  .card h3 { font-size: 0.8em; text-transform: uppercase; letter-spacing: 0.05em; opacity: 0.6; }
  .card .val { font-size: 2em; font-weight: 700; margin-top: 6px; }
  .card .sub { font-size: 0.8em; opacity: 0.7; margin-top: 2px; }

  /* Sections */
  .section { background: var(--card); border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.07); margin-bottom: 24px; overflow: hidden; }
  .section-header { padding: 14px 20px; background: #2c3e50; color: #fff; display: flex; align-items: center; gap: 10px; }
  .section-header h2 { font-size: 1em; font-weight: 600; }
  .section-header .icon { font-size: 1.2em; }
  .section-body { padding: 0; overflow-x: auto; }

  table { width: 100%; border-collapse: collapse; }
  th { background: #f8f9fa; padding: 10px 14px; text-align: left; font-size: 0.8em; text-transform: uppercase; letter-spacing: 0.04em; border-bottom: 2px solid var(--border); white-space: nowrap; }
  td { padding: 10px 14px; border-bottom: 1px solid #f0f2f5; vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: #f8f9ff; }
  tr.row-critical td { background: #fff5f5; }
  tr.row-warning  td { background: #fffbf0; }
  tr.row-info     td { background: #f0f7ff; }

  .badge { display: inline-block; padding: 2px 10px; border-radius: 20px; font-size: 0.78em; font-weight: 600; letter-spacing: 0.02em; }
  .badge-ok    { background: #d4edda; color: #155724; }
  .badge-error { background: #f8d7da; color: #721c24; }
  .badge-warn  { background: #fff3cd; color: #856404; }
  .badge-info  { background: #d1ecf1; color: #0c5460; }

  .section-divider { display: flex; align-items: center; gap: 12px; margin: 32px 0 20px; font-size: 0.85em; font-weight: 700; text-transform: uppercase; letter-spacing: 0.08em; color: #5d6d7e; }
  .section-divider::before, .section-divider::after { content: ''; flex: 1; height: 2px; background: #dde1e7; }
  footer { text-align: center; padding: 20px; font-size: 0.8em; opacity: 0.5; }
  @media print {
    .admin-warn { display: none; }
    body { background: #fff; }
  }
</style>
</head>
<body>
<header>
  <h1>&#128202; IIS Diagnostic Report</h1>
  <p>Host: <strong>$computerName</strong> &nbsp;|&nbsp; OS: $osCaption &nbsp;|&nbsp; IIS: $iisVersion &nbsp;|&nbsp; Generated: $reportDate</p>
</header>
<div class="container">
$adminWarning

<!-- Summary Cards -->
<div class="summary-grid">
  <div class="card $(if($critCount -gt 0){'critical'}elseif($critCount -eq 0 -and $warnCount -eq 0){'ok'}else{'info'})">
    <h3>Overall Status</h3>
    <div class="val" style="font-size:1.3em;color:$overallColor">$overallStatus</div>
    <div class="sub">$totalIssues issue(s) found</div>
  </div>
  <div class="card $(if($critCount -gt 0){'critical'}else{'ok'})">
    <h3>Critical Issues</h3>
    <div class="val" style="color:$(if($critCount -gt 0){'#e74c3c'}else{'#27ae60'})">$critCount</div>
    <div class="sub">Require immediate attention</div>
  </div>
  <div class="card $(if($warnCount -gt 0){'warning'}else{'ok'})">
    <h3>Warnings</h3>
    <div class="val" style="color:$(if($warnCount -gt 0){'#f39c12'}else{'#27ae60'})">$warnCount</div>
    <div class="sub">Should be reviewed</div>
  </div>
  <div class="card info">
    <h3>Event Log Errors</h3>
    <div class="val" style="color:var(--info)">$eventCount</div>
    <div class="sub">Last 24 hours</div>
  </div>
</div>

<!-- Issues Summary -->
<div class="section">
  <div class="section-header"><span class="icon">&#9888;</span><h2>Issues Summary</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Severity</th><th>Category</th><th>Message</th><th>Detail / Suggestion</th></tr></thead>
      <tbody>$issuesBody</tbody>
    </table>
  </div>
</div>

<!-- IIS Features -->
<div class="section">
  <div class="section-header"><span class="icon">&#128295;</span><h2>IIS Windows Features</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Feature Name</th><th>State</th></tr></thead>
      <tbody>$iisFeatureRows</tbody>
    </table>
  </div>
</div>

<!-- Windows Services -->
<div class="section">
  <div class="section-header"><span class="icon">&#9881;</span><h2>IIS-Related Windows Services</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Display Name</th><th>Service Name</th><th>Status</th><th>Start Type</th></tr></thead>
      <tbody>$serviceRows</tbody>
    </table>
  </div>
</div>

<!-- Websites -->
<div class="section">
  <div class="section-header"><span class="icon">&#127760;</span><h2>Websites</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Name</th><th>ID</th><th>State</th><th>App Pool</th><th>Bindings</th><th>Physical Path</th></tr></thead>
      <tbody>$websiteRows</tbody>
    </table>
  </div>
</div>

<!-- Application Pools -->
<div class="section">
  <div class="section-header"><span class="icon">&#128230;</span><h2>Application Pools</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Name</th><th>State</th><th>.NET Version</th><th>Pipeline Mode</th><th>Identity</th><th>Auto Start</th></tr></thead>
      <tbody>$appPoolRows</tbody>
    </table>
  </div>
</div>

<!-- SSL Certificates -->
<div class="section">
  <div class="section-header"><span class="icon">&#128274;</span><h2>SSL Certificates (LocalMachine\My)</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Subject</th><th>Issuer</th><th>Expiry Date</th><th>Days Left</th><th>Status</th><th>Private Key</th></tr></thead>
      <tbody>$sslRows</tbody>
    </table>
  </div>
</div>

<!-- Port Bindings -->
<div class="section">
  <div class="section-header"><span class="icon">&#128268;</span><h2>Active Port Listeners (80 / 443 / 8080)</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Address:Port</th><th>Protocol</th><th>PID</th><th>Process</th></tr></thead>
      <tbody>$bindingRows</tbody>
    </table>
  </div>
</div>

<!-- Disk Space -->
<div class="section">
  <div class="section-header"><span class="icon">&#128190;</span><h2>Disk Space</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Drive</th><th>Total</th><th>Used</th><th>Free</th><th>Usage</th></tr></thead>
      <tbody>$diskRows</tbody>
    </table>
  </div>
</div>

<!-- IIS Logs -->
<div class="section">
  <div class="section-header"><span class="icon">&#128196;</span><h2>IIS Log Files</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Log Path</th><th>File Count</th><th>Total Size</th><th>Newest Log</th></tr></thead>
      <tbody>$logRows</tbody>
    </table>
  </div>
</div>

<!-- Event Log -->
<div class="section">
  <div class="section-header"><span class="icon">&#128221;</span><h2>Event Log – IIS Errors (Last 24h)</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Time</th><th>Level</th><th>Source</th><th>Event ID</th><th>Message</th></tr></thead>
      <tbody>$eventRows</tbody>
    </table>
  </div>
</div>

<!-- ═══════════════════════════════════════════════ -->
<!-- ASP.NET WEBSERVICE PERMISSION CHECKS          -->
<!-- ═══════════════════════════════════════════════ -->

<div class="section-divider">
  <span>&#128272; ASP.NET WebService Permission Checks</span>
</div>

<!-- .NET Framework Versions -->
<div class="section">
  <div class="section-header"><span class="icon">&#9881;</span><h2>.NET Framework Installation</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Framework</th><th>Version</th><th>Status</th></tr></thead>
      <tbody>$dotnetRows</tbody>
    </table>
  </div>
</div>

<!-- ASP.NET ISAPI / Handler Registration -->
<div class="section">
  <div class="section-header"><span class="icon">&#128296;</span><h2>ASP.NET ISAPI &amp; Handler Registration</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>File / Handler</th><th>Status</th></tr></thead>
      <tbody>$aspnetDllRows</tbody>
    </table>
  </div>
</div>

<!-- Site Physical Path Permissions -->
<div class="section">
  <div class="section-header"><span class="icon">&#128193;</span><h2>Site Physical Path &amp; web.config Checks</h2></div>
  <div class="section-body">
    <table>
      <thead><tr><th>Site</th><th>Account</th><th>Status</th><th>ACL / Detail</th></tr></thead>
      <tbody>$sitePermRows</tbody>
    </table>
  </div>
</div>

<!-- Temp ASP.NET Files Permissions -->
<div class="section">
  <div class="section-header"><span class="icon">&#128230;</span><h2>Temporary ASP.NET Files Permissions</h2></div>
  <div class="section-body">
    <p style="padding:10px 16px;font-size:0.85em;background:#f8f9fa;border-bottom:1px solid #dde1e7">
      IIS_IUSRS and NETWORK SERVICE require <strong>Read, Write, Modify</strong> on Temporary ASP.NET Files for JIT compilation.
    </p>
    <table>
      <thead><tr><th>Directory</th><th>Account</th><th>Status</th><th>Effective Rights</th></tr></thead>
      <tbody>$tempPermRows</tbody>
    </table>
  </div>
</div>

<!-- Windows Temp Folder Permissions -->
<div class="section">
  <div class="section-header"><span class="icon">&#128228;</span><h2>Windows\\Temp Folder Permissions</h2></div>
  <div class="section-body">
    <p style="padding:10px 16px;font-size:0.85em;background:#f8f9fa;border-bottom:1px solid #dde1e7">
      ASP.NET uses the Windows Temp folder during compilation and session handling when user profiles are not loaded.
    </p>
    <table>
      <thead><tr><th>Path</th><th>Account</th><th>Status</th><th>Effective Rights</th></tr></thead>
      <tbody>$winTempRows</tbody>
    </table>
  </div>
</div>

<!-- App Pool Advanced Settings -->
<div class="section">
  <div class="section-header"><span class="icon">&#128736;</span><h2>App Pool Advanced Settings (ASP.NET Relevant)</h2></div>
  <div class="section-body">
    <p style="padding:10px 16px;font-size:0.85em;background:#f8f9fa;border-bottom:1px solid #dde1e7">
      <strong>Load User Profile</strong> must be <em>ON</em> for ASP.NET apps that write to the user temp path.
      <strong>Idle Timeout</strong> controls how quickly the worker process shuts down.
    </p>
    <table>
      <thead><tr><th>Pool Name</th><th>Load User Profile</th><th>Bitness</th><th>Idle Timeout</th><th>Recycle (time)</th><th>Rapid Fail Protection</th></tr></thead>
      <tbody>$poolAdvRows</tbody>
    </table>
  </div>
</div>

</div>
<footer>IIS Diagnostic Tool &mdash; Generated by IIS-Diagnostic.ps1 on $computerName at $reportDate</footer>
</body>
</html>
"@

# ─────────────────────────────────────────────
# WRITE REPORT
# ─────────────────────────────────────────────

try {
    $html | Out-File -FilePath $ReportPath -Encoding UTF8 -Force
    Write-Host ""
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "  IIS Diagnostic Report Complete" -ForegroundColor Cyan
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "  Report saved to: $ReportPath" -ForegroundColor Green
    Write-Host "  Overall Status : $overallStatus" -ForegroundColor $(if ($critCount -gt 0) {"Red"} elseif ($warnCount -gt 0) {"Yellow"} else {"Green"})
    Write-Host "  Critical Issues: $critCount" -ForegroundColor $(if ($critCount -gt 0) {"Red"} else {"Green"})
    Write-Host "  Warnings       : $warnCount" -ForegroundColor $(if ($warnCount -gt 0) {"Yellow"} else {"Green"})
    Write-Host "  Event Errors   : $eventCount (last 24h)" -ForegroundColor $(if ($eventCount -gt 10) {"Yellow"} else {"Cyan"})
    Write-Host "=============================================" -ForegroundColor Cyan

    if ($OpenReport) {
        Start-Process $ReportPath
    }
} catch {
    Write-Error "Failed to write report: $_"
}
