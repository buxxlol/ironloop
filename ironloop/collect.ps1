# Read-only. Every section can fail alone; a failed one is sent as null and shown as "not checked".
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Only Windows' own modules. Started from PowerShell 7, this would otherwise load modules made for that
# version, and Get-Acl would fail. One planted in the user's Documents could also run as admin.
$env:PSModulePath = "$PSHOME\Modules"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$facts = @{}
function Get-Fact([string]$Name, [scriptblock]$Read) {
    $value = $null
    try { $value = & $Read } catch { }
    if ($null -eq $value) { $value = $null }  # "no output" would become {} in the JSON, not null
    $facts[$Name] = $value
}

Get-Fact 'active' { [int](New-Object -ComObject HNetCfg.FwPolicy2).CurrentProfileTypes }
$profiles = $null
try { $profiles = Get-NetFirewallProfile -PolicyStore ActiveStore } catch { }  # includes group policy
Get-Fact 'firewall' {
    $on = @{}
    if ((Get-Service MpsSvc).Status -ne 'Running') {
        foreach ($name in 'Domain', 'Private', 'Public') { $on[$name] = $false }
    } else {
        foreach ($p in $profiles) { $on[$p.Name] = [int]$p.Enabled -eq 1 }
    }
    if ($on.Count) { $on }
}
Get-Fact 'inbound' {
    # What happens to a connection that no rule mentions, or 'none' when every connection is refused.
    $does = @{}
    foreach ($p in $profiles) {
        $does[$p.Name] = if ([int]$p.AllowInboundRules -eq 0) { 'none' } elseif ([int]$p.DefaultInboundAction -eq 2) { 'all' } else { 'rules' }
    }
    if ($does.Count) { $does }
}
Get-Fact 'rules' {
    # Read as text, because the firewall's own interface leaves out which Store app or Wi-Fi Direct
    # device a rule is for, which makes those rules look open to everyone.
    # shortcut: assumes local rules count, wrong only where group policy ignores them (company PCs)
    $policy = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
    $found = @(foreach ($path in "$policy\FirewallRules", "$policy\Mdm\FirewallRules", 'SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules') {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
        if ($key) { foreach ($name in $key.GetValueNames()) {
            $rule = "$($key.GetValue($name))"
            if ($rule -like '*|Active=TRUE|*' -and $rule -like '*|Dir=In|*') { $rule }
        } }
    })
    if ($found) { , $found }
}
Get-Fact 'other_firewall' {
    [bool](Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | Where-Object { ($_.productState -band 0xF000) -eq 0x1000 })
}
Get-Fact 'listening' {
    $names = @{}
    foreach ($p in Get-Process) { $names[[int]$p.Id] = $p }
    $services = @{}
    foreach ($s in Get-CimInstance Win32_Service -Filter 'ProcessId > 0' -Property Name, ProcessId) { $services[[int]$s.ProcessId] += @($s.Name) }
    , @(foreach ($c in Get-NetTCPConnection -State Listen) {
        if ($c.LocalAddress -notlike '127.*' -and $c.LocalAddress -ne '::1') {
            $p = $names[[int]$c.OwningProcess]
            @{ port = [int]$c.LocalPort; process = $p.ProcessName; exe = $p.Path; services = @($services[[int]$c.OwningProcess] | Where-Object { $_ }) }
        }
    })
}
# The driver check matters: without it nothing can speak SMB1, whatever the setting says.
Get-Fact 'smb1' { [bool](Get-SmbServerConfiguration).EnableSMB1Protocol -and (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\srv') }
$ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
function Get-RdpSetting([string]$Key, [string]$Name) {
    # Group policy wins over the PC's own setting. A missing value is an error, not a "no".
    foreach ($path in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', $Key) {
        $item = Get-Item $path -ErrorAction SilentlyContinue
        if ($item -and $null -ne $item.GetValue($Name)) { return $item.GetValue($Name) }
    }
    throw "$Name is missing"
}
Get-Fact 'rdp' {
    # Home editions cannot be connected to, even with the setting on.
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    (Get-RdpSetting $ts 'fDenyTSConnections') -eq 0 -and $edition -notlike 'Core*'
}
Get-Fact 'nla' { (Get-RdpSetting "$ts\WinStations\RDP-Tcp" 'UserAuthentication') -eq 1 }
Get-Fact 'guest' {
    [bool](Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' -and $_.Enabled })
}
Get-Fact 'shares' {
    $everyone = ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value
    , @(foreach ($s in Get-SmbShare) {
        # Asking for "not special" shares fails when there are none. print$ only holds printer drivers.
        if ($s.Special -or "$($s.ShareType)" -ne 'FileSystemDirectory' -or $s.Name -eq 'print$') { continue }
        $rule = Get-SmbShareAccess -Name $s.Name | Where-Object { $_.AccountName -eq $everyone -and "$($_.AccessControlType)" -eq 'Allow' } | Select-Object -First 1
        @{ name = $s.Name; everyone = "$($rule.AccessRight)" }
    })
}
Get-Fact 'antivirus' {
    $products = @(try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct } catch { })
    if (-not $products) {
        # Windows Server keeps no list, so ask Defender. When passive, it has stepped aside for
        # another antivirus that cannot be seen from here.
        $defender = Get-MpComputerStatus
        if ($defender.AMRunningMode -like '*Passive*') { return $null }
        return [bool]$defender.RealTimeProtectionEnabled
    }
    # Each product reports a state number; this part of it is 0x1000 when the product is running.
    [bool]($products | Where-Object { ($_.productState -band 0xF000) -eq 0x1000 })
}
Get-Fact 'uac' {
    $key = Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ($null -eq $key.GetValue('EnableLUA')) { throw 'EnableLUA is missing' }
    # "Never notify" on the slider leaves EnableLUA on and sets the second value to 0.
    $key.GetValue('EnableLUA') -ne 0 -and $key.GetValue('ConsentPromptBehaviorAdmin', 5) -ne 0
}
Get-Fact 'autologon' {
    # Only whether one is stored. The password itself is never sent anywhere.
    [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').DefaultPassword
}
# Everyone, signed-in users, Users, people at this PC, and whoever is running this
$anyone = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Test-Writable([string]$Path) {
    # For a folder, the same bit means "may create files here". Null when it cannot be read.
    $write = [int][Security.AccessControl.FileSystemRights]'WriteData'
    try {
        $acl = Get-Acl -LiteralPath $Path
        # An owner can always give themselves access.
        $can = $anyone -contains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($anyone -notcontains $rule.IdentityReference.Value -or -not ([int]$rule.FileSystemRights -band $write)) { continue }
            if ([int]$rule.PropagationFlags -band 2) { continue }  # only passed on to what is inside
            if ("$($rule.AccessControlType)" -eq 'Deny') { return $can }  # Windows lists these first
            $can = $true
        }
        $can
    } catch [Management.Automation.ItemNotFoundException] { $false } catch { $null }
}
Get-Fact 'services' {
    $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    , @(foreach ($name in $root.GetSubKeyNames()) {
        $key = $root.OpenSubKey($name)
        $path = $key.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
        if (-not $path -or -not ([int]$key.GetValue('Type', 0) -band 0x30)) { continue }
        $exe = [Environment]::ExpandEnvironmentVariables($path) -replace '^("?)\\\?\?\\', '$1'
        $exe = if ($exe -match '^"([^"]+)"') { $Matches[1] } elseif ($exe -match '^(.+?\.exe)(\s|$)') { $Matches[1] } else { continue }
        if ($exe -like "$env:windir\*") { continue }
        # Without quotes, "C:\My App\a.exe" also tries "C:\My.exe", so check the folder of each try.
        $plantable = $false
        for ($at = $exe.IndexOf(' '); $at -ge 0; $at = $exe.IndexOf(' ', $at + 1)) {
            $can = Test-Writable ($exe.Substring(0, $exe.LastIndexOf('\', $at) + 1))
            if ($can) { $plantable = $true; break } elseif ($null -eq $can) { $plantable = $null }
        }
        @{ name = $name; path = $path; writable = (Test-Writable $exe); plantable = $plantable }
    })
}
Get-Fact 'startup' {
    $software = 'Software\Microsoft\Windows\CurrentVersion'
    function Test-Disabled([string]$Hive, [string]$Kind, [string]$Name) {
        # Task Manager keeps its on/off switch apart from the program. An odd first byte means off.
        $key = Get-Item "${Hive}:\$software\Explorer\StartupApproved\$Kind" -ErrorAction SilentlyContinue
        $state = if ($key) { $key.GetValue($Name) }
        [bool]($state -and ($state[0] -band 1))
    }
    $shell = New-Object -ComObject WScript.Shell
    , @(
        foreach ($run in @('HKCU', $software, 'Run'), @('HKLM', $software, 'Run'), @('HKLM', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion', 'Run32')) {
            $key = Get-Item "$($run[0]):\$($run[1])\Run" -ErrorAction SilentlyContinue
            if ($key) { foreach ($name in $key.GetValueNames()) {
                if (-not (Test-Disabled $run[0] $run[2] $name)) { @{ name = $name; command = "$($key.GetValue($name))" } }
            } }
        }
        foreach ($folder in @('HKCU', 'Startup'), @('HKLM', 'CommonStartup')) {
            $path = [Environment]::GetFolderPath($folder[1])
            if (-not $path) { continue }
            foreach ($link in Get-ChildItem -LiteralPath $path -Filter *.lnk) {
                if (Test-Disabled $folder[0] 'StartupFolder' $link.Name) { continue }
                $target = $shell.CreateShortcut($link.FullName)  # only opens it
                @{ name = $link.Name; command = "$($target.TargetPath) $($target.Arguments)" }
            }
        }
    )
}
Get-Fact 'update_days' {
    # The monthly update's own install date. Windows Update's "last installed" date also counts
    # antivirus lists, which arrive daily even on a PC that has missed updates for a year.
    $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages')
    $last = [int64]0
    foreach ($name in $root.GetSubKeyNames()) {
        if ($name -notlike 'Package_for_RollupFix~*') { continue }
        $key = $root.OpenSubKey($name)
        if ($key.GetValue('CurrentState') -ne 112) { continue }  # 112 is installed
        $time = ([int64]$key.GetValue('InstallTimeHigh') -shl 32) -bor ([int64]$key.GetValue('InstallTimeLow') -band 0xFFFFFFFFL)
        if ($time -gt $last) { $last = $time }
    }
    if ($last) { [int][Math]::Floor(([DateTime]::UtcNow - [DateTime]::FromFileTimeUtc($last)).TotalDays) }
}
$facts | ConvertTo-Json -Depth 5 -Compress
