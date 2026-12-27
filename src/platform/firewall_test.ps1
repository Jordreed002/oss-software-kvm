$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$program = "C:\O'Brien\app.exe"
$category = 'Private'
$fwPolicy = @{ Enabled='True'; DefaultInboundAction='Block'; AllowInboundRules='True'; AllowLocalFirewallRules='NotConfigured' }
function MockGet-NetIPAddress { @{ InterfaceIndex=5; PrefixLength=24 } }
function MockGet-NetConnectionProfile { @{ InterfaceAlias='LAN'; NetworkCategory=$category; Name='Home' } }
function MockGet-NetFirewallProfile { $fwPolicy }
function MockGet-NetFirewallApplicationFilter { $rules }
function MockGet-NetFirewallRule { process { $_ } }
function MockGet-NetFirewallPortFilter { process { $_ } }
function MockGet-NetFirewallAddressFilter { process { $_ } }
function MockGet-NetFirewallInterfaceFilter { process { $_ } }
function MockGet-NetFirewallServiceFilter { @{ Service='Any' } }
function MockGet-NetFirewallSecurityFilter { @{ Authentication=$authentication; LocalUser='Any' } }
function MockGet-NetFirewallInterfaceTypeFilter { @{ InterfaceType='Any' } }
function MockNew-NetFirewallRule {
    param($Program,$Protocol,$LocalPort,$Profile,$RemoteAddress,$InterfaceAlias,$Name,$Action,$Direction)
    if ($Profile -ne 'Private' -or $RemoteAddress -ne 'LocalSubnet' -or $InterfaceAlias -ne 'LAN' -or
        $Name -notlike 'Switchboard-*' -or $Action -ne 'Allow' -or $Direction -ne 'Inbound' -or
        $Program -ne $script:program) { throw 'scope' }
    if ($fail -and $Protocol -eq 'UDP') { throw 'write failed' }
    $script:writes += "$Protocol/$LocalPort"
    $Name
}
function MockRemove-NetFirewallRule {
    param($InputObject)
    if ($InputObject -notlike 'Switchboard-*') { throw 'foreign rule' }
    $script:removed++
}
function Invoke-Policy($expected) {
# POLICY
}
function Assert-Policy($status) {
    if ((Invoke-Policy) -notlike "Private * $status") { throw $status }
}
$writes = @()
$removed = 0
$authentication = 'NotRequired'
$rules = @()
$both = Invoke-Policy
Assert-Policy 'missing missing'
$rule = @{ Direction='Inbound'; Enabled='True'; Profile='Private, Public'; Program=$program; Action='Allow';
    Protocol='TCP'; LocalPort='42680-42681'; RemotePort='Any'; LocalAddress='Any'; RemoteAddress='LocalSubnet'; InterfaceAlias='LAN' }
$rules = @($rule)
Assert-Policy 'allowed missing'
$one = Invoke-Policy
$authentication = 'Required'
Assert-Policy 'restricted missing'
$authentication = 'NotRequired'
$rule.Enabled = 'False'
Assert-Policy 'restricted missing'
$rule.Enabled = 'True'
$rule.Program = 'C:\different\app.exe'
Assert-Policy 'missing missing'
$rule.Program = $program
$rule.Protocol = 'UDP'
$rule.LocalPort = '42682'
Assert-Policy 'missing allowed'
$rule.Protocol = 'TCP'
$rule.LocalPort = '42681'
$rule.RemoteAddress = '192.168.0.2'
Assert-Policy 'restricted missing'
$rule.RemoteAddress = 'LocalSubnet'
$block = $rule.Clone()
$block.Action = 'Block'
$block.Program = 'Any'
$rules += $block
Assert-Policy 'blocked missing'
try { Invoke-Policy $one; throw 'unexpected write' } catch { if ($_.Exception.Message -ne 'Policy changed') { throw } }
$block.LocalPort = 80
Assert-Policy 'allowed missing'
$category = 'Public'
try { Invoke-Policy $one; throw 'unexpected write' } catch { if ($_.Exception.Message -ne 'Policy changed') { throw } }
$category = 'Private'
Invoke-Policy $one
if ("$writes" -ne 'UDP/42682') { throw 'unexpected ports' }
$rules = @()
$fail = $true
try { Invoke-Policy $both; throw 'missing failure' } catch { if ($_.Exception.Message -ne 'write failed') { throw } }
if ("$writes" -ne 'UDP/42682 TCP/42681' -or $removed -ne 1) { throw 'rollback' }
$fwPolicy.AllowInboundRules = 'False'
Assert-Policy 'all all'
$fwPolicy.AllowInboundRules = 'True'
$fwPolicy.AllowLocalFirewallRules = 'False'
Assert-Policy 'restricted restricted'
'ok'
