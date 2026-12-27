//! Best-effort inbound diagnostics. Only an explicit repair asks for privilege.

use std::net::Ipv4Addr;

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Allowed,
    Blocked,
    NoRule,
    Restricted,
    BlockAll,
    Unknown,
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fixed {
    Done,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub tcp: State,
    pub udp: State,
    pub local: Option<Ipv4Addr>,
    #[cfg(windows)]
    scope: Option<os::Scope>,
}

impl Report {
    fn both(local: Option<Ipv4Addr>, state: State) -> Self {
        Self {
            local,
            tcp: state,
            udp: state,
            #[cfg(windows)]
            scope: None,
        }
    }

    pub fn problem(&self) -> bool {
        #[cfg(windows)]
        return self.tcp != State::Allowed || self.udp != State::Allowed;
        #[cfg(not(windows))]
        matches!(self.tcp, State::Blocked | State::BlockAll)
    }

    pub fn can_fix(&self) -> bool {
        #[cfg(windows)]
        return self
            .scope
            .as_ref()
            .is_some_and(|scope| scope.profile == "Private")
            && self.local.is_some_and(|ip| ip.is_private())
            && self.problem()
            && [self.tcp, self.udp]
                .iter()
                .all(|s| matches!(s, State::NoRule | State::Allowed));
        #[cfg(not(windows))]
        return cfg!(target_os = "macos") && self.tcp == State::Blocked;
    }

    pub fn summary(&self) -> String {
        #[cfg(windows)]
        return os::summary(self);
        #[cfg(not(windows))]
        match self.tcp {
            State::Blocked => "Allow incoming connections for this Switchboard app.".into(),
            State::BlockAll => "All incoming connections are blocked. Review firewall settings or connect from here.".into(),
            _ => String::new(),
        }
    }
}

/// Run off the UI thread.
pub fn check(local: Option<Ipv4Addr>) -> Report {
    #[cfg(windows)]
    return os::check(local).unwrap_or_else(|| Report::both(local, State::Unknown));
    #[cfg(not(windows))]
    Report::both(local, os::check(local))
}

pub fn fix(report: &Report) -> Fixed {
    if !report.can_fix() {
        return Fixed::Failed;
    }
    #[cfg(windows)]
    return os::fix(report);
    #[cfg(not(windows))]
    os::fix()
}

pub fn open_settings() {
    os::open_settings()
}

#[cfg(windows)]
mod os {
    use super::{Fixed, Report, State};
    use std::{net::Ipv4Addr, os::windows::process::CommandExt, path::PathBuf, process::Command};

    const NO_WINDOW: u32 = 0x0800_0000;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Scope {
        pub profile: String,
        exe: String,
        snapshot: String,
    }

    pub(super) fn summary(report: &Report) -> String {
        let (Some(scope), Some(ip)) = (&report.scope, report.local) else {
            return "Couldn't verify the selected network and its firewall rules. Review settings manually.".into();
        };
        let label = |s| match s {
            State::Allowed => "allowed",
            State::Blocked => "block rule",
            State::Restricted => "restricted by policy or rule",
            State::BlockAll => "all inbound blocked",
            State::NoRule => "no allow rule",
            State::Unknown => "unknown",
        };
        let action = if report.can_fix() {
            "Add missing inbound rules for this adapter's private profile and local subnet only."
        } else if [report.tcp, report.udp].contains(&State::Blocked) {
            "Block rules take priority. Review them manually."
        } else if [report.tcp, report.udp].contains(&State::Restricted) {
            "Review restrictions manually. Existing rules will be kept."
        } else if report.tcp == State::BlockAll {
            "Review firewall settings or connect from here."
        } else {
            "Automatic repair requires a private LAN address and Private profile."
        };
        format!(
            "{} · {ip} · TCP 42681 (connection) {} · UDP 42682 (discovery) {}\n{}\n{action}",
            scope.profile,
            label(report.tcp),
            label(report.udp),
            scope.exe
        )
    }

    fn parse(snapshot: &str, ip: Ipv4Addr, exe: String) -> Option<Report> {
        let fields: Vec<_> = snapshot.split_whitespace().collect();
        let [profile @ ("Private" | "Public" | "Domain"), token, tcp, udp] = fields[..] else {
            return None;
        };
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return None;
        }
        let state = |s| {
            Some(match s {
                "allowed" => State::Allowed,
                "blocked" => State::Blocked,
                "restricted" => State::Restricted,
                "missing" => State::NoRule,
                "all" => State::BlockAll,
                _ => return None,
            })
        };
        Some(Report {
            local: Some(ip),
            tcp: state(tcp)?,
            udp: state(udp)?,
            scope: Some(Scope {
                profile: profile.to_owned(),
                exe,
                snapshot: fields.join(" "),
            }),
        })
    }

    // Resolve the program we'll elevate independently of PATH, the working
    // directory and environment overrides.
    fn powershell() -> Option<PathBuf> {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        }
        let mut buffer = [0; 260];
        // SAFETY: the writable buffer contains exactly size UTF-16 units.
        let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if len == 0 || len >= buffer.len() {
            return None;
        }
        Some(
            PathBuf::from(String::from_utf16(&buffer[..len]).ok()?)
                .join(r"WindowsPowerShell\v1.0\powershell.exe"),
        )
    }

    fn run(script: &str) -> Option<String> {
        let out = Command::new(powershell()?)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &encode(script),
            ])
            .creation_flags(NO_WINDOW)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    pub(super) fn check(local: Option<Ipv4Addr>) -> Option<Report> {
        let ip = local?;
        let exe = std::env::current_exe()
            .ok()?
            .into_os_string()
            .into_string()
            .ok()?;
        if exe.contains(['%', '*', '?', '\n', '\r'])
            || !exe.as_bytes().get(1..3).is_some_and(|b| b == b":\\")
        {
            return None;
        }
        let output = run(&script(ip, &exe, ""))?;
        parse(&output, ip, exe)
    }

    // Treat even PowerShell's typographic quotation marks in file names as data.
    fn script(ip: Ipv4Addr, exe: &str, expected: &str) -> String {
        format!("$ip = '{ip}'\n$exe = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{}'))\n$expected = '{expected}'\n{POLICY}", encode(exe))
    }

    // Re-read effective policy after elevation. Never edit an existing rule.
    // The adapter identity and port decisions must still match the preview.
    const POLICY: &str = r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
$address = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $ip)
if ($address.Count -ne 1) { throw 'Address changed' }
$network = @(Get-NetConnectionProfile -InterfaceIndex $address[0].InterfaceIndex)
if ($network.Count -ne 1) { throw 'Network changed' }
$alias = $network[0].InterfaceAlias
if (!$alias -or $alias -eq 'Any' -or $alias -match '[*?\[\]\x60]') { throw 'Ambiguous interface' }
$identity = "$($address[0].InterfaceIndex)/$($address[0].PrefixLength)/$alias/$($network[0].Name)"
$token = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($identity))
$profile = switch ("$($network[0].NetworkCategory)") {
    Private { 'Private' }
    Public { 'Public' }
    DomainAuthenticated { 'Domain' }
    default { throw 'Unknown profile' }
}
$fw = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $profile
$ports = @{ TCP = 42681; UDP = 42682 }

function Test-Port($list, $number) {
    foreach ($item in $list) {
        if ($item -eq 'Any' -or "$item" -eq "$number") { return $true }
        if ($item -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le $number -and [int]$Matches[2] -ge $number) { return $true }
    }
    return $false
}

function Get-Decisions {
    if ("$($fw.Enabled)" -eq 'False') { return 'allowed','allowed' }
    if ("$($fw.Enabled)" -ne 'True') { throw 'Unknown firewall state' }
    if ("$($fw.AllowInboundRules)" -eq 'False') { return 'all','all' }
    if ("$($fw.AllowLocalFirewallRules)" -eq 'False') { return 'restricted','restricted' }
    if ("$($fw.AllowInboundRules)" -notin @('True','NotConfigured') -or
        "$($fw.AllowLocalFirewallRules)" -notin @('True','NotConfigured')) { throw 'Unknown policy' }
    $base = switch ("$($fw.DefaultInboundAction)") {
        Allow { 'allowed' }
        Block { 'missing' }
        NotConfigured { 'missing' }
        default { throw 'Unknown inbound policy' }
    }
    $result = @{ TCP = $base; UDP = $base }
    $apps = Get-NetFirewallApplicationFilter -PolicyStore ActiveStore
    foreach ($app in $apps) {
        if (!$app.Program -or ($app.Package -and $app.Package -ne 'Any')) { continue }
        $generic = $app.Program -eq 'Any'
        if (!$generic -and [Environment]::ExpandEnvironmentVariables($app.Program) -ne $exe) { continue }
        $rule = $app | Get-NetFirewallRule
        if ("$($rule.Direction)" -ne 'Inbound') { continue }
        $enabled = "$($rule.Enabled)" -eq 'True'
        if (!$enabled -and $generic) { continue }
        if ("$($rule.Profile)" -ne 'Any' -and ("$($rule.Profile)" -split ',\s*') -notcontains $profile) { continue }
        $port = $rule | Get-NetFirewallPortFilter
        foreach ($proto in $ports.Keys) {
            if ("$($port.Protocol)" -notin @('Any', $proto)) { continue }
            if (!(Test-Port $port.LocalPort $ports[$proto])) { continue }
            $service = ($rule | Get-NetFirewallServiceFilter).Service
            if ($generic -and $service -ne 'Any') { continue }
            if ($enabled -and "$($rule.Action)" -eq 'Block') { $result[$proto] = 'blocked'; continue }
            if ($result[$proto] -eq 'blocked') { continue }
            $scope = $rule | Get-NetFirewallAddressFilter
            $interfaces = ($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias
            $security = $rule | Get-NetFirewallSecurityFilter
            if ($enabled -and "$($rule.Action)" -eq 'Allow' -and
                !$rule.PolicyAppId -and "$($security.Authentication)" -eq 'NotRequired' -and
                "$($security.LocalUser)" -in @('Any','') -and
                "$($scope.RemoteAddress)" -in @('Any','LocalSubnet','LocalSubnet4') -and
                "$($scope.LocalAddress)" -eq 'Any' -and
                "$interfaces" -in @('Any',$alias) -and
                "$($port.RemotePort)" -eq 'Any' -and
                $service -eq 'Any' -and
                ($rule | Get-NetFirewallInterfaceTypeFilter).InterfaceType -eq 'Any') {
                $result[$proto] = 'allowed'
            } elseif ($result[$proto] -ne 'allowed') {
                $result[$proto] = 'restricted'
            }
        }
    }
    return $result.TCP,$result.UDP
}

$tcp,$udp = Get-Decisions
$snapshot = "$profile $token $tcp $udp"
if (!$expected) { $snapshot; return }
if ($snapshot -cne $expected -or $profile -ne 'Private' -or
    $tcp -notin @('allowed','missing') -or $udp -notin @('allowed','missing')) {
    throw 'Policy changed'
}
$created = @()
try {
    foreach ($proto in @('TCP','UDP')) {
        if (($proto -eq 'TCP' -and $tcp -eq 'allowed') -or ($proto -eq 'UDP' -and $udp -eq 'allowed')) { continue }
        $params = @{
            Name = "Switchboard-$([guid]::NewGuid())"
            DisplayName = "Switchboard ($proto $($ports[$proto]))"
            Direction = 'Inbound'; Action = 'Allow'; Program = $exe
            Profile = 'Private'; InterfaceAlias = $alias; RemoteAddress = 'LocalSubnet'
            Protocol = $proto; LocalPort = $ports[$proto]
        }
        $created += New-NetFirewallRule @params
    }
} catch {
    foreach ($own in $created) { Remove-NetFirewallRule -InputObject $own -ErrorAction Continue }
    throw
}
"#;

    /// Base64 of UTF-16LE, as `powershell -EncodedCommand` wants it.
    fn encode(script: &str) -> String {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn launch_error(code: u32) -> Fixed {
        if code == windows_sys::Win32::Foundation::ERROR_CANCELLED {
            Fixed::Cancelled
        } else {
            Fixed::Failed
        }
    }

    pub(super) fn fix(report: &Report) -> Fixed {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError},
            System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
            UI::{
                Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
                WindowsAndMessaging::SW_HIDE,
            },
        };
        let (Some(ip), Some(scope)) = (report.local, &report.scope) else {
            return Fixed::Failed;
        };
        let script = script(ip, &scope.exe, &scope.snapshot);
        let params = format!(
            "-NoProfile -NonInteractive -EncodedCommand {}",
            encode(&script)
        );
        if params.len() > 32000 {
            return Fixed::Failed;
        }
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let Some(shell) = powershell() else {
            return Fixed::Failed;
        };
        let (verb, file, params) = (wide("runas"), wide(&shell.to_string_lossy()), wide(&params));
        // SAFETY: SHELLEXECUTEINFOW is plain data; all-zero is its documented empty state.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;
        // SAFETY: `info` and the strings it points to outlive the call.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            // SAFETY: reads this thread's last error.
            return launch_error(unsafe { GetLastError() });
        }
        if info.hProcess.is_null() {
            return Fixed::Failed;
        }
        let mut code = 1u32;
        // SAFETY: hProcess is a process handle we own until CloseHandle.
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
        }
        if code == 0 {
            Fixed::Done
        } else {
            Fixed::Failed
        }
    }

    pub fn open_settings() {
        let _ = Command::new("explorer.exe")
            .arg("windowsdefender://network/")
            .spawn();
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_repair_private_missing_rules() {
            let check = |profile: &str, ip| parse(profile, ip, "app".into()).unwrap().can_fix();
            let ip = Ipv4Addr::new(192, 168, 0, 1);
            assert!(check("Private AA missing allowed", ip));
            assert!(!check("Private AA blocked missing", ip));
            assert!(!check("Private AA restricted missing", ip));
            assert!(!check("Public AA missing missing", ip));
            assert!(!check("Domain AA missing missing", ip));
            assert!(!check("Private AA missing missing", Ipv4Addr::LOCALHOST));
            assert!(parse("Private AA ?? missing", ip, "app".into()).is_none());
            assert_eq!(launch_error(1223), Fixed::Cancelled);
            assert_eq!(launch_error(5), Fixed::Failed);
            assert_eq!(encode("dir"), "ZABpAHIA");
            assert_eq!(encode("ab"), "YQBiAA==");
        }

        #[test]
        fn mock_policy_and_repair() {
            // Rename every system firewall command before evaluation. No
            // administrator prompt, live firewall access or module imports.
            let policy = script(Ipv4Addr::new(192, 168, 0, 1), r"C:\O'Brien\app.exe", "")
                .replace("Get-Net", "MockGet-Net")
                .replace("New-Net", "MockNew-Net")
                .replace("Remove-Net", "MockRemove-Net")
                .replace("$expected = ''", "");
            let fixture = include_str!("firewall_test.ps1").replace("# POLICY", &policy);
            assert_eq!(run(&fixture).as_deref(), Some("ok"));
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn mac_firewall_state(global: &str, all: Option<&str>, app: Option<&str>) -> State {
    // socketfilterfw can return a diagnostic instead of a policy. Unknown
    // output or a failed query must never be described as an allowance.
    if global.contains("disabled") {
        return State::Allowed;
    }
    if !global.contains("enabled") {
        return State::Unknown;
    }
    match all {
        Some(s) if s.contains("enabled") => return State::BlockAll,
        Some(s) if s.contains("disabled") => (),
        _ => return State::Unknown,
    }
    match app {
        Some(s) if s.contains("is blocked") => State::Blocked,
        Some(s) if s.contains("is not blocked") || s.contains("is allowed") => State::Allowed,
        _ => State::Unknown,
    }
}

#[cfg(test)]
mod mac_tests {
    use super::*;

    #[test]
    fn unreadable_firewall_policy_is_never_inferred_to_be_an_allowance() {
        assert_eq!(mac_firewall_state("", None, None), State::Unknown);
        assert_eq!(mac_firewall_state("disabled", None, None), State::Allowed);
        assert_eq!(
            mac_firewall_state("enabled", None, Some("is not blocked")),
            State::Unknown
        );
        assert_eq!(
            mac_firewall_state("enabled", Some("enabled"), Some("is allowed")),
            State::BlockAll
        );
        let check = |s| mac_firewall_state("enabled", Some("disabled"), Some(s));
        assert_eq!(check("application not found"), State::Unknown);
        assert_eq!(check("application is blocked"), State::Blocked);
        assert_eq!(check("application is not blocked"), State::Allowed);
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::{Fixed, State};
    use std::{net::Ipv4Addr, path::PathBuf, process::Command};

    const TOOL: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

    fn ask(args: &[&str]) -> Option<String> {
        let out = Command::new(TOOL).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).to_lowercase())
    }

    /// The app bundle this program runs from, which is what the firewall lists.
    fn bundle() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        exe.ancestors()
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .map(PathBuf::from)
    }

    pub fn check(_local: Option<Ipv4Addr>) -> State {
        let Some(global) = ask(&["--getglobalstate"]) else {
            return State::Unknown;
        };
        let all = ask(&["--getblockall"]);
        let app = bundle().and_then(|b| ask(&["--getappblocked", b.to_str()?]));
        super::mac_firewall_state(&global, all.as_deref(), app.as_deref())
    }

    pub fn fix() -> Fixed {
        let Some(app) = bundle() else {
            return Fixed::Failed;
        };
        if check(None) != State::Blocked {
            return Fixed::Failed;
        }
        // Pass the path as an argument and quote it as data in the shell.
        let script = format!(
            r#"on run argv
    set targetApp to quoted form of (item 1 of argv)
    do shell script ("{TOOL} --unblockapp " & targetApp) with administrator privileges
end run"#
        );
        match Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .arg(app)
            .output()
        {
            Ok(out) if out.status.success() => Fixed::Done,
            // osascript reports a cancelled password prompt as error -128.
            Ok(out) if String::from_utf8_lossy(&out.stderr).contains("-128") => Fixed::Cancelled,
            _ => Fixed::Failed,
        }
    }

    pub fn open_settings() {
        let _ = Command::new("/usr/bin/open")
            .arg("x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall")
            .spawn();
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::{Fixed, State};
    use std::net::Ipv4Addr;

    pub fn check(_local: Option<Ipv4Addr>) -> State {
        State::Unknown
    }

    pub fn fix() -> Fixed {
        Fixed::Failed
    }

    pub fn open_settings() {}
}
