//! Read-only Windows Firewall configuration for the local dashboard.

use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{E_INVALIDARG, S_FALSE, VARIANT_BOOL},
        NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, INetFwRule, INetFwRule2, INetFwRule3, NET_FW_ACTION,
            NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_MODIFY_STATE_GP_OVERRIDE,
            NET_FW_MODIFY_STATE_INBOUND_BLOCKED, NET_FW_MODIFY_STATE_OK, NET_FW_PROFILE_TYPE2,
            NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
            NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NetFwPolicy2,
        },
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch},
            Ole::IEnumVARIANT,
            Variant::VT_DISPATCH,
        },
    },
    core::{BSTR, IUnknown, Interface, VARIANT},
};
use windows_sys::Win32::{
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    System::SystemInformation::GetSystemWindowsDirectoryW,
    UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86},
};

const MAX_RULES: usize = 4096;
const ENUMERATION_BUDGET: Duration = Duration::from_secs(2);
const MAX_PATH_UNITS: usize = 32_767;
const MAX_RULE_NAME_UNITS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallProfile {
    Domain,
    Private,
    Public,
}

impl FirewallProfile {
    pub fn mask(self) -> i32 {
        self.windows_profile().0
    }

    fn windows_profile(self) -> NET_FW_PROFILE_TYPE2 {
        match self {
            Self::Domain => NET_FW_PROFILE2_DOMAIN,
            Self::Private => NET_FW_PROFILE2_PRIVATE,
            Self::Public => NET_FW_PROFILE2_PUBLIC,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallAction {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallDirection {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalPolicyModifyState {
    Ok,
    GroupPolicyOverride,
    InboundBlocked,
}

#[derive(Debug)]
pub struct FirewallProfileStatus {
    pub profile: FirewallProfile,
    pub enabled: Option<bool>,
    pub default_inbound: Option<FirewallAction>,
    pub default_outbound: Option<FirewallAction>,
    pub block_all_inbound: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleCoverage {
    NotRequested,
    Complete,
    Partial,
    Unavailable,
}

#[derive(Debug)]
pub struct FirewallRules {
    pub coverage: RuleCoverage,
    pub matching: Vec<FirewallRule>,
    pub inspected: usize,
}

#[derive(Debug)]
pub struct FirewallRule {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub direction: Option<FirewallDirection>,
    pub action: Option<FirewallAction>,
    pub profile_mask: Option<i32>,
    pub restrictions: RuleRestrictions,
}

/// Restriction flags retain only whether a configured limit was present. Protocol 256 means any.
#[derive(Debug)]
pub struct RuleRestrictions {
    pub protocol: Option<i32>,
    pub ports: Option<bool>,
    pub addresses: Option<bool>,
    pub interfaces: Option<bool>,
    pub identity: Option<bool>,
    pub authentication: Option<bool>,
    pub edge_traversal: Option<i32>,
}

#[derive(Debug)]
pub struct FirewallStatus {
    pub active_profile_mask: Option<i32>,
    pub profiles: [FirewallProfileStatus; 3],
    pub local_policy_modify_state: Option<LocalPolicyModifyState>,
    pub rules: FirewallRules,
}

/// Call on a dedicated dashboard job thread. No traffic or rule changes are performed.
pub fn read(executable: Option<&Path>) -> io::Result<FirewallStatus> {
    // The dashboard job thread initializes COM, uses all interfaces here and releases
    // them before the apartment guard uninitializes the same thread.
    let _apartment = crate::schedule::Apartment::initialize().map_err(io::Error::other)?;
    // SAFETY: The class ID is fixed and the initialized apartment owns the returned interface.
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(io::Error::other)?;
    // SAFETY: These synchronous getters use the live interface on its owning thread.
    // The bindings provide writable storage for the returned scalar values.
    let (active_profile_mask, local_policy_modify_state) = unsafe {
        (
            policy.CurrentProfileTypes().ok(),
            policy
                .LocalPolicyModifyState()
                .ok()
                .and_then(|state| match state {
                    NET_FW_MODIFY_STATE_OK => Some(LocalPolicyModifyState::Ok),
                    NET_FW_MODIFY_STATE_GP_OVERRIDE => {
                        Some(LocalPolicyModifyState::GroupPolicyOverride)
                    }
                    NET_FW_MODIFY_STATE_INBOUND_BLOCKED => {
                        Some(LocalPolicyModifyState::InboundBlocked)
                    }
                    _ => None,
                }),
        )
    };
    Ok(FirewallStatus {
        active_profile_mask,
        profiles: [
            FirewallProfile::Domain,
            FirewallProfile::Private,
            FirewallProfile::Public,
        ]
        .map(|profile| inspect_profile(&policy, profile)),
        local_policy_modify_state,
        rules: match executable {
            Some(executable) => inspect_rules(&policy, executable),
            None => empty_rules(RuleCoverage::NotRequested),
        },
    })
}

fn inspect_profile(policy: &INetFwPolicy2, profile: FirewallProfile) -> FirewallProfileStatus {
    let windows_profile = profile.windows_profile();
    // SAFETY: The policy belongs to the initialized calling thread. Bindings own
    // the scalar out parameters, and each call receives one supported profile.
    unsafe {
        FirewallProfileStatus {
            profile,
            enabled: policy
                .get_FirewallEnabled(windows_profile)
                .ok()
                .and_then(automation_bool),
            default_inbound: policy
                .get_DefaultInboundAction(windows_profile)
                .ok()
                .and_then(action),
            default_outbound: policy
                .get_DefaultOutboundAction(windows_profile)
                .ok()
                .and_then(action),
            block_all_inbound: policy
                .get_BlockAllInboundTraffic(windows_profile)
                .ok()
                .and_then(automation_bool),
        }
    }
}

fn empty_rules(coverage: RuleCoverage) -> FirewallRules {
    FirewallRules {
        coverage,
        matching: Vec::new(),
        inspected: 0,
    }
}

fn inspect_rules(policy: &INetFwPolicy2, executable: &Path) -> FirewallRules {
    let Some(executable) = executable.to_str().and_then(normalize_absolute_path) else {
        return empty_rules(RuleCoverage::Unavailable);
    };
    let executable: Vec<u16> = executable.encode_utf16().collect();
    // SAFETY: Both calls use the thread's live COM interfaces. The bindings
    // receive and own the returned referenced collection and enumerator.
    let enumerator = unsafe { policy.Rules().and_then(|rules| rules._NewEnum()) }
        .and_then(|value| value.cast::<IEnumVARIANT>());
    let Ok(enumerator) = enumerator else {
        return empty_rules(RuleCoverage::Unavailable);
    };
    let started = Instant::now();
    let mut roots = None;
    let mut report = empty_rules(RuleCoverage::Complete);
    while report.inspected < MAX_RULES && started.elapsed() < ENUMERATION_BUDGET {
        let mut value = [VARIANT::new()];
        let mut fetched = 0;
        // SAFETY: The initialized, writable VARIANT and fetched count are distinct
        // stack slots. The enumerator stays on its owning apartment thread.
        let result = unsafe { enumerator.Next(&mut value, &mut fetched) };
        if result.is_err() || fetched > 1 || (fetched == 0 && result != S_FALSE) {
            report.coverage = if report.inspected == 0 {
                RuleCoverage::Unavailable
            } else {
                RuleCoverage::Partial
            };
            return report;
        }
        if fetched == 0 {
            return report;
        }
        report.inspected += 1;
        match rule_interface(&value[0])
            .and_then(|rule| inspect_rule(&rule, &executable, &mut roots))
        {
            Ok(Some(rule)) => {
                if !rule.complete() {
                    report.coverage = RuleCoverage::Partial;
                }
                report.matching.push(rule);
            }
            Ok(None) => {}
            Err(_) => report.coverage = RuleCoverage::Partial,
        }
    }
    report.coverage = RuleCoverage::Partial;
    report
}

fn rule_interface(value: &VARIANT) -> windows::core::Result<INetFwRule> {
    // SAFETY: The VARIANT owns a valid COM payload from the enum. Check its tag
    // before borrowing the dispatch pointer, and keep the variant alive through
    // QueryInterface. The returned rule gets its own reference.
    unsafe {
        let tagged = &value.as_raw().Anonymous.Anonymous;
        if tagged.vt == VT_DISPATCH.0
            && let Some(dispatch) = IDispatch::from_raw_borrowed(&tagged.Anonymous.pdispVal)
        {
            return dispatch.cast();
        }
    }
    IUnknown::try_from(value)?.cast()
}

fn inspect_rule(
    rule: &INetFwRule,
    executable: &[u16],
    roots: &mut Option<SystemPaths>,
) -> windows::core::Result<Option<FirewallRule>> {
    // SAFETY: The interface is live on the enumerating thread. The binding owns
    // the returned BSTR and frees it after inspection.
    let application = unsafe { rule.ApplicationName()? };
    if application.is_empty() {
        return Ok(None);
    }
    let unresolved = || windows::core::Error::from_hresult(E_INVALIDARG);
    let application = bounded_string(&application, MAX_PATH_UNITS).ok_or_else(unresolved)?;
    if application.eq_ignore_ascii_case("System") || application == "*" {
        return Ok(None);
    }
    let application_path = if application.starts_with('%') {
        roots
            .get_or_insert_with(SystemPaths::read)
            .expand(&application)
    } else {
        normalize_absolute_path(&application)
    }
    .ok_or_else(unresolved)?;
    let application_path: Vec<u16> = application_path.encode_utf16().collect();
    if !same_windows_path(executable, &application_path)? {
        return Ok(None);
    }
    // SAFETY: The interface is live in this apartment. The binding owns the
    // returned BSTR and only its empty state is used for target scope.
    if unsafe { !rule.ServiceName()?.is_empty() } {
        return Ok(None);
    }
    let rule3: INetFwRule3 = rule.cast()?;
    // SAFETY: The rule3 interface belongs to this apartment. Its BSTR is owned
    // by the binding and only its empty state is used for target scope.
    if unsafe { !rule3.LocalAppPackageId()?.is_empty() } {
        return Ok(None);
    }
    let rule2: &INetFwRule2 = &rule3;
    // SAFETY: The synchronous getters use live rule interfaces on their
    // apartment thread. Bindings own all returned strings and variants.
    let details = unsafe {
        let protocol = rule
            .Protocol()
            .ok()
            .filter(|value| (0..=256).contains(value));
        let ports = match protocol {
            Some(6 | 17) => any_restriction([scope(rule.LocalPorts()), scope(rule.RemotePorts())]),
            Some(1 | 58) => scope(rule.IcmpTypesAndCodes()),
            Some(_) => Some(false),
            None => None,
        };
        FirewallRule {
            name: rule.Name().ok().and_then(|value| display_name(&value)),
            enabled: rule.Enabled().ok().and_then(automation_bool),
            direction: rule.Direction().ok().and_then(|direction| match direction {
                NET_FW_RULE_DIR_IN => Some(FirewallDirection::Inbound),
                NET_FW_RULE_DIR_OUT => Some(FirewallDirection::Outbound),
                _ => None,
            }),
            action: rule.Action().ok().and_then(action),
            profile_mask: rule.Profiles().ok(),
            restrictions: RuleRestrictions {
                protocol,
                ports,
                addresses: any_restriction([
                    scope(rule.LocalAddresses()),
                    scope(rule.RemoteAddresses()),
                ]),
                interfaces: any_restriction([
                    rule.Interfaces()
                        .ok()
                        .map(|interfaces| !interfaces.is_empty()),
                    scope(rule.InterfaceTypes()),
                ]),
                identity: any_restriction([
                    scope(rule3.LocalUserAuthorizedList()),
                    scope(rule3.RemoteUserAuthorizedList()),
                    scope(rule3.RemoteMachineAuthorizedList()),
                ]),
                authentication: rule3.SecureFlags().ok().map(|flags| flags != 0),
                edge_traversal: rule2
                    .EdgeTraversalOptions()
                    .ok()
                    .filter(|value| (0..=3).contains(value)),
            },
        }
    };
    Ok(Some(details))
}

impl FirewallRule {
    fn complete(&self) -> bool {
        let limits = &self.restrictions;
        self.name.is_some()
            && self.enabled.is_some()
            && self.direction.is_some()
            && self.action.is_some()
            && self.profile_mask.is_some()
            && limits.protocol.is_some()
            && limits.ports.is_some()
            && limits.addresses.is_some()
            && limits.interfaces.is_some()
            && limits.identity.is_some()
            && limits.authentication.is_some()
            && limits.edge_traversal.is_some()
    }
}

fn scope(value: windows::core::Result<BSTR>) -> Option<bool> {
    let value = value.ok()?;
    let value = bounded_string(&value, MAX_PATH_UNITS)?;
    let value = value.trim();
    Some(!value.is_empty() && value != "*" && !value.eq_ignore_ascii_case("All"))
}

fn any_restriction<const N: usize>(flags: [Option<bool>; N]) -> Option<bool> {
    if flags.contains(&Some(true)) {
        Some(true)
    } else if flags.contains(&None) {
        None
    } else {
        Some(false)
    }
}

fn bounded_string(value: &BSTR, max_units: usize) -> Option<String> {
    (value.len() <= max_units)
        .then(|| String::from_utf16(value.as_wide()).ok())
        .flatten()
}

fn display_name(value: &BSTR) -> Option<String> {
    let text = bounded_string(value, MAX_RULE_NAME_UNITS)?;
    let text: String = text
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    (!text.trim().is_empty()).then_some(text)
}

fn automation_bool(value: VARIANT_BOOL) -> Option<bool> {
    match value.0 {
        0 => Some(false),
        -1 => Some(true),
        _ => None,
    }
}

fn action(value: NET_FW_ACTION) -> Option<FirewallAction> {
    match value {
        NET_FW_ACTION_ALLOW => Some(FirewallAction::Allow),
        NET_FW_ACTION_BLOCK => Some(FirewallAction::Block),
        _ => None,
    }
}

#[derive(Default)]
struct SystemPaths {
    windows: Option<PathBuf>,
    program_files: Option<PathBuf>,
    program_files_x86: Option<PathBuf>,
}

impl SystemPaths {
    fn read() -> Self {
        let mut buffer = [0u16; 260];
        // SAFETY: The fixed stack buffer is writable for the supplied character
        // count. Use its contents only for a successful, in-bounds response.
        let length =
            unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        let windows = (length > 0 && (length as usize) < buffer.len())
            .then(|| {
                String::from_utf16(&buffer[..length as usize])
                    .ok()
                    .map(PathBuf::from)
            })
            .flatten();
        Self {
            windows,
            program_files: crate::known_folder(&FOLDERID_ProgramFiles).ok(),
            program_files_x86: crate::known_folder(&FOLDERID_ProgramFilesX86).ok(),
        }
    }

    fn expand(&self, application: &str) -> Option<String> {
        let (variable, suffix) = application.strip_prefix('%')?.split_once('%')?;
        if !(suffix.starts_with('\\') || suffix.starts_with('/')) {
            return None;
        }
        let root = if variable.eq_ignore_ascii_case("SystemRoot")
            || variable.eq_ignore_ascii_case("windir")
        {
            self.windows.as_deref()
        } else if variable.eq_ignore_ascii_case("ProgramFiles")
            || variable.eq_ignore_ascii_case("ProgramW6432")
        {
            self.program_files.as_deref()
        } else if variable.eq_ignore_ascii_case("ProgramFiles(x86)") {
            self.program_files_x86.as_deref()
        } else {
            None
        }?;
        let root = root.to_str()?.trim_end_matches(['\\', '/']);
        normalize_absolute_path(&format!("{root}{suffix}"))
    }
}

/// Compare unambiguous Win32 DOS-drive path spelling without touching the file
/// or resolving arbitrary environment variables, aliases, or network locations.
fn normalize_absolute_path(path: &str) -> Option<String> {
    if path.len() > MAX_PATH_UNITS * 4 {
        return None;
    }
    let path = if let Some(verbatim) = path.strip_prefix(r"\\?\") {
        if verbatim.contains('/') {
            return None;
        }
        verbatim.to_owned()
    } else {
        path.replace('/', "\\")
    };
    let [drive, b':', b'\\', ..] = path.as_bytes() else {
        return None;
    };
    if !drive.is_ascii_alphabetic()
        || path.encode_utf16().count() > MAX_PATH_UNITS
        || path[3..].split('\\').any(|part| {
            part.is_empty()
                || part.ends_with(['.', ' '])
                || part.contains([':', '"', '<', '>', '|', '?', '*', '%', '~'])
                || part.chars().any(char::is_control)
        })
    {
        return None;
    }
    Some(path)
}

fn same_windows_path(left: &[u16], right: &[u16]) -> windows::core::Result<bool> {
    let left_len =
        i32::try_from(left.len()).map_err(|_| windows::core::Error::from_hresult(E_INVALIDARG))?;
    let right_len =
        i32::try_from(right.len()).map_err(|_| windows::core::Error::from_hresult(E_INVALIDARG))?;
    // SAFETY: Both UTF-16 buffers remain live during the synchronous call.
    // Each explicit length describes the corresponding buffer.
    let comparison =
        unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) };
    match comparison {
        0 => Err(windows::core::Error::from_win32()),
        _ => Ok(comparison == CSTR_EQUAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_absolute_paths_and_rejects_ambiguous_spelling() {
        assert_eq!(
            normalize_absolute_path(r"\\?\C:\Apps\Tool.exe").as_deref(),
            Some(r"C:\Apps\Tool.exe")
        );
        assert_eq!(
            normalize_absolute_path("C:/Apps/Tool.exe").as_deref(),
            Some(r"C:\Apps\Tool.exe")
        );
        for path in [
            "Tool.exe",
            "C:Tool.exe",
            r"C:\Apps\..\Tool.exe",
            r"C:\Apps\Tool.exe ",
            r"C:\Apps\Tool.exe:other",
            r"C:\PROGRA~1\Tool.exe",
            r"\\server\share\Tool.exe",
        ] {
            assert!(normalize_absolute_path(path).is_none(), "{path}");
        }
    }

    #[test]
    fn resolves_only_known_system_environment_prefixes() {
        let roots = SystemPaths {
            windows: Some(PathBuf::from(r"C:\Windows")),
            ..Default::default()
        };
        assert_eq!(
            roots.expand(r"%wInDiR%/System32/Tool.exe").as_deref(),
            Some(r"C:\Windows\System32\Tool.exe")
        );
        for value in [
            r"%USERPROFILE%\Tool.exe",
            r"%SystemRoot%Tool.exe",
            r"%SystemRoot%\%TEMP%\Tool.exe",
        ] {
            assert!(roots.expand(value).is_none());
        }
    }

    #[test]
    fn compares_entire_executable_path_with_windows_ordinal_case_rules() {
        let path = |value| {
            normalize_absolute_path(value)
                .unwrap()
                .encode_utf16()
                .collect::<Vec<_>>()
        };
        assert!(same_windows_path(&path("c:/Apps/TOOL.exe"), &path(r"C:\Apps\Tool.exe")).unwrap());
        assert!(
            !same_windows_path(&path(r"C:\Other\Tool.exe"), &path(r"C:\Apps\Tool.exe")).unwrap()
        );
    }

    #[test]
    #[ignore = "Queries live Windows Firewall settings as the current user"]
    fn native_firewall_read_only() {
        let status = read(None).expect("read local firewall posture");
        assert_eq!(status.rules.coverage, RuleCoverage::NotRequested);
        assert!(status.active_profile_mask.is_some());
        let executable = std::env::current_exe().expect("test executable path");
        let status = read(Some(&executable)).expect("read attached firewall rules");
        assert_ne!(status.rules.coverage, RuleCoverage::Unavailable);
        eprintln!(
            "Active firewall profile mask: {:?}; rule coverage: {:?}; rules inspected: {}; test executable matches: {}",
            status.active_profile_mask,
            status.rules.coverage,
            status.rules.inspected,
            status.rules.matching.len()
        );
        if let Some(fixture) = std::env::var_os("TE_OPTIMIZER_FIREWALL_FIXTURE") {
            let fixture = PathBuf::from(fixture);
            let status = read(Some(&fixture)).expect("read rules for existing executable fixture");
            assert!(status.rules.matching.iter().any(|rule| rule.complete()));
            eprintln!(
                "Existing executable fixture matches: {}; coverage: {:?}",
                status.rules.matching.len(),
                status.rules.coverage
            );
        }
    }
}
