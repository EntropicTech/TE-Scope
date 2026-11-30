use super::{PolicyRead, stamp};
use crate::{
    cleanup::page_controls,
    theme::{self, Tone},
};
use eframe::egui;
use optimizer_windows::firewall_status::{
    FirewallAction, FirewallDirection, FirewallProfile, FirewallProfileStatus, FirewallRule,
    FirewallStatus, LocalPolicyModifyState, RuleCoverage,
};
use std::{collections::BTreeMap, path::Path};

const PROFILES: [FirewallProfile; 3] = [
    FirewallProfile::Domain,
    FirewallProfile::Private,
    FirewallProfile::Public,
];
const SUMMARY_ROWS: usize = 4;
const RULES_PER_PAGE: usize = 16;

pub(super) struct PolicySnapshot {
    status: FirewallStatus,
    groups: BTreeMap<RuleGroup, usize>,
}

impl PolicySnapshot {
    pub(super) fn new(status: FirewallStatus) -> Self {
        let mut groups = BTreeMap::new();
        for rule in &status.rules.matching {
            *groups
                .entry(RuleGroup::from_rule(rule, status.active_profile_mask))
                .or_default() += 1;
        }
        Self { status, groups }
    }
}

pub(super) fn show_posture(ui: &mut egui::Ui, policy: Option<&PolicyRead>) {
    theme::section(ui, "Windows Firewall");
    let Some(policy) = policy else {
        theme::muted(ui, "Reading Windows firewall profiles…");
        return;
    };
    let status = match &policy.result {
        Ok(snapshot) => &snapshot.status,
        Err(error) => {
            theme::status(ui, "Firewall settings unavailable", Tone::Issue);
            ui.collapsing("Windows error", |ui| theme::muted(ui, error.to_string()));
            return;
        }
    };
    let mask = status.active_profile_mask.unwrap_or_default();
    let active = status
        .profiles
        .iter()
        .filter(|item| mask & item.profile.mask() != 0);
    if active.clone().next().is_none() {
        theme::status(ui, "Active profile unavailable", Tone::Neutral);
    }
    for profile in active {
        show_profile_status(ui, profile, true);
    }
    match status.local_policy_modify_state {
        Some(LocalPolicyModifyState::GroupPolicyOverride) => {
            theme::status(ui, "Managed policy can override local rules", Tone::Warning);
        }
        Some(LocalPolicyModifyState::InboundBlocked) => {
            theme::status(
                ui,
                "Windows reports inbound blocking from the current policy",
                Tone::Neutral,
            );
        }
        Some(LocalPolicyModifyState::Ok) => {}
        None => theme::muted(ui, "Local policy status unavailable."),
    }
    ui.collapsing("All configured profiles", |ui| {
        for profile in &status.profiles {
            show_profile_status(ui, profile, mask & profile.profile.mask() != 0);
        }
        theme::muted(ui, format!("Settings read {}", stamp(policy.captured_at)));
    });
}

fn show_profile_status(ui: &mut egui::Ui, status: &FirewallProfileStatus, active: bool) {
    ui.horizontal_wrapped(|ui| {
        let profile = profile_name(status.profile);
        if active {
            ui.strong(format!("{profile} profile active"));
        } else {
            ui.strong(format!("{profile} profile"));
        }
        let (label, tone) = match status.enabled {
            Some(true) => ("Locally enabled", Tone::Accent),
            Some(false) => ("Locally disabled", Tone::Warning),
            None => ("Enabled state unavailable", Tone::Neutral),
        };
        theme::status(ui, label, tone);
        theme::muted(
            ui,
            format!("Default inbound · {}", action_name(status.default_inbound)),
        );
        theme::muted(
            ui,
            format!(
                "Default outbound · {}",
                action_name(status.default_outbound)
            ),
        );
        if status.block_all_inbound == Some(true) {
            theme::muted(ui, "Block all inbound configured");
        }
    });
}

fn profile_name(profile: FirewallProfile) -> &'static str {
    match profile {
        FirewallProfile::Domain => "Domain",
        FirewallProfile::Private => "Private",
        FirewallProfile::Public => "Public",
    }
}

fn action_name(action: Option<FirewallAction>) -> &'static str {
    match action {
        Some(FirewallAction::Allow) => "Allow",
        Some(FirewallAction::Block) => "Block",
        None => "Unavailable",
    }
}

fn known_profile_mask() -> i32 {
    PROFILES
        .iter()
        .fold(0, |mask, profile| mask | profile.mask())
}

fn rule_profile_names(mask: Option<i32>) -> String {
    let Some(mask) = mask else {
        return "Profiles unavailable".into();
    };
    if mask == i32::MAX {
        return "All profiles".into();
    }
    let mut labels: Vec<_> = PROFILES
        .iter()
        .filter(|profile| mask & profile.mask() != 0)
        .map(|profile| profile_name(*profile))
        .collect();
    if mask & !known_profile_mask() != 0 {
        labels.push("Other profile flags");
    }
    if labels.is_empty() {
        "No profile flags reported".into()
    } else {
        labels.join(", ")
    }
}

fn active_profile_text(mask: Option<i32>) -> String {
    match mask.filter(|mask| mask & known_profile_mask() != 0) {
        Some(mask) => format!("Active profiles · {}", rule_profile_names(Some(mask))),
        None => "Active profile unavailable".into(),
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RuleRelation {
    ActiveProfile,
    OtherProfiles,
    UnknownProfile,
    UnknownEnabled,
    Disabled,
}

impl RuleRelation {
    fn of(enabled: Option<bool>, profiles: Option<i32>, active: Option<i32>) -> Self {
        match enabled {
            None => Self::UnknownEnabled,
            Some(false) => Self::Disabled,
            Some(true) => match (profiles, active) {
                (Some(profiles), Some(active)) if profiles & active & known_profile_mask() != 0 => {
                    Self::ActiveProfile
                }
                (Some(profiles), Some(active))
                    if profiles != 0
                        && active != 0
                        && (profiles | active) & !known_profile_mask() == 0 =>
                {
                    Self::OtherProfiles
                }
                _ => Self::UnknownProfile,
            },
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ActiveProfile => "Includes an active profile",
            Self::OtherProfiles => "Other profiles only",
            Self::UnknownProfile => "Profile match unavailable",
            Self::UnknownEnabled => "Enabled state unavailable",
            Self::Disabled => "Disabled",
        }
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct RuleGroup {
    relation: RuleRelation,
    description: &'static str,
    profiles: Option<i32>,
}

impl RuleGroup {
    fn from_rule(rule: &FirewallRule, active: Option<i32>) -> Self {
        use FirewallAction::{Allow, Block};
        use FirewallDirection::{Inbound, Outbound};

        let description = match (rule.direction, rule.action) {
            (Some(Inbound), Some(Allow)) => "inbound allow",
            (Some(Inbound), Some(Block)) => "inbound block",
            (Some(Outbound), Some(Allow)) => "outbound allow",
            (Some(Outbound), Some(Block)) => "outbound block",
            (Some(Inbound), None) => "inbound",
            (Some(Outbound), None) => "outbound",
            (None, Some(Allow)) => "allow",
            (None, Some(Block)) => "block",
            (None, None) => "configured",
        };
        Self {
            relation: RuleRelation::of(rule.enabled, rule.profile_mask, active),
            description,
            profiles: rule.profile_mask,
        }
    }

    fn show(self, ui: &mut egui::Ui, count: usize) {
        ui.horizontal_wrapped(|ui| {
            let noun = if count == 1 { "rule" } else { "rules" };
            let enabled = match self.relation {
                RuleRelation::ActiveProfile
                | RuleRelation::OtherProfiles
                | RuleRelation::UnknownProfile => "enabled ",
                RuleRelation::Disabled | RuleRelation::UnknownEnabled => "",
            };
            ui.strong(format!("{count} {enabled}{} {noun}", self.description));
            theme::muted(ui, rule_profile_names(self.profiles));
            theme::status(ui, self.relation.label(), Tone::Neutral);
        });
    }
}

pub(super) fn show_app_policy(
    ui: &mut egui::Ui,
    path: Option<&Path>,
    policy: Option<&PolicyRead>,
    page: &mut usize,
) {
    theme::section(ui, "App firewall rules");
    let Some(path) = path else {
        theme::muted(ui, "An executable path is needed to look up app rules.");
        return;
    };
    let Some(policy) = policy.filter(|policy| policy.executable.as_deref() == Some(path)) else {
        theme::muted(ui, "Reading firewall rules for this app…");
        return;
    };
    let snapshot = match &policy.result {
        Ok(snapshot) => snapshot,
        Err(error) => {
            theme::status(ui, "App rule lookup unavailable", Tone::Issue);
            ui.collapsing("Windows error", |ui| theme::muted(ui, error.to_string()));
            return;
        }
    };
    let status = &snapshot.status;
    let rules = &status.rules;
    match rules.coverage {
        RuleCoverage::Complete if rules.matching.is_empty() => {
            ui.label("No app-specific rules found.");
        }
        RuleCoverage::Complete => {}
        RuleCoverage::Partial => {
            theme::status(ui, "Rule lookup incomplete", Tone::Warning);
            if rules.matching.is_empty() {
                ui.label("No matches in the rules Windows returned.");
            }
        }
        RuleCoverage::Unavailable | RuleCoverage::NotRequested => {
            theme::status(ui, "App rule lookup unavailable", Tone::Neutral);
        }
    }
    theme::muted(ui, active_profile_text(status.active_profile_mask));
    for (&group, &count) in snapshot.groups.iter().take(SUMMARY_ROWS) {
        group.show(ui, count);
    }
    if snapshot.groups.len() > SUMMARY_ROWS {
        theme::muted(ui, "More configured rules are listed in the details.");
    }
    theme::muted(
        ui,
        "These are configured rules. Windows also evaluates defaults, shared rules, and connection scope.",
    );
    if !rules.matching.is_empty() || rules.inspected != 0 {
        ui.collapsing("Configured rule details", |ui| {
            theme::muted(
                ui,
                format!(
                    "{} matching rules · {} rules inspected",
                    rules.matching.len(),
                    rules.inspected
                ),
            );
            page_controls(ui, page, rules.matching.len(), RULES_PER_PAGE);
            for rule in rules
                .matching
                .iter()
                .skip(*page * RULES_PER_PAGE)
                .take(RULES_PER_PAGE)
            {
                show_rule(ui, rule, status.active_profile_mask);
            }
        });
    }
}

fn show_rule(ui: &mut egui::Ui, rule: &FirewallRule, active: Option<i32>) {
    ui.separator();
    ui.strong(rule.name.as_deref().unwrap_or("Rule name unavailable"));
    ui.horizontal_wrapped(|ui| {
        let direction = match rule.direction {
            Some(FirewallDirection::Inbound) => "Inbound",
            Some(FirewallDirection::Outbound) => "Outbound",
            None => "Direction unavailable",
        };
        let label = match rule.action {
            Some(FirewallAction::Allow) => "Configured allow",
            Some(FirewallAction::Block) => "Configured block",
            None => "Action unavailable",
        };
        theme::muted(ui, direction);
        theme::status(ui, label, Tone::Neutral);
        theme::muted(ui, rule_profile_names(rule.profile_mask));
        let relation = RuleRelation::of(rule.enabled, rule.profile_mask, active);
        if rule.enabled == Some(true) {
            theme::muted(ui, "Enabled");
        }
        theme::muted(ui, relation.label());
    });
    let scope = &rule.restrictions;
    let protocol = match scope.protocol {
        Some(256) => None,
        Some(6) => Some("TCP".into()),
        Some(17) => Some("UDP".into()),
        Some(value) => Some(format!("IP protocol {value}")),
        None => Some("Protocol unavailable".into()),
    };
    let flags = [
        ("ports", scope.ports),
        ("addresses", scope.addresses),
        ("interfaces", scope.interfaces),
        ("identities or services", scope.identity),
        ("authentication", scope.authentication),
    ];
    ui.horizontal_wrapped(|ui| {
        if let Some(protocol) = protocol {
            theme::muted(ui, protocol);
        }
        let present: Vec<_> = flags
            .into_iter()
            .filter_map(|(name, flag)| (flag == Some(true)).then_some(name))
            .collect();
        if !present.is_empty() {
            theme::muted(ui, format!("Scoped by {}", present.join(", ")));
        }
        if flags.iter().any(|(_, flag)| flag.is_none()) {
            theme::muted(ui, "Some scope details unavailable");
        }
        if scope.edge_traversal.is_some_and(|value| value != 0) {
            theme::muted(ui, "Edge traversal configured");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_rules_distinguish_profile_overlap_mismatch_and_missing_policy() {
        let private = FirewallProfile::Private.mask();
        let domain = FirewallProfile::Domain.mask();
        assert_eq!(
            RuleRelation::of(Some(true), Some(private), Some(domain)),
            RuleRelation::OtherProfiles
        );
        assert_eq!(
            RuleRelation::of(Some(true), Some(private), Some(domain | private)),
            RuleRelation::ActiveProfile
        );
        assert_eq!(
            RuleRelation::of(Some(true), Some(i32::MAX), Some(domain)),
            RuleRelation::ActiveProfile
        );
        assert_eq!(
            RuleRelation::of(Some(false), Some(private), Some(private)),
            RuleRelation::Disabled
        );
        assert_eq!(
            RuleRelation::of(None, Some(private), Some(private)),
            RuleRelation::UnknownEnabled
        );
        assert_eq!(
            RuleRelation::of(Some(true), Some(private), None),
            RuleRelation::UnknownProfile
        );
        assert_eq!(
            RuleRelation::of(Some(true), Some(private), Some(0)),
            RuleRelation::UnknownProfile
        );
        assert_eq!(
            RuleRelation::of(Some(true), Some(private), Some(8)),
            RuleRelation::UnknownProfile
        );
        assert_eq!(
            RuleRelation::of(Some(true), None, Some(domain)),
            RuleRelation::UnknownProfile
        );
    }
}
