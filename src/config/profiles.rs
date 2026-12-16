use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
    path::Path,
    process::Stdio,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use super::{
    Capabilities, ConfigError, RiskTier, Selection, Sudo, SudoMode, Target, ToolId, invalid,
    loading::RawCapabilities,
};

const MAX_GROUPS: usize = 64;
const MAX_PROFILES: usize = 64;
const MAX_EXTENDS_DEPTH: usize = 8;
const MAX_PATTERNS_PER_GROUP: usize = 64;
const MAX_PATTERN_BYTES: usize = 256;
const MAX_SSH_HOSTNAME_CACHE: usize = 256;
const SSH_POLICY_BYTES: usize = 65_536;
const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(60);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuiltInProfile {
    Deny,
    Prod,
    ProdChange,
    Dev,
    Lab,
}

impl BuiltInProfile {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "deny" => Some(Self::Deny),
            "prod" => Some(Self::Prod),
            "prod-change" => Some(Self::ProdChange),
            "dev" => Some(Self::Dev),
            "lab" => Some(Self::Lab),
            _ => None,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Prod => "prod",
            Self::ProdChange => "prod-change",
            Self::Dev => "dev",
            Self::Lab => "lab",
        }
    }

    fn compile(self) -> CompiledProfile {
        match self {
            Self::Deny => CompiledProfile {
                name: self.as_str().to_owned(),
                allowed: false,
                max_tier: RiskTier::Observe,
                require_preview: true,
                capabilities: Capabilities {
                    named: false,
                    file_read: false,
                    file_write: false,
                    exec: false,
                    sudo: false,
                },
                sudo: Sudo::Disabled,
                allow_ip_literals: false,
                require_confirmation_above: None,
                require_confirmation_for_probes: false,
                selection: None,
                source_file: None,
            },
            Self::Prod => CompiledProfile {
                name: self.as_str().to_owned(),
                allowed: true,
                max_tier: RiskTier::Inspect,
                require_preview: true,
                capabilities: Capabilities {
                    named: true,
                    file_read: true,
                    file_write: false,
                    exec: false,
                    sudo: false,
                },
                sudo: Sudo::Disabled,
                allow_ip_literals: false,
                require_confirmation_above: None,
                require_confirmation_for_probes: false,
                selection: None,
                source_file: None,
            },
            Self::ProdChange => CompiledProfile {
                name: self.as_str().to_owned(),
                allowed: true,
                max_tier: RiskTier::Change,
                require_preview: true,
                capabilities: Capabilities {
                    named: true,
                    file_read: true,
                    file_write: false,
                    exec: false,
                    sudo: false,
                },
                sudo: Sudo::Disabled,
                allow_ip_literals: false,
                require_confirmation_above: None,
                require_confirmation_for_probes: false,
                selection: None,
                source_file: None,
            },
            Self::Dev => CompiledProfile {
                name: self.as_str().to_owned(),
                allowed: true,
                max_tier: RiskTier::Exec,
                require_preview: false,
                capabilities: Capabilities {
                    named: true,
                    file_read: true,
                    file_write: true,
                    exec: true,
                    sudo: false,
                },
                sudo: Sudo::Disabled,
                allow_ip_literals: false,
                require_confirmation_above: None,
                require_confirmation_for_probes: false,
                selection: None,
                source_file: None,
            },
            Self::Lab => CompiledProfile {
                name: self.as_str().to_owned(),
                allowed: true,
                max_tier: RiskTier::Exec,
                require_preview: false,
                capabilities: Capabilities::all(),
                sudo: Sudo::SameAccount {
                    users: vec!["root".to_owned()],
                    programs: None,
                },
                allow_ip_literals: true,
                require_confirmation_above: None,
                require_confirmation_for_probes: false,
                selection: None,
                source_file: None,
            },
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct RawProfile {
    pub(super) extends: Option<String>,
    pub(super) max_tier: Option<RiskTier>,
    pub(super) require_preview: Option<bool>,
    pub(super) capabilities: Option<RawCapabilities>,
    pub(super) selection: Option<Selection>,
    pub(super) sudo: Option<Sudo>,
    pub(super) allow_ip_literals: Option<bool>,
    pub(super) require_confirmation_above: Option<RiskTier>,
    pub(super) require_confirmation_for_probes: Option<bool>,
    #[serde(skip)]
    pub(super) source_file: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawGroup {
    pub(super) name: String,
    #[serde(default)]
    pub(super) profile: Option<String>,
    #[serde(default)]
    pub(super) match_hosts: Vec<String>,
    #[serde(default)]
    pub(super) exclude_hosts: Vec<String>,
    #[serde(default)]
    pub(super) match_labels: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) source_file: Option<String>,
}

#[derive(Clone)]
pub(crate) struct CompiledProfile {
    pub(crate) name: String,
    pub(crate) allowed: bool,
    pub(crate) max_tier: RiskTier,
    pub(crate) require_preview: bool,
    pub(crate) capabilities: Capabilities,
    pub(super) sudo: Sudo,
    pub(crate) allow_ip_literals: bool,
    /// Calls above this tier need the user's confirmation through the client.
    pub(crate) require_confirmation_above: Option<RiskTier>,
    /// Also confirm active probes, whatever their tier.
    pub(crate) require_confirmation_for_probes: bool,
    pub(crate) selection: Option<BTreeSet<String>>,
    pub(crate) source_file: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledGroup {
    pub(crate) name: String,
    pub(crate) profile: String,
    pub(crate) match_hosts: Vec<String>,
    pub(crate) exclude_hosts: Vec<String>,
    pub(crate) match_labels: BTreeMap<String, String>,
    pub(crate) source_file: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PolicyMatch {
    pub(crate) source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) source_file: Option<String>,
    pub(crate) profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) profile_source_file: Option<String>,
    pub(crate) reason: String,
}
#[derive(Clone, Debug)]
pub(crate) struct EffectivePolicy {
    pub(crate) active: bool,
    pub(crate) allowed: bool,
    pub(crate) max_tier: RiskTier,
    pub(crate) require_preview: bool,
    pub(crate) capabilities: Capabilities,
    pub(super) sudo: Sudo,
    pub(crate) selection: Option<BTreeSet<String>>,
    pub(crate) resolved_ssh_hostname: Option<String>,
    pub(crate) ssh_resolution_failed: bool,
    pub(crate) is_ip_literal: bool,
    pub(crate) matched: Vec<PolicyMatch>,
    /// Names of the `[[groups]]` that matched and applied their profile.
    pub(crate) matched_groups: Vec<String>,
    pub(crate) skipped_ip_groups: Vec<String>,
    /// Groups whose `match_hosts` matched only names their `exclude_hosts` removed.
    pub(crate) excluded_groups: Vec<String>,
    pub(crate) require_confirmation_above: Option<RiskTier>,
    pub(crate) require_confirmation_source: Option<String>,
    pub(crate) require_confirmation_for_probes: bool,
    pub(crate) require_confirmation_for_probes_source: Option<String>,
    pub(crate) max_tier_source: Option<String>,
    pub(crate) require_preview_source: Option<String>,
    pub(crate) denied_source: Option<String>,
}

impl EffectivePolicy {
    pub(crate) fn unconstrained() -> Self {
        Self {
            active: false,
            allowed: true,
            max_tier: RiskTier::Exec,
            require_preview: false,
            capabilities: Capabilities::all(),
            sudo: Sudo::Disabled,
            selection: None,
            resolved_ssh_hostname: None,
            ssh_resolution_failed: false,
            is_ip_literal: false,
            matched: Vec::new(),
            matched_groups: Vec::new(),
            skipped_ip_groups: Vec::new(),
            excluded_groups: Vec::new(),
            require_confirmation_above: None,
            require_confirmation_source: None,
            require_confirmation_for_probes: false,
            require_confirmation_for_probes_source: None,
            max_tier_source: None,
            require_preview_source: None,
            denied_source: None,
        }
    }

    pub(crate) fn permits_tier(&self, tier: RiskTier) -> bool {
        !self.active || (self.allowed && tier <= self.max_tier)
    }

    /// The matched profile that requires the user to confirm a call at `tier`
    /// (`probe` for an active probe), or `None` when it may run unconfirmed.
    pub(crate) fn confirmation_source(&self, tier: RiskTier, probe: bool) -> Option<&str> {
        if !self.active {
            return None;
        }
        if self
            .require_confirmation_above
            .is_some_and(|threshold| tier > threshold)
        {
            return Some(
                self.require_confirmation_source
                    .as_deref()
                    .unwrap_or("profile policy"),
            );
        }
        (probe && self.require_confirmation_for_probes).then(|| {
            self.require_confirmation_for_probes_source
                .as_deref()
                .unwrap_or("profile policy")
        })
    }

    /// Whether a call must be confirmed by the user before it runs.
    pub(crate) fn requires_confirmation(&self, tier: RiskTier, probe: bool) -> bool {
        self.confirmation_source(tier, probe).is_some()
    }

    pub(crate) fn permits_builtin(&self, tool: ToolId) -> bool {
        if !self.active {
            return true;
        }
        if !self.allowed {
            return false;
        }
        if !self.capabilities.permits(tool) {
            return false;
        }
        if !self.permits_tier(super::policy::risk_tier_for_builtin(tool)) {
            return false;
        }
        self.selection
            .as_ref()
            .is_none_or(|allowed| allowed.contains(tool.wire_name()))
    }

    pub(crate) fn permits_binding_name(
        &self,
        name: &str,
        tier: RiskTier,
        needs_sudo: bool,
    ) -> bool {
        if !self.active {
            return true;
        }
        if !self.allowed {
            return false;
        }
        if !self.capabilities.named {
            return false;
        }
        if needs_sudo && !self.capabilities.sudo {
            return false;
        }
        if !self.permits_tier(tier) {
            return false;
        }
        self.selection
            .as_ref()
            .is_none_or(|allowed| allowed.contains(name))
    }

    pub(crate) fn permits_open_sudo(&self) -> bool {
        self.active
            && self.allowed
            && self.capabilities.sudo
            && !matches!(self.sudo, Sudo::Disabled)
    }

    pub(crate) fn sudo_mode(&self) -> SudoMode {
        if !self.active || !self.allowed || !self.capabilities.sudo {
            SudoMode::Disabled
        } else {
            self.sudo.mode()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum HostnameResolution {
    Resolved(Option<String>),
    Unresolved,
}

struct CacheEntry {
    outcome: HostnameResolution,
    expires: Instant,
}

#[derive(Default)]
struct SshHostnameCache {
    entries: BTreeMap<String, CacheEntry>,
    order: VecDeque<String>,
}

impl SshHostnameCache {
    fn get(&self, destination: &str, now: Instant) -> Option<HostnameResolution> {
        let entry = self.entries.get(destination)?;
        if entry.expires <= now {
            return None;
        }
        Some(entry.outcome.clone())
    }

    fn insert(&mut self, destination: String, outcome: HostnameResolution, expires: Instant) {
        let entry = CacheEntry { outcome, expires };
        if let Some(existing) = self.entries.get_mut(&destination) {
            *existing = entry;
            return;
        }
        while self.entries.len() >= MAX_SSH_HOSTNAME_CACHE {
            let Some(oldest) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(destination.clone());
        self.entries.insert(destination, entry);
    }
}

pub(crate) struct PolicyEngine {
    pub(crate) active: bool,
    pub(crate) yolo: bool,
    pub(crate) default_profile: Option<String>,
    /// Fallback for an IP-literal destination that no group or target profile matched.
    pub(crate) ip_literal_profile: Option<String>,
    pub(crate) profiles: BTreeMap<String, CompiledProfile>,
    pub(crate) groups: Vec<CompiledGroup>,
    ssh_hostname_cache: Mutex<SshHostnameCache>,
}
impl Default for PolicyEngine {
    fn default() -> Self {
        Self::inactive()
    }
}

impl PolicyEngine {
    pub(crate) fn inactive() -> Self {
        Self {
            active: false,
            yolo: false,
            default_profile: None,
            ip_literal_profile: None,
            profiles: builtin_profiles(),
            groups: Vec::new(),
            ssh_hostname_cache: Mutex::new(SshHostnameCache::default()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn compile(
        yolo: bool,
        default_profile: Option<String>,
        ip_literal_profile: Option<String>,
        raw_profiles: BTreeMap<String, RawProfile>,
        raw_groups: Vec<RawGroup>,
        targets: Option<&BTreeMap<String, Target>>,
        definable: &BTreeSet<String>,
        manifest: Option<&crate::catalog::assets::Manifest>,
        global_tools: &BTreeSet<String>,
        permitted_builtins: &BTreeSet<String>,
    ) -> Result<Self, ConfigError> {
        if raw_profiles.len() > MAX_PROFILES {
            return Err(invalid("profiles", "too many custom profiles declared"));
        }
        if raw_groups.len() > MAX_GROUPS {
            return Err(invalid("groups", "too many groups declared"));
        }

        for name in raw_profiles.keys() {
            validate_identifier(name, "profiles")?;
            if BuiltInProfile::from_name(name).is_some() {
                return Err(invalid(
                    "profiles",
                    "cannot redefine a built-in profile; declare a custom name with extends",
                ));
            }
        }

        let mut compiled = builtin_profiles();
        let mut resolving = BTreeSet::new();
        for name in raw_profiles.keys() {
            resolve_profile(
                name,
                &raw_profiles,
                &mut compiled,
                &mut resolving,
                0,
                definable,
                manifest,
                global_tools,
                permitted_builtins,
            )?;
        }

        if let Some(default_name) = &default_profile
            && !compiled.contains_key(default_name)
        {
            return Err(invalid(
                "default_profile",
                "must name a built-in or declared profile",
            ));
        }
        if let Some(name) = &ip_literal_profile
            && !compiled.contains_key(name)
        {
            return Err(invalid(
                "ip_literal_profile",
                "must name a built-in or declared profile",
            ));
        }

        let mut seen_groups = BTreeSet::new();
        let mut groups = Vec::with_capacity(raw_groups.len());
        for group in raw_groups {
            validate_identifier(&group.name, "groups.*.name")?;
            if !seen_groups.insert(group.name.clone()) {
                return Err(invalid("groups.*.name", "duplicate group name"));
            }
            if group.match_hosts.is_empty() && group.match_labels.is_empty() {
                return Err(invalid(
                    "groups",
                    "each group must specify match_hosts or match_labels",
                ));
            }
            if !group.exclude_hosts.is_empty() && group.match_hosts.is_empty() {
                return Err(invalid(
                    "groups.*.exclude_hosts",
                    "exclude_hosts narrows match_hosts and requires it",
                ));
            }
            if group.match_hosts.len() > MAX_PATTERNS_PER_GROUP {
                return Err(invalid(
                    "groups.*.match_hosts",
                    "too many host patterns in a group",
                ));
            }
            if group.exclude_hosts.len() > MAX_PATTERNS_PER_GROUP {
                return Err(invalid(
                    "groups.*.exclude_hosts",
                    "too many host patterns in a group",
                ));
            }
            for pattern in &group.match_hosts {
                validate_host_pattern(pattern, "groups.*.match_hosts")?;
            }
            for pattern in &group.exclude_hosts {
                validate_host_pattern(pattern, "groups.*.exclude_hosts")?;
            }
            if group.match_labels.len() > 16 {
                return Err(invalid(
                    "groups.*.match_labels",
                    "too many label matchers in a group",
                ));
            }
            for (k, v) in &group.match_labels {
                if k.is_empty() || k.len() > 64 || v.is_empty() || v.len() > 256 {
                    return Err(invalid(
                        "groups.*.match_labels",
                        "label matcher key and value must be bounded non-empty strings",
                    ));
                }
            }
            // Syntactic sugar: when `profile` is omitted, default to the group's own name
            // (so `[[groups]] name = "prod"` automatically maps to profile "prod").
            let profile = group.profile.unwrap_or_else(|| group.name.clone());
            if !compiled.contains_key(&profile) {
                return Err(invalid(
                    "groups.*.profile",
                    "must name a built-in or declared profile (or match a profile by group name)",
                ));
            }
            groups.push(CompiledGroup {
                name: group.name,
                profile,
                match_hosts: group.match_hosts,
                exclude_hosts: group.exclude_hosts,
                match_labels: group.match_labels,
                source_file: group.source_file,
            });
        }

        let mut any_target_profile = false;
        if let Some(targets) = targets {
            for target in targets.values() {
                if let Some(profile) = &target.profile {
                    if !compiled.contains_key(profile) {
                        return Err(invalid(
                            "targets.*.profile",
                            "must name a built-in or declared profile",
                        ));
                    }
                    any_target_profile = true;
                }
            }
        }

        let effective_default = if yolo {
            Some("lab".to_owned())
        } else {
            default_profile
        };

        let active = yolo
            || effective_default.is_some()
            || ip_literal_profile.is_some()
            || !groups.is_empty()
            || !raw_profiles.is_empty()
            || any_target_profile;

        Ok(Self {
            active,
            yolo,
            default_profile: effective_default,
            ip_literal_profile,
            profiles: compiled,
            groups,
            ssh_hostname_cache: Mutex::new(SshHostnameCache::default()),
        })
    }

    pub(crate) fn has_open_sudo_route(&self) -> bool {
        if !self.active {
            return false;
        }
        if self.yolo {
            return true;
        }
        if let Some(default_name) = &self.default_profile
            && self.profiles.get(default_name).is_some_and(|p| {
                p.allowed && p.capabilities.sudo && !matches!(p.sudo, Sudo::Disabled)
            })
        {
            return true;
        }
        self.groups.iter().any(|group| {
            self.profiles.get(&group.profile).is_some_and(|p| {
                p.allowed && p.capabilities.sudo && !matches!(p.sudo, Sudo::Disabled)
            })
        })
    }

    /// Whether any profile an unlisted host could land in grants same-account
    /// sudo to `user` for `program`. A profile found here is only a candidate:
    /// `evaluate` still merges every matching profile per host.
    pub(crate) fn could_grant_same_account_sudo(&self, user: &str, program: &str) -> bool {
        if !self.active {
            return false;
        }
        let grants = |profile: &CompiledProfile| {
            profile.allowed
                && profile.capabilities.sudo
                && matches!(profile.sudo, Sudo::SameAccount { .. })
                && profile.sudo.permits(user, program)
        };
        let named = |name: &String| self.profiles.get(name).is_some_and(grants);
        self.default_profile.iter().any(named)
            || self.ip_literal_profile.iter().any(named)
            || self.groups.iter().any(|group| named(&group.profile))
            || (self.yolo && self.profiles.get("lab").is_some_and(grants))
    }

    pub(super) fn needs_ssh_hostname_resolution(&self, destination: &str) -> bool {
        self.active
            && self.groups.iter().any(|g| !g.match_hosts.is_empty())
            && is_valid_ssh_destination(destination)
    }

    /// Record an explicit unresolved outcome (for example when CLI runtime
    /// initialization fails) so `evaluate` fails closed instead of falling back
    /// to the literal alias name. `Config` decides which destinations need it.
    pub(super) fn mark_ssh_hostname_unresolved(&self, destination: &str) {
        if !is_valid_ssh_destination(destination) {
            return;
        }
        let mut cache = self
            .ssh_hostname_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(
            destination.to_owned(),
            HostnameResolution::Unresolved,
            Instant::now() + NEGATIVE_CACHE_TTL,
        );
    }

    /// Asynchronously populate the `ssh -G` canonical-hostname cache for `destination`.
    ///
    /// Completed resolutions are cached for `POSITIVE_CACHE_TTL` so SSH config
    /// edits take effect promptly; timeouts and spawn failures are stored as
    /// `HostnameResolution::Unresolved` for `NEGATIVE_CACHE_TTL` so `evaluate`
    /// fails closed without re-spawning on every step.
    pub(super) async fn warm_ssh_hostname(
        &self,
        ssh_executable: &Path,
        ssh_config: Option<&Path>,
        destination: &str,
        timeout: Duration,
    ) {
        if !is_valid_ssh_destination(destination) {
            return;
        }
        let now = Instant::now();
        {
            let cache = self
                .ssh_hostname_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.get(destination, now).is_some() {
                return;
            }
        }
        let outcome =
            query_ssh_canonical_hostname(ssh_executable, ssh_config, destination, timeout).await;
        let ttl = match outcome {
            HostnameResolution::Resolved(_) => POSITIVE_CACHE_TTL,
            HostnameResolution::Unresolved => NEGATIVE_CACHE_TTL,
        };
        let mut cache = self
            .ssh_hostname_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(destination.to_owned(), outcome, Instant::now() + ttl);
    }

    /// Evaluate the strictest-wins lattice for one host.
    ///
    /// In open mode (`target.is_none()`) when `groups` has host matchers, reads
    /// the OpenSSH config alias target `hostname` cached by `warm_ssh_hostname`
    /// and matches groups against BOTH the caller string and the canonical
    /// hostname so an alias can never bypass a stricter group such as `prod`.
    /// Never spawns a subprocess on the calling thread. A cached `Unresolved`
    /// failure and a cache miss (never warmed, expired or evicted) both fail
    /// closed: matching the alias alone could select a looser profile.
    pub(super) fn evaluate(&self, host: &str, target: Option<&Target>) -> EffectivePolicy {
        if !self.active {
            return EffectivePolicy::unconstrained();
        }

        let resolved_ssh_hostname = if target.is_none() && self.needs_ssh_hostname_resolution(host)
        {
            match self.cached_ssh_hostname(host) {
                Some(HostnameResolution::Resolved(resolved)) => {
                    resolved.filter(|resolved| !resolved.eq_ignore_ascii_case(host))
                }
                Some(HostnameResolution::Unresolved) => {
                    return unresolved_policy(
                        host,
                        "ssh -G canonical hostname resolution failed (fail-closed)",
                    );
                }
                None => {
                    return unresolved_policy(
                        host,
                        "ssh -G canonical hostname not resolved for this call (fail-closed)",
                    );
                }
            }
        } else {
            None
        };
        let candidate_ssh_host = target.map(|t| t.ssh_host.as_str());
        let is_ip_literal = is_ip_destination(host)
            || candidate_ssh_host.is_some_and(is_ip_destination)
            || resolved_ssh_hostname
                .as_deref()
                .is_some_and(is_ip_destination);

        let mut matched_entries: Vec<(PolicyMatch, &CompiledProfile)> = Vec::new();
        let mut skipped_ip_groups = Vec::new();
        let mut excluded_groups = Vec::new();
        let mut matched_groups = Vec::new();

        for group in &self.groups {
            let Some(profile) = self.profiles.get(&group.profile) else {
                continue;
            };
            let reason = match match_group(group, host, target, resolved_ssh_hostname.as_deref()) {
                GroupMatch::Matched(reason) => reason,
                GroupMatch::Excluded => {
                    excluded_groups.push(group.name.clone());
                    continue;
                }
                GroupMatch::Unmatched => continue,
            };
            if is_ip_literal && !profile.allow_ip_literals {
                skipped_ip_groups.push(group.name.clone());
                continue;
            }
            matched_groups.push(group.name.clone());
            matched_entries.push((
                PolicyMatch {
                    source: format!("group \"{}\"", group.name),
                    source_file: group.source_file.clone(),
                    profile: group.profile.clone(),
                    profile_source_file: profile.source_file.clone(),
                    reason,
                },
                profile,
            ));
        }

        if let Some(target_ref) = target
            && let Some(profile_name) = &target_ref.profile
            && let Some(profile) = self.profiles.get(profile_name)
        {
            matched_entries.push((
                PolicyMatch {
                    source: format!("target \"{host}\""),
                    source_file: target_ref.source_file.clone(),
                    profile: profile_name.clone(),
                    profile_source_file: profile.source_file.clone(),
                    reason: "explicit target profile".to_owned(),
                },
                profile,
            ));
        }

        if matched_entries.is_empty() {
            let ip_fallback = self
                .ip_literal_profile
                .as_ref()
                .filter(|_| is_ip_literal)
                .and_then(|name| Some((name, self.profiles.get(name)?)));
            if let Some((name, profile)) = ip_fallback {
                matched_entries.push((
                    PolicyMatch {
                        source: "ip_literal_profile".to_owned(),
                        source_file: None,
                        profile: name.clone(),
                        profile_source_file: profile.source_file.clone(),
                        reason: "IP literal destination; applied ip_literal_profile".to_owned(),
                    },
                    profile,
                ));
            } else if self.yolo {
                if let Some(profile) = self.profiles.get("lab") {
                    matched_entries.push((
                        PolicyMatch {
                            source: "--yolo".to_owned(),
                            source_file: None,
                            profile: "lab".to_owned(),
                            profile_source_file: None,
                            reason: "unrestricted workstation escape hatch".to_owned(),
                        },
                        profile,
                    ));
                }
            } else if let Some(default_name) = &self.default_profile
                && let Some(profile) = self.profiles.get(default_name)
            {
                let reason = if skipped_ip_groups.is_empty() {
                    "no groups matched; applied default_profile".to_owned()
                } else {
                    format!(
                        "raw IP literal rejected by {} (allow_ip_literals = false); fell back to default_profile",
                        skipped_ip_groups.join(", ")
                    )
                };
                matched_entries.push((
                    PolicyMatch {
                        source: "default_profile".to_owned(),
                        source_file: None,
                        profile: default_name.clone(),
                        profile_source_file: profile.source_file.clone(),
                        reason,
                    },
                    profile,
                ));
            } else {
                // Active policy engine with groups configured, no default_profile,
                // and no group matched: fail closed.
                let mut policy = EffectivePolicy::unconstrained();
                policy.active = true;
                policy.allowed = false;
                policy.max_tier = RiskTier::Observe;
                policy.require_preview = true;
                policy.capabilities = Capabilities {
                    named: false,
                    file_read: false,
                    file_write: false,
                    exec: false,
                    sudo: false,
                };
                policy.resolved_ssh_hostname = resolved_ssh_hostname;
                policy.is_ip_literal = is_ip_literal;
                policy.skipped_ip_groups = skipped_ip_groups;
                policy.excluded_groups = excluded_groups;
                policy.denied_source =
                    Some("no matching group and no default_profile (fail-closed)".to_owned());
                return policy;
            }
        }

        let mut policy = reduce_lattice(
            matched_entries,
            resolved_ssh_hostname,
            is_ip_literal,
            skipped_ip_groups,
        );
        policy.excluded_groups = excluded_groups;
        policy.matched_groups = matched_groups;
        policy
    }

    pub(super) fn cached_ssh_hostname(&self, destination: &str) -> Option<HostnameResolution> {
        if !is_valid_ssh_destination(destination) {
            return None;
        }
        let cache = self
            .ssh_hostname_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.get(destination, Instant::now())
    }

    /// Test stand-in for `warm_ssh_hostname`: record that `ssh -G` reported no
    /// alias for each host, as a warmed call would.
    #[cfg(test)]
    pub(super) fn assume_unaliased(&self, hosts: &[&str]) {
        let mut cache = self
            .ssh_hostname_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for host in hosts {
            cache.insert(
                (*host).to_owned(),
                HostnameResolution::Resolved(None),
                Instant::now() + POSITIVE_CACHE_TTL,
            );
        }
    }
}

/// The policy for an open-mode destination whose canonical hostname is unknown:
/// denied, observe-only, no capabilities.
fn unresolved_policy(host: &str, reason: &str) -> EffectivePolicy {
    let mut policy = denied_policy(host, reason);
    policy.ssh_resolution_failed = true;
    policy
}

/// A fully denied policy for `host`: observe-only, no capabilities.
pub(super) fn denied_policy(host: &str, reason: &str) -> EffectivePolicy {
    let mut policy = EffectivePolicy::unconstrained();
    policy.active = true;
    policy.allowed = false;
    policy.max_tier = RiskTier::Observe;
    policy.require_preview = true;
    policy.capabilities = Capabilities {
        named: false,
        file_read: false,
        file_write: false,
        exec: false,
        sudo: false,
    };
    policy.is_ip_literal = is_ip_destination(host);
    policy.denied_source = Some(reason.to_owned());
    policy
}

fn reduce_lattice(
    entries: Vec<(PolicyMatch, &CompiledProfile)>,
    resolved_ssh_hostname: Option<String>,
    is_ip_literal: bool,
    skipped_ip_groups: Vec<String>,
) -> EffectivePolicy {
    let mut allowed = true;
    let mut max_tier = RiskTier::Exec;
    let mut require_preview = false;
    let mut capabilities = Capabilities::all();
    let mut sudo: Option<Sudo> = None;
    let mut selection: Option<BTreeSet<String>> = None;
    let mut matched = Vec::with_capacity(entries.len());
    let mut max_tier_source: Option<String> = None;
    let mut require_preview_source: Option<String> = None;
    let mut denied_source: Option<String> = None;
    let mut require_confirmation_above: Option<RiskTier> = None;
    let mut require_confirmation_source: Option<String> = None;
    let mut require_confirmation_for_probes_source: Option<String> = None;

    for (info, profile) in entries {
        let label = format!("{} -> profile \"{}\"", info.source, info.profile);
        if !profile.allowed {
            allowed = false;
            if denied_source.is_none() {
                denied_source = Some(label.clone());
            }
        }
        if max_tier_source.is_none() || profile.max_tier < max_tier {
            max_tier = profile.max_tier;
            max_tier_source = Some(label.clone());
        }
        if profile.require_preview && !require_preview {
            require_preview = true;
            require_preview_source = Some(label.clone());
        }
        // The lowest threshold confirms the most calls, so it is the strictest.
        if let Some(threshold) = profile.require_confirmation_above
            && require_confirmation_above.is_none_or(|current| threshold < current)
        {
            require_confirmation_above = Some(threshold);
            require_confirmation_source = Some(label.clone());
        }
        if profile.require_confirmation_for_probes
            && require_confirmation_for_probes_source.is_none()
        {
            require_confirmation_for_probes_source = Some(label.clone());
        }
        capabilities = capabilities.intersect(profile.capabilities);
        sudo = Some(match sudo {
            None => profile.sudo.clone(),
            Some(current) => intersect_sudo(current, &profile.sudo),
        });
        if let Some(profile_sel) = &profile.selection {
            selection = Some(match selection {
                None => profile_sel.clone(),
                Some(current) => current.intersection(profile_sel).cloned().collect(),
            });
        }
        matched.push(info);
    }

    EffectivePolicy {
        active: true,
        allowed,
        max_tier,
        require_preview,
        capabilities,
        sudo: sudo.unwrap_or(Sudo::Disabled),
        selection,
        resolved_ssh_hostname,
        ssh_resolution_failed: false,
        is_ip_literal,
        matched,
        skipped_ip_groups,
        excluded_groups: Vec::new(),
        matched_groups: Vec::new(),
        require_confirmation_above,
        require_confirmation_source,
        require_confirmation_for_probes: require_confirmation_for_probes_source.is_some(),
        require_confirmation_for_probes_source,
        max_tier_source,
        require_preview_source,
        denied_source,
    }
}

fn intersect_sudo(a: Sudo, b: &Sudo) -> Sudo {
    match (a, b) {
        (
            Sudo::SameAccount {
                users: users_a,
                programs: progs_a,
            },
            Sudo::SameAccount {
                users: users_b,
                programs: progs_b,
            },
        ) => {
            let users: Vec<String> = users_a
                .into_iter()
                .filter(|u| users_b.contains(u))
                .collect();
            if users.is_empty() {
                return Sudo::Disabled;
            }
            let programs = match (progs_a, progs_b) {
                (None, None) => None,
                (Some(p), None) => Some(p),
                (None, Some(p)) => Some(p.clone()),
                (Some(pa), Some(pb)) => Some(pa.into_iter().filter(|p| pb.contains(p)).collect()),
            };
            Sudo::SameAccount { users, programs }
        }
        (
            Sudo::SeparateIdentity {
                ssh_host: host_a,
                users: users_a,
                programs: progs_a,
            },
            Sudo::SeparateIdentity {
                ssh_host: host_b,
                users: users_b,
                programs: progs_b,
            },
        ) if host_a == *host_b => {
            let users: Vec<String> = users_a
                .into_iter()
                .filter(|u| users_b.contains(u))
                .collect();
            if users.is_empty() {
                return Sudo::Disabled;
            }
            let programs = match (progs_a, progs_b) {
                (None, None) => None,
                (Some(p), None) => Some(p),
                (None, Some(p)) => Some(p.clone()),
                (Some(pa), Some(pb)) => Some(pa.into_iter().filter(|p| pb.contains(p)).collect()),
            };
            Sudo::SeparateIdentity {
                ssh_host: host_a,
                users,
                programs,
            }
        }
        _ => Sudo::Disabled,
    }
}

enum GroupMatch {
    Matched(String),
    /// `match_hosts` matched, but only names that `exclude_hosts` removes.
    Excluded,
    Unmatched,
}

fn match_group(
    group: &CompiledGroup,
    host: &str,
    target: Option<&Target>,
    resolved_ssh_hostname: Option<&str>,
) -> GroupMatch {
    let mut reasons = Vec::new();

    if !group.match_labels.is_empty() {
        let Some(target) = target else {
            return GroupMatch::Unmatched;
        };
        let labels_ok = group
            .match_labels
            .iter()
            .all(|(k, v)| target.labels.get(k).is_some_and(|tv| tv == v));
        if !labels_ok {
            return GroupMatch::Unmatched;
        }
        let pairs: Vec<String> = group
            .match_labels
            .iter()
            .map(|(k, v)| format!("{k}=\"{v}\""))
            .collect();
        reasons.push(format!("labels {{{}}}", pairs.join(", ")));
    }

    if !group.match_hosts.is_empty() {
        let host_part = strip_ssh_user(host);
        let target_host_part = target
            .map(|t| strip_ssh_user(&t.ssh_host))
            .filter(|th| *th != host_part);
        let resolved_part = resolved_ssh_hostname.map(strip_ssh_user);
        // Exclusion is decided per name: a group applies when one name matches
        // a pattern and no exclusion matches that same name. Excluding a host
        // because some other name of it is excluded would let an alias whose
        // own name is excluded escape a stricter group its canonical name hits.
        let names = [
            (host_part, None),
            (
                target_host_part.unwrap_or_default(),
                Some("target ssh_host"),
            ),
            (resolved_part.unwrap_or_default(), Some("ssh -G hostname")),
        ];
        let excluded = |name: &str| group.exclude_hosts.iter().any(|p| glob_match(p, name));
        let mut any_positive = false;
        let host_reason = group.match_hosts.iter().find_map(|pattern| {
            names.iter().find_map(|(name, via)| {
                if name.is_empty() || !glob_match(pattern, name) {
                    return None;
                }
                any_positive = true;
                if excluded(name) {
                    return None;
                }
                Some(match via {
                    None => format!("host pattern \"{pattern}\""),
                    Some(via) => format!("{via} \"{name}\" matched \"{pattern}\""),
                })
            })
        });
        match host_reason {
            Some(reason) => reasons.push(reason),
            None if any_positive => return GroupMatch::Excluded,
            None => return GroupMatch::Unmatched,
        }
    }

    GroupMatch::Matched(reasons.join(" and "))
}

fn builtin_profiles() -> BTreeMap<String, CompiledProfile> {
    [
        BuiltInProfile::Deny,
        BuiltInProfile::Prod,
        BuiltInProfile::ProdChange,
        BuiltInProfile::Dev,
        BuiltInProfile::Lab,
    ]
    .into_iter()
    .map(|profile| (profile.as_str().to_owned(), profile.compile()))
    .collect()
}

#[allow(clippy::too_many_arguments)]
fn resolve_profile(
    name: &str,
    raw_profiles: &BTreeMap<String, RawProfile>,
    compiled: &mut BTreeMap<String, CompiledProfile>,
    resolving: &mut BTreeSet<String>,
    depth: usize,
    definable: &BTreeSet<String>,
    manifest: Option<&crate::catalog::assets::Manifest>,
    global_tools: &BTreeSet<String>,
    permitted_builtins: &BTreeSet<String>,
) -> Result<(), ConfigError> {
    if compiled.contains_key(name) {
        return Ok(());
    }
    if depth >= MAX_EXTENDS_DEPTH {
        return Err(invalid(
            "profiles.*.extends",
            "profile inheritance chain exceeds maximum depth",
        ));
    }
    if !resolving.insert(name.to_owned()) {
        return Err(invalid(
            "profiles.*.extends",
            "cyclic profile inheritance detected",
        ));
    }
    let raw = raw_profiles
        .get(name)
        .ok_or_else(|| invalid("profiles.*.extends", "references an unknown profile"))?;

    let mut base = if let Some(parent) = &raw.extends {
        if !compiled.contains_key(parent) {
            if raw_profiles.contains_key(parent) {
                resolve_profile(
                    parent,
                    raw_profiles,
                    compiled,
                    resolving,
                    depth + 1,
                    definable,
                    manifest,
                    global_tools,
                    permitted_builtins,
                )?;
            } else {
                return Err(invalid(
                    "profiles.*.extends",
                    "must name a built-in or declared profile",
                ));
            }
        }
        compiled
            .get(parent)
            .cloned()
            .ok_or_else(|| invalid("profiles.*.extends", "references an unknown profile"))?
    } else {
        // Standalone custom profile defaults to restrictive prod-like baseline.
        BuiltInProfile::Prod.compile()
    };

    base.name = name.to_owned();
    base.source_file = raw.source_file.clone();
    if let Some(tier) = raw.max_tier {
        base.max_tier = tier;
    }
    if let Some(rp) = raw.require_preview {
        base.require_preview = rp;
    }
    if let Some(caps) = &raw.capabilities {
        base.capabilities = caps.resolve_ref(base.capabilities);
    }
    if let Some(sudo) = &raw.sudo {
        super::validation::validate_sudo_policy(sudo, "profiles.*.sudo")?;
        base.sudo = sudo.clone();
    }
    if let Some(ip) = raw.allow_ip_literals {
        base.allow_ip_literals = ip;
    }
    if let Some(threshold) = raw.require_confirmation_above {
        base.require_confirmation_above = Some(threshold);
    }
    if let Some(probes) = raw.require_confirmation_for_probes {
        base.require_confirmation_for_probes = probes;
    }
    if let Some(selection) = &raw.selection {
        let mut names = if selection.presets.is_empty() && selection.allow.is_empty() {
            global_tools.clone()
        } else {
            let mut set = permitted_builtins.clone();
            set.extend(
                crate::catalog::selection::expand(
                    definable,
                    manifest,
                    &selection.allow,
                    &selection.presets,
                    &[],
                )
                .map_err(|reason| invalid("profiles.*.selection", reason))?,
            );
            set
        };
        if selection.presets.is_empty() && selection.allow.is_empty() && selection.deny.is_empty() {
            names.clear();
        }
        names.retain(|tool| !selection.deny.contains(tool));
        base.selection = Some(names);
    }

    resolving.remove(name);
    compiled.insert(name.to_owned(), base);
    Ok(())
}

fn validate_identifier(name: &str, field: &'static str) -> Result<(), ConfigError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(invalid(
            field,
            "must be a non-empty identifier of ASCII letters, digits, '-', '_' or '.'",
        ));
    }
    Ok(())
}

pub(crate) fn validate_host_pattern(pattern: &str, field: &'static str) -> Result<(), ConfigError> {
    if pattern.is_empty()
        || pattern.len() > MAX_PATTERN_BYTES
        || pattern
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(invalid(
            field,
            "host pattern must be a bounded non-empty string without whitespace or control characters",
        ));
    }
    if pattern.starts_with('!') {
        return Err(invalid(
            field,
            "a leading '!' does not negate a host pattern; list the pattern in exclude_hosts",
        ));
    }
    let bytes = pattern.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'[' {
            index += 1;
            continue;
        }
        let Some((_, width)) = match_class(&bytes[index..], b'a') else {
            return Err(invalid(
                field,
                "a '[' must open a non-empty character class such as [0-9] or [!a-c], closed by ']'",
            ));
        };
        index += width;
    }
    Ok(())
}

/// Match one byte against the character class at the start of `class`
/// (`[abc]`, `[a-z0-9]`, `[!0-9]`). Returns whether it matched and the class
/// length in bytes, or `None` when the class is malformed: unterminated,
/// empty, or a descending range.
fn match_class(class: &[u8], byte: u8) -> Option<(bool, usize)> {
    let mut index = 1;
    let negated = class.get(index) == Some(&b'!');
    if negated {
        index += 1;
    }
    let start = index;
    let mut matched = false;
    while let Some(&low) = class.get(index) {
        if low == b']' {
            if index == start {
                return None;
            }
            return Some((matched != negated, index + 1));
        }
        let (low, high, width) = match (class.get(index + 1), class.get(index + 2)) {
            (Some(b'-'), Some(&high)) if high != b']' => (low, high, 3),
            _ => (low, low, 1),
        };
        if low > high {
            return None;
        }
        let in_range = |c: u8| (low..=high).contains(&c);
        matched |= in_range(byte.to_ascii_lowercase()) || in_range(byte.to_ascii_uppercase());
        index += width;
    }
    None
}

/// Case-insensitive ASCII glob matcher supporting `*`, `?` and character
/// classes (`[0-9]`, `[!a-c]`). A single star backtrack point keeps it
/// O(pattern * text) with no exponential blowup.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if let Some(&token) = p.get(pi) {
            let advance = match token {
                b'*' => {
                    star_pi = Some(pi);
                    pi += 1;
                    star_ti = ti;
                    continue;
                }
                b'?' => Some(1),
                b'[' => match match_class(&p[pi..], t[ti]) {
                    Some((true, width)) => Some(width),
                    Some((false, _)) => None,
                    // Validation rejects malformed classes; a stray '[' is literal.
                    None => (t[ti] == b'[').then_some(1),
                },
                literal => literal.eq_ignore_ascii_case(&t[ti]).then_some(1),
            };
            if let Some(width) = advance {
                pi += width;
                ti += 1;
                continue;
            }
        }
        let Some(sp) = star_pi else {
            return false;
        };
        pi = sp + 1;
        star_ti += 1;
        ti = star_ti;
    }
    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p.len()
}

pub(crate) fn strip_ssh_user(destination: &str) -> &str {
    let host = destination.rsplit_once('@').map_or(destination, |(_, h)| h);
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(crate) fn is_ip_destination(destination: &str) -> bool {
    let host = strip_ssh_user(destination);
    let without_zone = host.split('%').next().unwrap_or(host);
    without_zone.parse::<IpAddr>().is_ok()
}

pub(super) fn is_valid_ssh_destination(destination: &str) -> bool {
    super::destination(destination, "host").is_ok()
}

fn parse_ssh_canonical_hostname(stdout: &[u8]) -> Option<String> {
    let stdout = std::str::from_utf8(stdout).ok()?;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("hostname ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[cfg(unix)]
struct ProcessGroupGuard {
    pgid: Option<nix::unistd::Pid>,
}

#[cfg(unix)]
impl ProcessGroupGuard {
    fn new(child_id: Option<u32>) -> Self {
        let pgid = child_id
            .and_then(|id| i32::try_from(id).ok())
            .map(nix::unistd::Pid::from_raw);
        Self { pgid }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
        }
    }
}

async fn query_ssh_canonical_hostname(
    ssh_executable: &Path,
    ssh_config: Option<&Path>,
    destination: &str,
    timeout: Duration,
) -> HostnameResolution {
    if !is_valid_ssh_destination(destination) {
        return HostnameResolution::Resolved(None);
    }
    let mut cmd = tokio::process::Command::new(ssh_executable);
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .arg("-G");
    #[cfg(unix)]
    cmd.process_group(0);
    if let Some(config) = ssh_config {
        cmd.arg("-F").arg(config);
    }
    cmd.arg("--").arg(destination);
    let Ok(mut child) = cmd.spawn() else {
        return HostnameResolution::Unresolved;
    };
    #[cfg(unix)]
    let mut group_guard = ProcessGroupGuard::new(child.id());
    let fut = async {
        let mut buf = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let _ = stdout
                .take(SSH_POLICY_BYTES as u64)
                .read_to_end(&mut buf)
                .await;
        }
        let status = match child.wait().await {
            Ok(status) => {
                #[cfg(unix)]
                group_guard.disarm();
                status
            }
            Err(_error) => {
                #[cfg(unix)]
                if _error.raw_os_error() == Some(nix::libc::ECHILD) {
                    group_guard.disarm();
                }
                return HostnameResolution::Unresolved;
            }
        };
        if !status.success() {
            return HostnameResolution::Resolved(None);
        }
        HostnameResolution::Resolved(parse_ssh_canonical_hostname(&buf))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .unwrap_or(HostnameResolution::Unresolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matcher_is_case_insensitive_and_linear() {
        assert!(glob_match("*.prod.internal", "DB-01.PROD.INTERNAL"));
        assert!(glob_match("prod-??", "prod-01"));
        assert!(!glob_match("prod-??", "prod-001"));
        assert!(glob_match("*-prd-*", "eu-prd-db01"));
        assert!(!glob_match("*.dev.internal", "web01.prod.internal"));
        // Degenerate repeated-star input still resolves immediately without backtracking blowup.
        let evil_pat = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let evil_txt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(!glob_match(evil_pat, evil_txt));
    }

    #[test]
    fn ip_literal_detection_handles_v4_v6_and_user_prefix() {
        assert!(is_ip_destination("10.42.0.15"));
        assert!(is_ip_destination("ops@10.42.0.15"));
        assert!(is_ip_destination("fd00::1"));
        assert!(is_ip_destination("root@[fd00::1]"));
        assert!(is_ip_destination("fe80::1%eth0"));
        assert!(!is_ip_destination("db01.prod.internal"));
        assert!(!is_ip_destination("ops@dev-01"));
    }

    #[test]
    fn groups_name_sugar_and_strictest_wins_lattice_are_order_independent() {
        use super::super::test_support::load_text;
        // Group name "lab", "dev", "prod" automatically maps to built-in profiles
        // without repeating `profile = ...`.
        let text_a = r#"
mode = "workstation"
default_profile = "prod"

[[groups]]
name = "lab"
match_hosts = ["*.lab.internal", "lab-*"]

[[groups]]
name = "dev"
match_hosts = ["eu-*", "*.dev.internal"]

[[groups]]
name = "prod"
match_hosts = ["*-prd-*", "*.prod.internal"]
"#;
        let text_b = r#"
mode = "workstation"
default_profile = "prod"

[[groups]]
name = "prod"
match_hosts = ["*-prd-*", "*.prod.internal"]

[[groups]]
name = "dev"
match_hosts = ["eu-*", "*.dev.internal"]

[[groups]]
name = "lab"
match_hosts = ["*.lab.internal", "lab-*"]
"#;
        for text in [text_a, text_b] {
            let config = load_text(text, &[]).expect("load groups config");
            config.assume_unaliased(&[
                "eu-prd-db01",
                "app01.dev.internal",
                "lab-01",
                "mystery-host",
            ]);
            // Overlapping host matches BOTH dev ("eu-*") and prod ("*-prd-*"):
            // strictest-wins must always yield prod regardless of TOML order.
            let overlap = config.evaluate_host_policy("eu-prd-db01");
            assert!(overlap.allowed);
            assert_eq!(overlap.max_tier, RiskTier::Inspect);
            assert!(overlap.require_preview);
            assert!(!overlap.capabilities.exec);
            assert!(!overlap.capabilities.file_write);
            assert!(overlap.capabilities.file_read);
            assert!(config.resolve("eu-prd-db01", ToolId::Exec).is_err());
            assert!(config.resolve("eu-prd-db01", ToolId::ReadFile).is_ok());

            // Dev host gets exec/file_write, no sudo.
            assert!(config.resolve("app01.dev.internal", ToolId::Exec).is_ok());
            assert!(
                config
                    .resolve_sudo("app01.dev.internal", "root", "/usr/bin/id")
                    .is_err()
            );

            // Lab host gets exec + same-account root sudo.
            assert!(config.resolve("lab-01", ToolId::Exec).is_ok());
            assert!(config.resolve_sudo("lab-01", "root", "/usr/bin/id").is_ok());

            // Unmatched host falls back to default_profile = "prod".
            assert!(config.resolve("mystery-host", ToolId::Exec).is_err());
            assert!(config.resolve("mystery-host", ToolId::ReadFile).is_ok());
        }
    }

    #[test]
    fn ip_literals_cannot_bypass_into_non_ip_groups() {
        use super::super::test_support::load_text;
        let text = r#"
mode = "workstation"
default_profile = "deny"

[[groups]]
name = "dev"
match_hosts = ["*"]

[[groups]]
name = "lab"
match_hosts = ["10.99.*"]
"#;
        let config = load_text(text, &[]).expect("load config");
        config.assume_unaliased(&["10.42.0.15", "10.99.0.5"]);
        // Raw IP 10.42.0.15 cannot enter `dev` (allow_ip_literals = false), so it falls back to `deny`.
        let denied = config.evaluate_host_policy("10.42.0.15");
        assert!(!denied.allowed);
        assert_eq!(denied.skipped_ip_groups, vec!["dev".to_owned()]);
        assert!(config.resolve("10.42.0.15", ToolId::ReadFile).is_err());

        // Lab explicitly has allow_ip_literals = true, so 10.99.0.5 matches lab.
        let lab = config.evaluate_host_policy("10.99.0.5");
        assert!(lab.allowed);
        assert_eq!(lab.max_tier, RiskTier::Exec);
        assert!(config.resolve("10.99.0.5", ToolId::Exec).is_ok());
    }

    #[test]
    fn custom_profiles_extend_validate_cycles_and_match_labels() {
        use super::super::test_support::load_text;
        // Cannot redefine built-in profiles.
        assert!(load_text("[profiles.prod]\nmax_tier = 'exec'\n", &[]).is_err());
        // Cycle detection.
        assert!(
            load_text(
                "[profiles.a]\nextends = 'b'\n[profiles.b]\nextends = 'a'\n",
                &[]
            )
            .is_err()
        );
        // Group with unknown name and no explicit profile fails closed.
        assert!(
            load_text(
                "[[groups]]\nname = 'unknown-tier'\nmatch_hosts = ['*']\n",
                &[]
            )
            .is_err()
        );
        // Empty matcher group fails closed.
        assert!(load_text("[[groups]]\nname = 'prod'\n", &[]).is_err());

        // Custom profile extending prod + match_labels on configured targets.
        let text = r#"
mode = "headless"
capabilities = { named = true, file_read = true, file_write = true, exec = true, sudo = false }
default_profile = "deny"

[profiles.prod-db]
extends = "prod"
max_tier = "observe"

[[groups]]
name = "prod-databases"
match_labels = { env = "prod", role = "db" }
profile = "prod-db"

[targets.eu-db-01]
ssh_host = "eu-db-01.prod.internal"
labels = { env = "prod", role = "db" }

[targets.unlabeled]
ssh_host = "mystery.internal"
"#;
        let config = load_text(text, &[]).expect("load configured label groups");
        assert!(config.resolve("eu-db-01", ToolId::Stat).is_ok());
        assert!(config.resolve("eu-db-01", ToolId::ReadFile).is_err());
        assert!(config.resolve("unlabeled", ToolId::Stat).is_err());
    }

    #[test]
    fn yolo_flag_is_standalone_emits_warning_and_enables_open_sudo() {
        use super::super::{Cli, Config, test_support::cli};
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("operator.toml");
        std::fs::write(&cfg_path, "mode = 'workstation'\n").unwrap();

        // --yolo cannot be combined with --config.
        assert!(
            Config::load_with(
                Cli {
                    config: Some(cfg_path),
                    yolo: true,
                    ..cli()
                },
                dir.path(),
                |_| None
            )
            .is_err()
        );
        // --include-lab requires --yolo.
        assert!(
            Config::load_with(
                Cli {
                    include_lab: true,
                    ..cli()
                },
                dir.path(),
                |_| None
            )
            .is_err()
        );

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog");
        let config = Config::load_with(
            Cli {
                yolo: true,
                ..cli()
            },
            dir.path(),
            |key| (key == "ESTUS_CATALOG_ROOT").then(|| root.as_os_str().to_owned()),
        )
        .expect("load yolo");
        assert!(config.is_yolo());
        assert!(config.startup_warnings().contains(&"yolo_mode_active"));
        assert!(config.has_sudo());
        assert!(config.resolve("any-host", ToolId::Exec).is_ok());
        assert!(
            config
                .resolve_sudo("any-host", "root", "/usr/bin/id")
                .is_ok()
        );
    }

    #[test]
    fn glob_matcher_supports_character_classes() {
        assert!(glob_match("*k8sm[0-9]*", "eu-k8sm3-01"));
        assert!(!glob_match("*k8sm[0-9]*", "eu-k8smx-01"));
        assert!(glob_match("node[0-9][0-9]", "node42"));
        assert!(!glob_match("node[0-9][0-9]", "node4"));
        assert!(glob_match("web[!0-9]*", "weba-01"));
        assert!(!glob_match("web[!0-9]*", "web1"));
        assert!(glob_match("db[A-C]", "dbb"));
        assert!(glob_match("DB[a-c]", "dbC"));
        assert!(glob_match("rack[abc]-*", "rackc-7"));
        assert!(!glob_match("rack[abc]-*", "rackd-7"));
    }

    #[test]
    fn host_pattern_validation_rejects_malformed_classes_and_negation() {
        use super::super::test_support::load_text;
        let group = |pattern: &str| {
            format!(
                "default_profile = 'deny'\n[[groups]]\nname = 'dev'\nmatch_hosts = ['{pattern}']\n"
            )
        };
        assert!(load_text(&group("node[0-9]"), &[]).is_ok());
        assert!(load_text(&group("node[[]"), &[]).is_ok());
        for bad in ["node[0-9", "node[]", "node[!]", "node[9-0]", "!*-ilo"] {
            assert!(
                load_text(&group(bad), &[]).is_err(),
                "{bad} must be rejected"
            );
        }
        assert!(
            load_text(
                "[[groups]]\nname = 'dev'\nmatch_labels = { env = 'dev' }\nexclude_hosts = ['*-ilo']\n",
                &[]
            )
            .is_err(),
            "exclude_hosts without match_hosts must be rejected"
        );
    }

    #[test]
    fn exclude_hosts_narrows_a_group_and_reports_the_exclusion() {
        use super::super::test_support::load_text;
        let text = r#"
mode = "workstation"
default_profile = "prod"

[[groups]]
name = "dev"
match_hosts = ["*k8s[mw][0-9]*"]
exclude_hosts = ["*-ilo"]
"#;
        let config = load_text(text, &[]).expect("load config");
        config.assume_unaliased(&["dev-k8sw3-01", "dev-k8sw3-01-ilo"]);
        let node = config.evaluate_host_policy("dev-k8sw3-01");
        assert_eq!(node.max_tier, RiskTier::Exec);
        assert!(node.excluded_groups.is_empty());

        let ilo = config.evaluate_host_policy("dev-k8sw3-01-ilo");
        assert_eq!(ilo.max_tier, RiskTier::Inspect);
        assert_eq!(ilo.excluded_groups, vec!["dev".to_owned()]);
        assert_eq!(ilo.matched[0].source, "default_profile");
    }

    #[test]
    fn unwarmed_open_mode_destination_fails_closed() {
        use super::super::test_support::load_text;
        let config = load_text(
            "mode = 'workstation'\ndefault_profile = 'dev'\n[[groups]]\nname = 'prod'\nmatch_hosts = ['*.prod.internal']\n",
            &[],
        )
        .expect("load config");
        // No cached `ssh -G` result: the alias alone must not select `dev`,
        // since it may resolve to a prod hostname.
        let unwarmed = config.evaluate_host_policy("db1");
        assert!(!unwarmed.allowed);
        assert!(unwarmed.ssh_resolution_failed);
        assert!(!unwarmed.capabilities.file_read);
        assert!(config.resolve("db1", ToolId::ReadFile).is_err());
        config.assume_unaliased(&["db1"]);
        let warmed = config.evaluate_host_policy("db1");
        assert!(warmed.allowed);
        assert_eq!(warmed.max_tier, RiskTier::Exec);
    }

    #[test]
    fn exclusion_is_decided_per_name_so_aliases_cannot_escape() {
        let group = CompiledGroup {
            name: "prod".to_owned(),
            profile: "prod".to_owned(),
            match_hosts: vec!["*prod*".to_owned()],
            exclude_hosts: vec!["*dev*".to_owned()],
            match_labels: BTreeMap::new(),
            source_file: None,
        };
        // The caller's alias is excluded, but the canonical hostname it resolves
        // to is not: the stricter group still applies.
        assert!(matches!(
            match_group(&group, "dev-alias", None, Some("prod-k8s-01")),
            GroupMatch::Matched(reason) if reason.contains("prod-k8s-01")
        ));
        // Every matching name is excluded.
        assert!(matches!(
            match_group(&group, "prod-dev-01", None, None),
            GroupMatch::Excluded
        ));
        assert!(matches!(
            match_group(&group, "ops@web-01", None, None),
            GroupMatch::Unmatched
        ));
    }

    #[test]
    fn ip_literal_profile_replaces_the_default_for_unmatched_ip_literals() {
        use super::super::test_support::load_text;
        let text = r#"
mode = "workstation"
default_profile = "prod"
ip_literal_profile = "deny"

[[groups]]
name = "dev"
match_hosts = ["dev-*", "10.*"]

[[groups]]
name = "lab"
match_hosts = ["10.99.*"]
"#;
        let config = load_text(text, &[]).expect("load config");
        config.assume_unaliased(&["mystery-host", "ops@10.42.0.15", "10.42.0.15", "10.99.0.5"]);
        // A hostname no group matches still gets the read-only default.
        let mystery = config.evaluate_host_policy("mystery-host");
        assert!(mystery.allowed);
        assert_eq!(mystery.max_tier, RiskTier::Inspect);
        // An IP literal the dev group skips gets ip_literal_profile, not the default.
        let raw = config.evaluate_host_policy("ops@10.42.0.15");
        assert!(!raw.allowed);
        assert_eq!(raw.skipped_ip_groups, vec!["dev".to_owned()]);
        assert_eq!(raw.matched[0].source, "ip_literal_profile");
        assert!(config.resolve("10.42.0.15", ToolId::Stat).is_err());
        // A group that accepts IP literals still applies.
        let lab = config.evaluate_host_policy("10.99.0.5");
        assert!(lab.allowed);
        assert_eq!(lab.max_tier, RiskTier::Exec);

        assert!(load_text("ip_literal_profile = 'missing'\n", &[]).is_err());
    }

    #[test]
    fn strictest_confirmation_threshold_wins_and_is_inherited() {
        use super::super::test_support::load_text;
        let text = r#"
mode = "workstation"
default_profile = "dev-confirmed"

[profiles.dev-confirmed]
extends = "dev"
require_confirmation_above = "change"
require_confirmation_for_probes = true

[profiles.dev-confirmed-child]
extends = "dev-confirmed"

[profiles.careful]
extends = "dev"
require_confirmation_above = "observe"

[[groups]]
name = "careful"
match_hosts = ["db-*"]

[[groups]]
name = "inherited"
profile = "dev-confirmed-child"
match_hosts = ["*-01"]
"#;
        let config = load_text(text, &[]).expect("load config");
        config.assume_unaliased(&["web-02", "web-01", "db-01"]);
        let default = config.evaluate_host_policy("web-02");
        assert!(!default.requires_confirmation(RiskTier::Change, false));
        assert!(default.requires_confirmation(RiskTier::Exec, false));
        // Probes are inspect-tier; the probe setting confirms them below the threshold.
        assert!(default.requires_confirmation(RiskTier::Inspect, true));
        assert!(!default.requires_confirmation(RiskTier::Inspect, false));
        let inherited = config.evaluate_host_policy("web-01");
        assert_eq!(inherited.require_confirmation_above, Some(RiskTier::Change));
        assert!(inherited.require_confirmation_for_probes);
        // Both groups match: the lower threshold confirms more and wins.
        let both = config.evaluate_host_policy("db-01");
        assert_eq!(both.require_confirmation_above, Some(RiskTier::Observe));
        assert!(both.requires_confirmation(RiskTier::Inspect, false));
        assert!(!both.requires_confirmation(RiskTier::Observe, false));
        assert!(
            both.confirmation_source(RiskTier::Inspect, false)
                .is_some_and(|source| source.contains("careful"))
        );
        // Any matching profile that confirms probes makes probes confirmed.
        assert!(both.require_confirmation_for_probes);
        // Built-in profiles never prompt.
        let plain = load_text("default_profile = 'dev'\n", &[]).expect("load config");
        let dev = plain.evaluate_host_policy("web-01");
        assert!(!dev.requires_confirmation(RiskTier::Exec, true));
    }

    #[test]
    fn exclude_hosts_validation_errors_report_exclude_hosts_field() {
        use crate::config::test_support::load_text;
        let bad_pattern = load_text(
            r#"
mode = "workstation"
[[groups]]
name = "prod"
match_hosts = ["prod-*"]
exclude_hosts = ["[unclosed"]
"#,
            &[],
        )
        .err()
        .expect("bad exclude_hosts pattern should fail");
        assert!(
            bad_pattern
                .to_string()
                .starts_with("groups.*.exclude_hosts:"),
            "unexpected error: {bad_pattern}"
        );
        let too_many: String = (0..65)
            .map(|i| format!("\"host-{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let overflow = load_text(
            &format!(
                "mode = \"workstation\"\n[[groups]]\nname = \"prod\"\nmatch_hosts = [\"prod-*\"]\nexclude_hosts = [{too_many}]\n"
            ),
            &[],
        )
        .err()
        .expect("too many exclude_hosts patterns should fail");
        assert!(
            overflow.to_string().starts_with("groups.*.exclude_hosts:"),
            "unexpected error: {overflow}"
        );
    }

    #[test]
    fn ssh_hostname_cache_evicts_oldest_and_honors_ttls() {
        let now = Instant::now();
        let mut cache = SshHostnameCache::default();
        for i in 0..=MAX_SSH_HOSTNAME_CACHE {
            cache.insert(
                format!("host-{i}"),
                HostnameResolution::Resolved(Some(format!("real-{i}"))),
                now + POSITIVE_CACHE_TTL,
            );
        }
        assert_eq!(cache.entries.len(), MAX_SSH_HOSTNAME_CACHE);
        assert_eq!(
            cache.get("host-0", now),
            None,
            "oldest entry should be evicted"
        );
        assert_eq!(
            cache.get(&format!("host-{MAX_SSH_HOSTNAME_CACHE}"), now),
            Some(HostnameResolution::Resolved(Some(format!(
                "real-{MAX_SSH_HOSTNAME_CACHE}"
            ))))
        );
        assert_eq!(
            cache.get("host-1", now),
            Some(HostnameResolution::Resolved(Some("real-1".to_owned())))
        );
        // Positive entries expire after POSITIVE_CACHE_TTL so SSH config edits take effect.
        assert_eq!(
            cache.get("host-1", now + POSITIVE_CACHE_TTL + Duration::from_secs(1)),
            None
        );

        // Short-TTL unresolved entries hit before expiry and expire afterwards.
        cache.insert(
            "slow-host".to_owned(),
            HostnameResolution::Unresolved,
            now + NEGATIVE_CACHE_TTL,
        );
        assert_eq!(
            cache.get("slow-host", now),
            Some(HostnameResolution::Unresolved)
        );
        assert_eq!(
            cache.get(
                "slow-host",
                now + NEGATIVE_CACHE_TTL + Duration::from_secs(1)
            ),
            None
        );
    }

    #[tokio::test]
    async fn async_ssh_canonical_hostname_enforces_timeout_and_fails_closed() {
        assert_eq!(
            query_ssh_canonical_hostname(
                Path::new("/nonexistent/ssh"),
                None,
                "bad host",
                Duration::from_millis(50),
            )
            .await,
            HostnameResolution::Resolved(None)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let slow = dir.path().join("slow-ssh");
            std::fs::write(&slow, "#!/bin/sh\nsleep 10\n").unwrap();
            std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
            let started = Instant::now();
            let result =
                query_ssh_canonical_hostname(&slow, None, "alias-01", Duration::from_millis(80))
                    .await;
            assert_eq!(result, HostnameResolution::Unresolved);
            assert!(started.elapsed() < Duration::from_secs(2));

            // Warming caches the timed-out lookup as Unresolved so evaluate fails
            // closed even with a permissive default_profile, and an immediate
            // second warm returns without re-spawning.
            let policy = PolicyEngine::compile(
                false,
                Some("dev".to_owned()),
                None,
                BTreeMap::new(),
                vec![RawGroup {
                    name: "prod".to_owned(),
                    profile: Some("prod".to_owned()),
                    match_hosts: vec!["prod-*".to_owned()],
                    exclude_hosts: Vec::new(),
                    match_labels: BTreeMap::new(),
                    source_file: None,
                }],
                None,
                &BTreeSet::new(),
                None,
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
            .unwrap();
            let first = Instant::now();
            policy
                .warm_ssh_hostname(&slow, None, "alias-02", Duration::from_millis(80))
                .await;
            assert!(first.elapsed() < Duration::from_secs(2));
            let evaluated = policy.evaluate("alias-02", None);
            assert!(!evaluated.allowed, "unresolved alias must fail closed");
            assert!(evaluated.ssh_resolution_failed);
            let second = Instant::now();
            policy
                .warm_ssh_hostname(&slow, None, "alias-02", Duration::from_millis(80))
                .await;
            assert!(
                second.elapsed() < Duration::from_millis(30),
                "negative cache must prevent immediate re-spawn"
            );
        }
    }
}
