use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub(crate) const MAX_ENTRIES: usize = 256;
pub(crate) const TTL: Duration = Duration::from_secs(300);

const QUALIFIED_MODULES: &[&str] = &[
    "ansible.builtin.apt",
    "ansible.builtin.dnf",
    "ansible.builtin.dnf5",
    "ansible.builtin.package",
];

pub(crate) fn is_qualified_module(module: &str) -> bool {
    QUALIFIED_MODULES.contains(&module)
}

/// Key of a recorded preview.
///
/// Deliberately excludes transport identity (`SSH_AUTH_SOCK`, ssh config,
/// executable, local python): a preview authorizes *what* will be changed, on
/// which target, under which authority role — not which socket happened to
/// carry it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PreviewKey {
    pub(crate) target: String,
    pub(crate) authority: crate::config::IdentityRole,
    pub(crate) domain: Cow<'static, str>,
    pub(crate) intent_digest: [u8; 32],
    pub(crate) pre_state_digest: [u8; 32],
}

/// Pre-state digest of a declared `native_argv` preview. No observation of the
/// target exists for it, so every such key carries this one fixed value: it
/// proves that the dry run succeeded for this intent, not that the target
/// still matches what the dry run saw.
pub(crate) const DECLARED_PRESTATE_DIGEST: [u8; 32] = [0; 32];

impl PreviewKey {
    /// Key of an operator-declared preview pairing, shared by the preview
    /// tool's recording and the change tool's consumption.
    pub(crate) fn declared(
        target: &str,
        authority: crate::config::IdentityRole,
        change_tool: &str,
        intent_digest: [u8; 32],
    ) -> Self {
        Self {
            target: target.to_owned(),
            authority,
            domain: Cow::Owned(format!("native_argv:{change_tool}")),
            intent_digest,
            pre_state_digest: DECLARED_PRESTATE_DIGEST,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PreviewSpec {
    pub(crate) domain: &'static str,
    pub(crate) prestate_module: &'static str,
    pub(crate) prestate_args: Value,
    pub(crate) intent_digest: [u8; 32],
}

pub(crate) struct PreviewStore {
    entries: Mutex<VecDeque<(PreviewKey, Instant)>>,
}

impl Default for PreviewStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PreviewStore {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
        }
    }

    pub(crate) fn insert(&self, key: PreviewKey) {
        self.insert_at(key, Instant::now());
    }

    pub(crate) fn insert_at(&self, key: PreviewKey, now: Instant) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune(&mut entries, now);
        if let Some(pos) = entries.iter().position(|(existing, _)| existing == &key) {
            entries.remove(pos);
        }
        while entries.len() >= MAX_ENTRIES {
            entries.pop_front();
        }
        entries.push_back((key, now));
    }

    pub(crate) fn consume(&self, key: &PreviewKey) -> bool {
        self.consume_at(key, Instant::now())
    }

    pub(crate) fn consume_at(&self, key: &PreviewKey, now: Instant) -> bool {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune(&mut entries, now);
        if let Some(pos) = entries.iter().position(|(existing, _)| existing == key) {
            entries.remove(pos);
            true
        } else {
            false
        }
    }
}

fn prune(entries: &mut VecDeque<(PreviewKey, Instant)>, now: Instant) {
    entries.retain(|(_, recorded_at)| now.saturating_duration_since(*recorded_at) < TTL);
}

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_value(v)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

pub(crate) fn canonical_json_sha256(value: &Value) -> Result<[u8; 32], &'static str> {
    let canonical = canonicalize_value(value);
    let bytes = serde_json::to_vec(&canonical).map_err(|_| "invalid_preview_key")?;
    Ok(Sha256::digest(&bytes).into())
}

fn scalar_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Injective catalog file slug for a sysctl key matching `[a-z0-9_.-]+`:
/// `_` doubles and `.` becomes `_`, so distinct keys can never share a file
/// (`br_0` -> `br__0`, `br-0` -> `br-0`).
fn sysctl_config_slug(key: &str) -> String {
    key.replace('_', "__").replace('.', "_")
}

fn sorted_names(raw: Option<&Value>) -> Option<Vec<String>> {
    let mut names = match raw? {
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        Value::Array(items) => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str()?;
                if !s.is_empty() {
                    v.push(s.to_owned());
                }
            }
            v
        }
        _ => return None,
    };
    names.sort_unstable();
    names.dedup();
    if names.is_empty() { None } else { Some(names) }
}

fn canonical_package_state(raw: Option<&str>) -> Option<&'static str> {
    match raw.unwrap_or("present") {
        "present" | "installed" => Some("present"),
        "absent" | "removed" => Some("absent"),
        "latest" => Some("latest"),
        _ => None,
    }
}

/// The single description of what a change will do.
///
/// Every entry point lowers its own argument spelling into this one type, so a
/// preview and the change it authorizes cannot disagree about intent: there is
/// only one place that decides what the digest covers.
#[derive(Clone, Debug)]
enum Change {
    Sysctl {
        key: String,
        value: Option<String>,
        file: Value,
        set: bool,
        reload: bool,
        state: &'static str,
    },
    Systemd {
        unit: String,
        scope: String,
        state: Option<&'static str>,
        enabled: Option<bool>,
        masked: Option<bool>,
        daemon_reload: bool,
    },
    Package {
        module: &'static str,
        names: Vec<String>,
        state: &'static str,
        version: Option<String>,
        options: Map<String, Value>,
    },
    KernelModule {
        name: String,
    },
}

impl Change {
    fn intent(&self) -> Value {
        match self {
            Self::Sysctl {
                key,
                value,
                file,
                set,
                reload,
                state,
            } => json!({
                "key": key,
                "value": value,
                "sysctl_file": file,
                "sysctl_set": set,
                "reload": reload,
                "state": state,
            }),
            Self::Systemd {
                unit,
                scope,
                state,
                enabled,
                masked,
                daemon_reload,
            } => json!({
                "unit": unit,
                "scope": scope,
                "state": state,
                "enabled": enabled,
                "masked": masked,
                "daemon_reload": daemon_reload,
            }),
            Self::Package {
                module,
                names,
                state,
                version,
                options,
            } => json!({
                "module": module,
                "names": names,
                "state": state,
                "version": version,
                "options": options,
            }),
            Self::KernelModule { name } => json!({
                "name": name,
                "parameters": {},
            }),
        }
    }

    fn domain(&self) -> &'static str {
        match self {
            Self::Sysctl { .. } => "estus.sysctl",
            Self::Systemd { .. } => "estus.systemd_service",
            Self::Package { .. } => "estus.packages",
            Self::KernelModule { .. } => "estus.kernel_module",
        }
    }

    fn prestate(&self) -> (&'static str, Value) {
        match self {
            Self::Sysctl { key, file, .. } => (
                "ansible.posix.sysctl",
                json!({"name": key, "sysctl_file": file}),
            ),
            Self::Systemd { unit, scope, .. } => (
                "ansible.builtin.systemd_service",
                json!({"name": unit, "scope": scope}),
            ),
            Self::Package { module, names, .. } => {
                let prestate_module = match *module {
                    "ansible.builtin.apt" => "ansible.builtin.apt",
                    "ansible.builtin.dnf" | "ansible.builtin.dnf5" => "ansible.builtin.dnf",
                    _ => "estus.packages",
                };
                (prestate_module, json!({"name": names}))
            }
            Self::KernelModule { name } => ("estus.kernel_module", json!({"name": name})),
        }
    }
}

impl PreviewSpec {
    fn from_change(change: Change) -> Option<Self> {
        let (prestate_module, prestate_args) = change.prestate();
        Some(Self {
            domain: change.domain(),
            prestate_module,
            prestate_args,
            intent_digest: canonical_json_sha256(&change.intent()).ok()?,
        })
    }

    /// Lower an Ansible module invocation. Argument names are the only
    /// protocol-specific part; intent, pre-state and digest come from `Change`.
    pub(crate) fn for_ansible(module: &str, args: &Value) -> Option<Self> {
        let change = match module {
            "ansible.builtin.package"
            | "ansible.builtin.apt"
            | "ansible.builtin.dnf"
            | "ansible.builtin.dnf5" => {
                let mut options = args.as_object()?.clone();
                options.remove("name");
                options.remove("state");
                options.remove("version");
                // Internal safety flags are not caller intent and would make an
                // otherwise identical preview and change digest disagree.
                options.remove("auto_install_module_deps");
                // Normalize the cache toggle so omitted and `false` agree while
                // `true` still changes the digest.
                let update_cache = options
                    .remove("update_cache")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false);
                options.insert("update_cache".into(), Value::Bool(update_cache));
                Change::Package {
                    module: match module {
                        "ansible.builtin.apt" => "ansible.builtin.apt",
                        "ansible.builtin.dnf" => "ansible.builtin.dnf",
                        "ansible.builtin.dnf5" => "ansible.builtin.dnf5",
                        _ => "ansible.builtin.package",
                    },
                    names: sorted_names(args.get("name"))?,
                    state: canonical_package_state(args.get("state").and_then(Value::as_str))?,
                    version: args
                        .get("version")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                        .map(ToOwned::to_owned),
                    options,
                }
            }
            _ => return None,
        };
        Self::from_change(change)
    }

    /// Lower a native binding invocation. The declared lowering fixes the
    /// action, so only the arguments spell out the target; the digest is
    /// shared with `for_ansible`.
    pub(crate) fn for_payload(
        lowering: crate::bindings::Lowering,
        is_preview: bool,
        args: &Value,
    ) -> Option<Self> {
        use crate::bindings::Lowering;
        let change = match lowering {
            Lowering::KernelModule => {
                let parameters = args.get("parameters").and_then(Value::as_object);
                // A parameterised load is not authorized by a bare preview.
                if !is_preview && parameters.is_some_and(|params| !params.is_empty()) {
                    return None;
                }
                Change::KernelModule {
                    name: args.get("name").and_then(Value::as_str)?.replace('-', "_"),
                }
            }
            Lowering::Sysctl => {
                let key = args.get("key").and_then(Value::as_str)?;
                let runtime = match args.get("mode").and_then(Value::as_str)? {
                    "config" => false,
                    "runtime" => true,
                    _ => return None,
                };
                Change::Sysctl {
                    key: key.to_owned(),
                    value: scalar_string(args.get("value")),
                    file: if runtime {
                        Value::Null
                    } else {
                        Value::String(format!(
                            "/etc/sysctl.d/90-estus-catalog-{}.conf",
                            sysctl_config_slug(key)
                        ))
                    },
                    set: runtime,
                    reload: false,
                    state: "present",
                }
            }
            Lowering::SysctlConfig | Lowering::SysctlRuntime => {
                let key = args.get("key").and_then(Value::as_str)?;
                let runtime = lowering == Lowering::SysctlRuntime;
                Change::Sysctl {
                    key: key.to_owned(),
                    value: scalar_string(args.get("value")),
                    file: if runtime {
                        Value::Null
                    } else {
                        Value::String(format!(
                            "/etc/sysctl.d/90-estus-catalog-{}.conf",
                            sysctl_config_slug(key)
                        ))
                    },
                    set: runtime,
                    reload: false,
                    state: "present",
                }
            }
            Lowering::Systemd => {
                let operation = args.get("operation").and_then(Value::as_str)?;
                // `try_restart` and `reset_failed` have no field in the shared
                // systemd intent, so they would collide with one another. As
                // before the merge, they have no qualified preview.
                if !matches!(
                    operation,
                    "start"
                        | "stop"
                        | "restart"
                        | "reload"
                        | "enable"
                        | "disable"
                        | "mask"
                        | "unmask"
                ) {
                    return None;
                }
                Change::Systemd {
                    unit: args.get("unit").and_then(Value::as_str)?.to_owned(),
                    scope: args
                        .get("manager_scope")
                        .and_then(Value::as_str)
                        .unwrap_or("system")
                        .to_owned(),
                    state: match operation {
                        "start" => Some("started"),
                        "stop" => Some("stopped"),
                        "restart" => Some("restarted"),
                        "reload" => Some("reloaded"),
                        _ => None,
                    },
                    enabled: match operation {
                        "enable" => Some(true),
                        "disable" => Some(false),
                        _ => None,
                    },
                    masked: match operation {
                        "mask" => Some(true),
                        "unmask" => Some(false),
                        _ => None,
                    },
                    daemon_reload: false,
                }
            }
        };
        Self::from_change(change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bindings::Lowering;

    fn key(tag: u8) -> PreviewKey {
        PreviewKey {
            target: "server".into(),
            authority: crate::config::IdentityRole::Automation,
            domain: "estus.sysctl".into(),
            intent_digest: [3; 32],
            pre_state_digest: [tag; 32],
        }
    }

    #[test]
    fn preview_is_consumed_once_and_expires_after_ttl() {
        let store = PreviewStore::new();
        let t0 = Instant::now();
        let k = key(7);
        store.insert_at(k.clone(), t0);

        assert!(store.consume_at(&k, t0 + Duration::from_secs(299)));
        assert!(!store.consume_at(&k, t0 + Duration::from_secs(299)));

        store.insert_at(k.clone(), t0);
        assert!(!store.consume_at(&k, t0 + TTL));
    }

    #[test]
    fn preview_key_distinguishes_every_component() {
        let store = PreviewStore::new();
        let t0 = Instant::now();
        let base = key(9);
        store.insert_at(base.clone(), t0);

        let mut alt = base.clone();
        alt.target = "other".into();
        assert!(!store.consume_at(&alt, t0));

        let mut alt = base.clone();
        alt.authority = crate::config::IdentityRole::Ordinary;
        assert!(!store.consume_at(&alt, t0));

        let mut alt = base.clone();
        alt.domain = "estus.kernel_module".into();
        assert!(!store.consume_at(&alt, t0));

        let mut alt = base.clone();
        alt.intent_digest = [99; 32];
        assert!(!store.consume_at(&alt, t0));

        let mut alt = base.clone();
        alt.pre_state_digest = [99; 32];
        assert!(!store.consume_at(&alt, t0));

        assert!(store.consume_at(&base, t0));
    }

    #[test]
    fn preview_store_enforces_256_entry_bound() {
        let store = PreviewStore::new();
        let t0 = Instant::now();
        for i in 0..=MAX_ENTRIES {
            let mut k = key(0);
            k.target = format!("host-{i}");
            store.insert_at(k, t0);
        }
        let mut evicted = key(0);
        evicted.target = "host-0".into();
        assert!(!store.consume_at(&evicted, t0));

        let mut retained = key(0);
        retained.target = "host-1".into();
        assert!(store.consume_at(&retained, t0));
    }

    #[test]
    fn preview_specs_match_across_native_and_package_executors() {
        let preview_systemd = PreviewSpec::for_payload(
            Lowering::Systemd,
            true,
            &json!({"unit": "sshd.service", "operation": "restart", "manager_scope": "system"}),
        )
        .unwrap();
        let native_systemd = PreviewSpec::for_payload(
            Lowering::Systemd,
            false,
            &json!({"unit": "sshd.service", "operation": "restart", "manager_scope": "system"}),
        )
        .unwrap();
        assert_eq!(preview_systemd.domain, "estus.systemd_service");
        assert_eq!(preview_systemd.domain, native_systemd.domain);
        assert_eq!(preview_systemd.intent_digest, native_systemd.intent_digest);
        assert_eq!(preview_systemd.prestate_args, native_systemd.prestate_args);

        let native_stop = PreviewSpec::for_payload(
            Lowering::Systemd,
            false,
            &json!({"unit": "sshd.service", "operation": "stop", "manager_scope": "system"}),
        )
        .unwrap();
        assert_ne!(native_stop.intent_digest, native_systemd.intent_digest);

        let preview_enabled = PreviewSpec::for_payload(
            Lowering::Systemd,
            true,
            &json!({"unit": "sshd.service", "operation": "enable", "manager_scope": "system"}),
        )
        .unwrap();
        let native_enabled = PreviewSpec::for_payload(
            Lowering::Systemd,
            false,
            &json!({"unit": "sshd.service", "operation": "enable", "manager_scope": "system"}),
        )
        .unwrap();
        assert_eq!(preview_enabled.intent_digest, native_enabled.intent_digest);

        for operation in ["try_restart", "reset_failed"] {
            assert!(
                PreviewSpec::for_payload(
                    Lowering::Systemd,
                    false,
                    &json!({"unit": "sshd.service", "operation": operation}),
                )
                .is_none(),
                "{operation} must not lower to a colliding digest"
            );
        }

        let preview_pkg = PreviewSpec::for_ansible(
            "ansible.builtin.package",
            &json!({"name": ["htop"], "state": "present"}),
        )
        .unwrap();
        let ansible_dnf = PreviewSpec::for_ansible(
            "ansible.builtin.dnf",
            &json!({"name": ["htop"], "state": "present"}),
        )
        .unwrap();
        assert_eq!(preview_pkg.domain, ansible_dnf.domain);
        assert_ne!(preview_pkg.intent_digest, ansible_dnf.intent_digest);
        let different_options = PreviewSpec::for_ansible(
            "ansible.builtin.package",
            &json!({"name": ["htop"], "state": "present", "update_cache": true}),
        )
        .unwrap();
        assert_ne!(preview_pkg.intent_digest, different_options.intent_digest);
        let preview_kmod = PreviewSpec::for_payload(
            Lowering::KernelModule,
            true,
            &json!({"name": "nf-conntrack"}),
        )
        .unwrap();
        let apply_kmod = PreviewSpec::for_payload(
            Lowering::KernelModule,
            false,
            &json!({"name": "nf_conntrack", "parameters": {}}),
        )
        .unwrap();
        assert_eq!(preview_kmod.domain, apply_kmod.domain);
        assert_eq!(preview_kmod.intent_digest, apply_kmod.intent_digest);
    }

    #[test]
    fn preview_sysctl_config_mode_authorizes_change_sysctl_config() {
        let key = "kernel.printk_ratelimit";
        let preview = PreviewSpec::for_payload(
            Lowering::Sysctl,
            true,
            &json!({"key": key, "value": 10, "mode": "config"}),
        )
        .unwrap();
        let change = PreviewSpec::for_payload(
            Lowering::SysctlConfig,
            false,
            &json!({"key": key, "value": 10}),
        )
        .unwrap();

        assert_eq!(preview.domain, "estus.sysctl");
        assert_eq!(preview.domain, change.domain);
        assert_eq!(preview.prestate_module, change.prestate_module);
        assert_eq!(
            preview.prestate_args,
            json!({
                "name": key,
                "sysctl_file": "/etc/sysctl.d/90-estus-catalog-kernel_printk__ratelimit.conf",
            })
        );
        assert_eq!(preview.prestate_args, change.prestate_args);
        assert_eq!(preview.intent_digest, change.intent_digest);
    }

    #[test]
    fn preview_sysctl_runtime_mode_authorizes_change_sysctl_runtime() {
        let key = "kernel.printk_ratelimit";
        let preview = PreviewSpec::for_payload(
            Lowering::Sysctl,
            true,
            &json!({"key": key, "value": 10, "mode": "runtime"}),
        )
        .unwrap();
        let runtime = PreviewSpec::for_payload(
            Lowering::SysctlRuntime,
            false,
            &json!({"key": key, "value": 10}),
        )
        .unwrap();
        let config = PreviewSpec::for_payload(
            Lowering::SysctlConfig,
            false,
            &json!({"key": key, "value": 10}),
        )
        .unwrap();

        assert_eq!(preview.domain, "estus.sysctl");
        assert_eq!(preview.domain, runtime.domain);
        assert_eq!(
            preview.prestate_args,
            json!({"name": key, "sysctl_file": null})
        );
        assert_eq!(preview.prestate_args, runtime.prestate_args);
        assert_eq!(preview.intent_digest, runtime.intent_digest);
        assert_ne!(preview.intent_digest, config.intent_digest);
    }

    #[test]
    fn sysctl_config_slug_is_injective() {
        assert_eq!(
            sysctl_config_slug("kernel.printk_ratelimit"),
            "kernel_printk__ratelimit"
        );
        assert_eq!(sysctl_config_slug("vm.swappiness"), "vm_swappiness");
        assert_ne!(
            sysctl_config_slug("net.ipv4.conf.br_0.forwarding"),
            sysctl_config_slug("net.ipv4.conf.br-0.forwarding")
        );
        assert_eq!(
            sysctl_config_slug("net.ipv4.conf.br_0.forwarding"),
            "net_ipv4_conf_br__0_forwarding"
        );
        assert_eq!(
            sysctl_config_slug("net.ipv4.conf.br-0.forwarding"),
            "net_ipv4_conf_br-0_forwarding"
        );
    }

    #[test]
    fn preview_apt_matches_change_apt_after_option_normalization() {
        let preview = PreviewSpec::for_ansible(
            "ansible.builtin.apt",
            &json!({
                "name": ["htop"],
                "state": "present",
                "update_cache": false,
                "auto_install_module_deps": false,
            }),
        )
        .unwrap();
        let change = PreviewSpec::for_ansible(
            "ansible.builtin.apt",
            &json!({"name": ["htop"], "state": "present", "auto_install_module_deps": false}),
        )
        .unwrap();
        assert_eq!(preview.intent_digest, change.intent_digest);

        let cached = PreviewSpec::for_ansible(
            "ansible.builtin.apt",
            &json!({"name": ["htop"], "state": "present", "update_cache": true}),
        )
        .unwrap();
        assert_ne!(preview.intent_digest, cached.intent_digest);
    }

    #[test]
    fn preview_dnf_normalizes_update_cache_and_keeps_distinct_options() {
        let bare = PreviewSpec::for_ansible(
            "ansible.builtin.dnf",
            &json!({"name": ["htop"], "state": "present", "update_cache": false}),
        )
        .unwrap();
        let change = PreviewSpec::for_ansible(
            "ansible.builtin.dnf",
            &json!({"name": ["htop"], "state": "present"}),
        )
        .unwrap();
        assert_eq!(bare.intent_digest, change.intent_digest);

        let cached = PreviewSpec::for_ansible(
            "ansible.builtin.dnf",
            &json!({"name": ["htop"], "state": "present", "update_cache": true}),
        )
        .unwrap();
        assert_ne!(bare.intent_digest, cached.intent_digest);

        let repo = PreviewSpec::for_ansible(
            "ansible.builtin.dnf",
            &json!({"name": ["htop"], "state": "present", "enablerepo": ["epel"]}),
        )
        .unwrap();
        assert_ne!(bare.intent_digest, repo.intent_digest);
    }

    #[test]
    fn preview_sysctl_authorizes_both_native_executors_without_a_runtime_file() {
        let key = "net.ipv4.conf.br_0.forwarding";
        let preview = PreviewSpec::for_payload(
            Lowering::Sysctl,
            true,
            &json!({"key": key, "value": 1, "mode": "config"}),
        )
        .unwrap();
        let config = PreviewSpec::for_payload(
            Lowering::SysctlConfig,
            false,
            &json!({"key": key, "value": 1}),
        )
        .unwrap();
        assert_eq!(preview.intent_digest, config.intent_digest);
        assert_eq!(preview.prestate_args, config.prestate_args);

        let runtime_preview = PreviewSpec::for_payload(
            Lowering::Sysctl,
            true,
            &json!({"key": key, "value": 1, "mode": "runtime"}),
        )
        .unwrap();
        let runtime = PreviewSpec::for_payload(
            Lowering::SysctlRuntime,
            false,
            &json!({"key": key, "value": 1}),
        )
        .unwrap();
        assert_eq!(runtime_preview.intent_digest, runtime.intent_digest);
        assert_eq!(runtime_preview.prestate_args, runtime.prestate_args);
        assert_eq!(
            runtime.prestate_args,
            json!({"name": key, "sysctl_file": null})
        );
        assert_ne!(runtime_preview.intent_digest, config.intent_digest);
    }

    #[test]
    fn authorized_preview_key_is_derived_from_the_same_spec_for_change() {
        // The four require_preview semantics rest on this: a preview records the
        // key its own pre-state observation produced, and the matching change
        // derives an identical `(domain, intent)` pair.
        let preview =
            PreviewSpec::for_payload(Lowering::KernelModule, true, &json!({"name": "dummy"}))
                .unwrap();
        let change = PreviewSpec::for_payload(
            Lowering::KernelModule,
            false,
            &json!({"name": "dummy", "parameters": {}}),
        )
        .unwrap();
        assert_eq!(preview.domain, change.domain);
        assert_eq!(preview.intent_digest, change.intent_digest);
        assert_eq!(preview.prestate_module, change.prestate_module);
        assert_eq!(preview.prestate_args, change.prestate_args);

        // A different target refuses: intent differs, so the key differs.
        let other = PreviewSpec::for_payload(
            Lowering::KernelModule,
            false,
            &json!({"name": "tun", "parameters": {}}),
        )
        .unwrap();
        assert_ne!(preview.intent_digest, other.intent_digest);
    }

    #[test]
    fn every_shipped_native_lowering_lowers_both_sides_to_one_digest() {
        // Each shipped (preview, change) pair declares a lowering; both sides
        // must lower equal arguments to the same domain and digest.
        let pairs: [(Lowering, Value, Lowering, Value); 5] = [
            (
                Lowering::KernelModule,
                json!({"name": "dummy"}),
                Lowering::KernelModule,
                json!({"name": "dummy", "parameters": {}}),
            ),
            (
                Lowering::Sysctl,
                json!({"key": "kernel.printk", "value": 3, "mode": "config"}),
                Lowering::SysctlConfig,
                json!({"key": "kernel.printk", "value": 3}),
            ),
            (
                Lowering::Sysctl,
                json!({"key": "kernel.printk", "value": 3, "mode": "runtime"}),
                Lowering::SysctlRuntime,
                json!({"key": "kernel.printk", "value": 3}),
            ),
            (
                Lowering::Systemd,
                json!({"unit": "a.service", "operation": "restart"}),
                Lowering::Systemd,
                json!({"unit": "a.service", "operation": "restart"}),
            ),
            (
                Lowering::Systemd,
                json!({"unit": "a.service", "operation": "enable"}),
                Lowering::Systemd,
                json!({"unit": "a.service", "operation": "enable"}),
            ),
        ];
        for (preview_lowering, preview_args, change_lowering, change_args) in pairs {
            let preview = PreviewSpec::for_payload(preview_lowering, true, &preview_args)
                .expect("preview lowers");
            let change = PreviewSpec::for_payload(change_lowering, false, &change_args)
                .expect("change lowers");
            assert_eq!(preview.domain, change.domain);
            assert_eq!(preview.intent_digest, change.intent_digest);
            assert_eq!(preview.prestate_args, change.prestate_args);
        }
        // A change without the arguments its lowering reads has no preview path.
        assert!(PreviewSpec::for_payload(Lowering::SysctlConfig, false, &json!({})).is_none());
    }
}
