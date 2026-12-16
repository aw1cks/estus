use std::process::ExitCode;

use serde::Serialize;

use crate::{
    bindings::{AutomationAuthority, CompiledBinding},
    config::{
        AuthArgs, AuthCommand, Capabilities, Config, RiskTier, SudoMode, ToolId, binding_is_probe,
        destination,
        profiles::{EffectivePolicy, PolicyMatch},
        risk_tier_for_binding, risk_tier_for_builtin,
    },
};

/// Why `change_target_quarantine_clear` needs the user's confirmation. No
/// profile threshold or absent profile lifts this: an agent never lifts its own
/// quarantine, because that clears the guard that stops it repeating a write
/// whose outcome nobody verified.
pub(crate) const QUARANTINE_CLEAR_CONFIRMATION: &str =
    "clearing a target quarantine always needs the user's confirmation";

/// The reason a call needs the user's confirmation, or `None` when it may run
/// unconfirmed. `tool` is the builtin the call names, if it names one.
pub(crate) fn confirmation_source(
    effective: &EffectivePolicy,
    tool: Option<ToolId>,
    tier: RiskTier,
    probe: bool,
) -> Option<&str> {
    if tool == Some(ToolId::ClearTargetQuarantine) {
        return Some(QUARANTINE_CLEAR_CONFIRMATION);
    }
    effective.confirmation_source(tier, probe)
}

#[derive(Serialize)]
struct TierCounts {
    observe: usize,
    inspect: usize,
    preview: usize,
    change: usize,
    exec: usize,
}

#[derive(Serialize)]
struct ExplainReport {
    host: String,
    mode: &'static str,
    yolo: bool,
    configured: bool,
    open_destinations: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_source_file: Option<String>,
    ssh_host: Option<String>,
    resolved_ssh_hostname: Option<String>,
    is_ip_literal: bool,
    allowed: bool,
    reason: Option<String>,
    matched: Vec<PolicyMatch>,
    skipped_ip_groups: Vec<String>,
    excluded_groups: Vec<String>,
    effective: EffectiveSummary,
    tools: ToolsSummary,
}

#[derive(Serialize)]
struct EffectiveSummary {
    max_tier: RiskTier,
    max_tier_source: Option<String>,
    require_preview: bool,
    require_preview_source: Option<String>,
    require_confirmation_above: Option<RiskTier>,
    require_confirmation_source: Option<String>,
    require_confirmation_for_probes: bool,
    require_confirmation_for_probes_source: Option<String>,
    capabilities: Capabilities,
    sudo_mode: SudoMode,
}

#[derive(Serialize)]
struct ToolsSummary {
    total: usize,
    by_tier: TierCounts,
    permitted: Vec<String>,
    /// Permitted tools that the user must confirm on this host.
    requires_confirmation: Vec<String>,
}

#[derive(Serialize)]
struct CanIReport {
    allowed: bool,
    known_tool: bool,
    tool: String,
    host: String,
    tier: Option<RiskTier>,
    requires_preview: bool,
    requires_confirmation: bool,
    /// The matched profile that requires confirmation, when one does.
    confirmation_source: Option<String>,
    reason: String,
    resolved_ssh_hostname: Option<String>,
    resolution_failed: bool,
    matched: Vec<PolicyMatch>,
}

struct ToolDecision {
    allowed: bool,
    tier: Option<RiskTier>,
    requires_preview: bool,
    reason: String,
}

pub(crate) fn run(config: &Config, args: AuthArgs) -> ExitCode {
    match args.command {
        AuthCommand::Explain { host, json } => run_explain(config, &host, json),
        AuthCommand::CanI { tool, host, json } => run_can_i(config, &tool, &host, json),
    }
}

fn warm_host_policy_cli(config: &Config, host: &str) {
    if !config.needs_ssh_hostname_resolution(host) {
        return;
    }
    match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime.block_on(config.warm_host_policy_cache(host)),
        Err(_) => config.mark_ssh_hostname_unresolved(host),
    }
}

fn run_explain(config: &Config, host: &str, json: bool) -> ExitCode {
    warm_host_policy_cli(config, host);
    let report = build_explain(config, host);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(_) => return ExitCode::from(2),
        }
    } else {
        print_explain_text(&report);
    }
    if report.allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_can_i(config: &Config, tool: &str, host: &str, json: bool) -> ExitCode {
    warm_host_policy_cli(config, host);
    let report = build_can_i(config, tool, host);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(_) => return ExitCode::from(2),
        }
    } else if report.allowed {
        println!(
            "{}",
            format_can_i_allowed(
                report.requires_preview,
                &report.reason,
                report.confirmation_source.as_deref(),
            )
        );
    } else {
        println!("no   ({})", report.reason);
    }
    if report.allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn build_explain(config: &Config, host: &str) -> ExplainReport {
    let configured = config.target_ssh_host(host).is_some();
    let target_source_file = config.target_source_file(host).map(str::to_owned);
    let ssh_host = config.target_ssh_host(host).map(str::to_owned);
    let effective = config.evaluate_host_policy(host);

    let (host_ok, host_reason) = check_host_reachable(config, host, &effective);

    let effective_caps = config.global_capabilities().intersect(if effective.active {
        effective.capabilities
    } else {
        Capabilities::all()
    });

    let target_tier = config.target_max_tier(host);
    let (max_tier, max_tier_source) = match (target_tier, effective.active) {
        (Some(t), true) if t < effective.max_tier => {
            (t, Some(format!("target \"{host}\" max_tier")))
        }
        (Some(t), false) => (t, Some(format!("target \"{host}\" max_tier"))),
        (_, true) => (effective.max_tier, effective.max_tier_source.clone()),
        (None, false) => (RiskTier::Exec, Some("unconstrained".to_owned())),
    };

    let require_preview = config.requires_preview(host);
    let require_preview_source = if require_preview {
        effective
            .require_preview_source
            .clone()
            .or_else(|| Some("config/target require_preview".to_owned()))
    } else {
        None
    };

    let sudo_mode = config.sudo_mode(host);

    let mut permitted = Vec::new();
    let mut requires_confirmation = Vec::new();
    let mut counts = TierCounts {
        observe: 0,
        inspect: 0,
        preview: 0,
        change: 0,
        exec: 0,
    };

    if host_ok {
        // A global control tool, so it is not in `permitted`, but the user
        // still confirms it whatever the profiles say.
        if config.tool_enabled(ToolId::ClearTargetQuarantine) {
            requires_confirmation.push(ToolId::ClearTargetQuarantine.wire_name().to_owned());
        }
        for tool_id in ToolId::ALL {
            if matches!(
                tool_id,
                ToolId::Targets | ToolId::ReadOutput | ToolId::ClearTargetQuarantine
            ) {
                continue;
            }
            let decision = decide_builtin(config, tool_id, host, &effective);
            if decision.allowed {
                permitted.push(tool_id.wire_name().to_owned());
                if let Some(tier) = decision.tier {
                    bump_tier(&mut counts, tier);
                    if effective.requires_confirmation(tier, false) {
                        requires_confirmation.push(tool_id.wire_name().to_owned());
                    }
                }
            }
        }
        for (id, binding) in config.bindings().entries() {
            if !config.binding_enabled(id) || binding.is_controller() {
                continue;
            }
            let decision = decide_binding(config, binding, host, &effective);
            if decision.allowed {
                permitted.push(binding.name.clone());
                if let Some(tier) = decision.tier {
                    bump_tier(&mut counts, tier);
                    if effective.requires_confirmation(tier, binding_is_probe(binding)) {
                        requires_confirmation.push(binding.name.clone());
                    }
                }
            }
        }
    }
    permitted.sort();
    requires_confirmation.sort();

    ExplainReport {
        host: host.to_owned(),
        mode: if config.has_configured_targets() {
            "configured"
        } else {
            "open"
        },
        yolo: config.is_yolo(),
        configured,
        open_destinations: config.open_destinations(),
        target_source_file,
        ssh_host,
        resolved_ssh_hostname: effective.resolved_ssh_hostname.clone(),
        is_ip_literal: effective.is_ip_literal,
        allowed: host_ok,
        reason: host_reason,
        matched: effective.matched,
        skipped_ip_groups: effective.skipped_ip_groups,
        excluded_groups: effective.excluded_groups,
        effective: EffectiveSummary {
            max_tier,
            max_tier_source,
            require_preview,
            require_preview_source,
            require_confirmation_above: effective.require_confirmation_above,
            require_confirmation_source: effective.require_confirmation_source.clone(),
            require_confirmation_for_probes: effective.require_confirmation_for_probes,
            require_confirmation_for_probes_source: effective
                .require_confirmation_for_probes_source
                .clone(),
            capabilities: effective_caps,
            sudo_mode,
        },
        tools: ToolsSummary {
            total: permitted.len(),
            by_tier: counts,
            permitted,
            requires_confirmation,
        },
    }
}

/// Returns a fail-closed `ToolError` when static policy (host reachability,
/// capabilities, tier, selection, sudo route, or static `require_preview`
/// eligibility) denies `tool_name` on `host`, matching `estus auth can-i`.
pub(crate) fn static_policy_denial(
    config: &Config,
    tool_name: &str,
    host: &str,
    effective: &EffectivePolicy,
) -> Option<crate::reply::ToolError> {
    use crate::reply::{ErrorCode, ToolError};
    let (host_ok, _) = check_host_reachable(config, host, effective);
    if !host_ok {
        let (code, message) = if config.allows_dynamic_hosts() && destination(host, "host").is_err()
        {
            (
                ErrorCode::InvalidArgument,
                "Host must be a safe nonempty SSH destination",
            )
        } else {
            (ErrorCode::PolicyDenied, "Operation is not authorized")
        };
        return Some(ToolError::new(code, message, false));
    }
    let decision =
        if let Some(tool_id) = ToolId::ALL.into_iter().find(|t| t.wire_name() == tool_name) {
            decide_builtin(config, tool_id, host, effective)
        } else if let Some((id, binding)) = config
            .bindings()
            .entries()
            .find(|(_, b)| b.name == tool_name)
        {
            if !config.binding_enabled(id) {
                return Some(ToolError::new(
                    ErrorCode::PolicyDenied,
                    "Operation is not authorized",
                    false,
                ));
            }
            decide_binding(config, binding, host, effective)
        } else {
            return Some(ToolError::new(
                ErrorCode::PolicyDenied,
                "Operation is not authorized",
                false,
            ));
        };
    if decision.allowed {
        None
    } else if decision.requires_preview {
        Some(ToolError::new(
            ErrorCode::PreviewRequired,
            "Operation has no qualified preview path under require_preview policy",
            false,
        ))
    } else {
        Some(ToolError::new(
            ErrorCode::PolicyDenied,
            "Operation is not authorized",
            false,
        ))
    }
}

fn build_can_i(config: &Config, tool_name: &str, host: &str) -> CanIReport {
    let known_tool = is_known_tool(config, tool_name);
    let effective = config.evaluate_host_policy(host);
    let (host_ok, host_reason) = check_host_reachable(config, host, &effective);
    if !host_ok {
        return CanIReport {
            allowed: false,
            known_tool,
            tool: tool_name.to_owned(),
            host: host.to_owned(),
            tier: lookup_tier(config, tool_name),
            requires_preview: false,
            requires_confirmation: false,
            confirmation_source: None,
            reason: host_reason.unwrap_or_else(|| "host is not authorized".to_owned()),
            resolved_ssh_hostname: effective.resolved_ssh_hostname,
            resolution_failed: effective.ssh_resolution_failed,
            matched: effective.matched,
        };
    }

    let decision =
        if let Some(tool_id) = ToolId::ALL.into_iter().find(|t| t.wire_name() == tool_name) {
            decide_builtin(config, tool_id, host, &effective)
        } else if let Some((id, binding)) = config
            .bindings()
            .entries()
            .find(|(_, b)| b.name == tool_name)
        {
            if !config.binding_enabled(id) {
                ToolDecision {
                    allowed: false,
                    tier: Some(risk_tier_for_binding(binding)),
                    requires_preview: false,
                    reason: "tool is not published under the current configuration".to_owned(),
                }
            } else {
                decide_binding(config, binding, host, &effective)
            }
        } else if known_tool {
            ToolDecision {
                allowed: false,
                tier: lookup_tier(config, tool_name),
                requires_preview: false,
                reason: "tool is not published under the current configuration".to_owned(),
            }
        } else {
            ToolDecision {
                allowed: false,
                tier: None,
                requires_preview: false,
                reason: "unknown or unpublished tool".to_owned(),
            }
        };
    let builtin = ToolId::ALL.into_iter().find(|t| t.wire_name() == tool_name);
    let probe = config
        .bindings()
        .entries()
        .find(|(_, b)| b.name == tool_name)
        .is_some_and(|(_, binding)| binding_is_probe(binding));
    let confirmation_source = decision
        .tier
        .filter(|_| decision.allowed)
        .and_then(|tier| confirmation_source(&effective, builtin, tier, probe))
        .map(str::to_owned);
    CanIReport {
        allowed: decision.allowed,
        known_tool,
        tool: tool_name.to_owned(),
        host: host.to_owned(),
        tier: decision.tier,
        requires_preview: decision.requires_preview,
        requires_confirmation: confirmation_source.is_some(),
        confirmation_source,
        reason: decision.reason,
        resolved_ssh_hostname: effective.resolved_ssh_hostname,
        matched: effective.matched,
        resolution_failed: effective.ssh_resolution_failed,
    }
}

fn check_host_reachable(
    config: &Config,
    host: &str,
    effective: &EffectivePolicy,
) -> (bool, Option<String>) {
    if config.target_ssh_host(host).is_none() {
        if !config.allows_dynamic_hosts() {
            return (
                false,
                Some(format!(
                    "host \"{host}\" is not a configured logical target under [targets]"
                )),
            );
        }
        if destination(host, "host").is_err() {
            return (
                false,
                Some("host must be a safe non-empty SSH destination".to_owned()),
            );
        }
    }
    if effective.active && !effective.allowed {
        let detail = effective
            .denied_source
            .clone()
            .unwrap_or_else(|| "denied by policy".to_owned());
        return (false, Some(format!("host denied by {detail}")));
    }
    (true, None)
}

fn decide_builtin(
    config: &Config,
    tool: ToolId,
    host: &str,
    effective: &EffectivePolicy,
) -> ToolDecision {
    let tier = risk_tier_for_builtin(tool);
    if matches!(
        tool,
        ToolId::Targets | ToolId::ReadOutput | ToolId::ClearTargetQuarantine
    ) {
        return ToolDecision {
            allowed: config.tool_enabled(tool),
            tier: Some(tier),
            requires_preview: false,
            reason: "global control tool".to_owned(),
        };
    }

    if !config.global_capabilities().permits(tool) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "disabled by global [capabilities] (requires {})",
                required_cap_name(tool)
            ),
        };
    }
    if !config.global_builtins().contains(tool.wire_name()) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: "excluded by global [selection]".to_owned(),
        };
    }
    if effective.active && !effective.capabilities.permits(tool) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "capability \"{}\" disabled by matched profile(s){}",
                required_cap_name(tool),
                format_match_hint(effective)
            ),
        };
    }
    if effective.active && tier > effective.max_tier {
        let src = effective
            .max_tier_source
            .as_deref()
            .unwrap_or("matched profile");
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "tier \"{}\" exceeds max_tier \"{}\" from {src}{}",
                tier.as_str(),
                effective.max_tier.as_str(),
                format_ssh_hint(effective)
            ),
        };
    }
    if let Some(target_tier) = config.target_max_tier(host)
        && tier > target_tier
    {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "tier \"{}\" exceeds target max_tier \"{}\"",
                tier.as_str(),
                target_tier.as_str()
            ),
        };
    }
    if !config.target_permits_tool_name(host, tool.wire_name()) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: "excluded by target [targets.*.selection]".to_owned(),
        };
    }
    if effective
        .selection
        .as_ref()
        .is_some_and(|allowed| !allowed.contains(tool.wire_name()))
    {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "excluded by profile selection{}",
                format_match_hint(effective)
            ),
        };
    }
    if tool == ToolId::Sudo
        && !config.target_sudo_permits_programs(host)
        && !effective.permits_open_sudo()
    {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "sudo is disabled for host \"{host}\"{}",
                format_match_hint(effective)
            ),
        };
    }
    if matches!(tier, RiskTier::Change | RiskTier::Exec) && config.requires_preview(host) {
        let src = effective
            .require_preview_source
            .as_deref()
            .unwrap_or("require_preview policy");
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: true,
            reason: format!(
                "builtin {} tool has no qualified preview path under require_preview = true ({src})",
                tier.as_str()
            ),
        };
    }
    ToolDecision {
        allowed: true,
        tier: Some(tier),
        requires_preview: false,
        reason: "authorized".to_owned(),
    }
}

fn decide_binding(
    config: &Config,
    binding: &CompiledBinding,
    host: &str,
    effective: &EffectivePolicy,
) -> ToolDecision {
    let tier = risk_tier_for_binding(binding);
    let native_sudo = binding.sudo().is_some();
    let named_authority = matches!(
        binding.automation_authority(),
        Some(AutomationAuthority::Named(_))
    );
    let needs_sudo = native_sudo || named_authority;

    if !config.global_capabilities().named {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: "disabled by global capabilities.named = false".to_owned(),
        };
    }
    if effective.active && !effective.capabilities.named {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "capabilities.named disabled by matched profile(s){}",
                format_match_hint(effective)
            ),
        };
    }
    // A native sudo route is gated by the target's sudo policy and the active
    // profile, not by the global capability (see `Config::resolve_binding`).
    // Only a named automation authority needs `capabilities.sudo`.
    if named_authority && !config.global_capabilities().sudo {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: "disabled by global capabilities.sudo = false".to_owned(),
        };
    }
    if needs_sudo && effective.active && !effective.capabilities.sudo {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "elevation (capabilities.sudo) disabled by matched profile(s){}",
                format_match_hint(effective)
            ),
        };
    }
    if effective.active && tier > effective.max_tier {
        let src = effective
            .max_tier_source
            .as_deref()
            .unwrap_or("matched profile");
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "tier \"{}\" exceeds max_tier \"{}\" from {src}{}",
                tier.as_str(),
                effective.max_tier.as_str(),
                format_ssh_hint(effective)
            ),
        };
    }
    if let Some(target_tier) = config.target_max_tier(host)
        && tier > target_tier
    {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "tier \"{}\" exceeds target max_tier \"{}\"",
                tier.as_str(),
                target_tier.as_str()
            ),
        };
    }
    if !binding.has_dynamic_targets() && !binding.permits_host(host) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!("tool targets list does not include \"{host}\""),
        };
    }
    if !binding.permits_groups(&effective.matched_groups) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "host matches none of the tool's groups ({})",
                binding.groups.join(", ")
            ),
        };
    }
    if !config.target_permits_tool_name(host, &binding.name) {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: "excluded by target [targets.*.selection]".to_owned(),
        };
    }
    if effective
        .selection
        .as_ref()
        .is_some_and(|allowed| !allowed.contains(&binding.name))
    {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "excluded by profile selection{}",
                format_match_hint(effective)
            ),
        };
    }
    if binding.has_dynamic_targets()
        && binding.automation_authority().is_none()
        && let Some((id, _)) = config
            .bindings()
            .entries()
            .find(|(_, candidate)| candidate.name == binding.name)
        && let Err(error) = config.resolve_binding(host, id)
        && error.code() != crate::reply::ErrorCode::PreviewRequired
    {
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: false,
            reason: format!(
                "no host, sudo route or profile authorizes this tool on \"{host}\"{}",
                format_match_hint(effective)
            ),
        };
    }

    if let Some(AutomationAuthority::Named(auth_name)) = binding.automation_authority() {
        let has_named = config.has_named_automation_authority(auth_name, host);
        let workstation_sudo = binding.has_dynamic_targets()
            && (config.target_permits_workstation_sudo(host) || effective.permits_open_sudo());
        if !has_named && !workstation_sudo {
            return ToolDecision {
                allowed: false,
                tier: Some(tier),
                requires_preview: false,
                reason: format!(
                    "requires elevated authority \"automation:{auth_name}\" or unrestricted root sudo on \"{host}\""
                ),
            };
        }
    }

    let preview_required =
        matches!(tier, RiskTier::Change | RiskTier::Exec) && config.requires_preview(host);
    if preview_required {
        if let Some(pairing) = binding.preview() {
            let reason = if matches!(pairing, crate::bindings::PreviewPairing::Declared { .. }) {
                "requires a matching preview before execution (require_preview = true); \
                 the pairing is declared by the operator, with no pre-state check"
            } else {
                "requires a matching preview before execution (require_preview = true)"
            };
            return ToolDecision {
                allowed: true,
                tier: Some(tier),
                requires_preview: true,
                reason: reason.to_owned(),
            };
        }
        let src = effective
            .require_preview_source
            .as_deref()
            .unwrap_or("require_preview policy");
        return ToolDecision {
            allowed: false,
            tier: Some(tier),
            requires_preview: true,
            reason: format!("no qualified preview pairing under require_preview = true ({src})"),
        };
    }

    ToolDecision {
        allowed: true,
        tier: Some(tier),
        requires_preview: false,
        reason: "authorized".to_owned(),
    }
}

fn is_known_tool(config: &Config, tool_name: &str) -> bool {
    ToolId::ALL.iter().any(|t| t.wire_name() == tool_name)
        || config
            .bindings()
            .entries()
            .any(|(_, b)| b.name == tool_name)
        || crate::catalog::embedded::has_tool(tool_name)
}

fn catalog_tier_by_prefix(tool_name: &str) -> Option<RiskTier> {
    if tool_name.starts_with("observe_") {
        Some(RiskTier::Observe)
    } else if tool_name.starts_with("inspect_") {
        Some(RiskTier::Inspect)
    } else if tool_name.starts_with("preview_") {
        Some(RiskTier::Preview)
    } else if tool_name.starts_with("change_") {
        Some(RiskTier::Change)
    } else if tool_name.starts_with("exec_") {
        Some(RiskTier::Exec)
    } else {
        None
    }
}

fn lookup_tier(config: &Config, tool_name: &str) -> Option<RiskTier> {
    if let Some(tool_id) = ToolId::ALL.into_iter().find(|t| t.wire_name() == tool_name) {
        return Some(risk_tier_for_builtin(tool_id));
    }
    if let Some((_, binding)) = config
        .bindings()
        .entries()
        .find(|(_, b)| b.name == tool_name)
    {
        return Some(risk_tier_for_binding(binding));
    }
    crate::catalog::embedded::has_tool(tool_name)
        .then(|| catalog_tier_by_prefix(tool_name))
        .flatten()
}

fn required_cap_name(tool: ToolId) -> &'static str {
    match tool {
        ToolId::ReadFile | ToolId::Stat | ToolId::ListDirectory => "file_read",
        ToolId::WriteFile
        | ToolId::Mkdir
        | ToolId::Rename
        | ToolId::RemoveFile
        | ToolId::RemoveDirectory
        | ToolId::ReplaceFile => "file_write",
        ToolId::Exec | ToolId::Run => "exec",
        ToolId::Sudo => "sudo",
        ToolId::Targets | ToolId::ReadOutput | ToolId::ClearTargetQuarantine => "global",
    }
}

fn sudo_mode_name(mode: SudoMode) -> &'static str {
    match mode {
        SudoMode::Disabled => "disabled",
        SudoMode::SameAccount => "same-account",
        SudoMode::SeparateIdentity => "separate-identity",
    }
}

fn format_caps(caps: Capabilities) -> String {
    let mut parts = Vec::new();
    if caps.named {
        parts.push("named");
    }
    if caps.file_read {
        parts.push("file_read");
    }
    if caps.file_write {
        parts.push("file_write");
    }
    if caps.exec {
        parts.push("exec");
    }
    if caps.sudo {
        parts.push("sudo");
    }
    if parts.is_empty() {
        "none".to_owned()
    } else {
        parts.join(", ")
    }
}

fn bump_tier(counts: &mut TierCounts, tier: RiskTier) {
    match tier {
        RiskTier::Observe => counts.observe += 1,
        RiskTier::Inspect => counts.inspect += 1,
        RiskTier::Preview => counts.preview += 1,
        RiskTier::Change => counts.change += 1,
        RiskTier::Exec => counts.exec += 1,
    }
}

fn format_ssh_hint(effective: &EffectivePolicy) -> String {
    match &effective.resolved_ssh_hostname {
        Some(resolved) => format!("; matched via ssh -G hostname \"{resolved}\""),
        None => String::new(),
    }
}

fn format_match_hint(effective: &EffectivePolicy) -> String {
    if effective.matched.is_empty() {
        return format_ssh_hint(effective);
    }
    let summary: Vec<String> = effective
        .matched
        .iter()
        .map(|m| format!("{} -> profile \"{}\"", m.source, m.profile))
        .collect();
    format!(" ({}){}", summary.join(", "), format_ssh_hint(effective))
}

fn print_explain_text(report: &ExplainReport) {
    let mut target_meta = vec![format!("{} mode", report.mode)];
    if report.yolo {
        target_meta.push("--yolo".to_owned());
    }
    if report.open_destinations {
        target_meta.push(format!(
            "open_destinations: true, configured target: {}",
            report.configured
        ));
    }
    if let Some(source) = &report.target_source_file {
        target_meta.push(format!("from {source}"));
    }
    if let Some(ssh_host) = &report.ssh_host
        && ssh_host != &report.host
    {
        target_meta.push(format!("ssh_host: {ssh_host}"));
    }
    if let Some(resolved) = &report.resolved_ssh_hostname {
        target_meta.push(format!("ssh -G hostname: {resolved}"));
    }
    if report.is_ip_literal {
        target_meta.push("IP literal".to_owned());
    }
    println!(
        "Target:          {} ({})",
        report.host,
        target_meta.join("; ")
    );
    if report.matched.is_empty() {
        println!("Matched groups:  (none)");
    } else {
        println!("Matched groups:");
        for entry in &report.matched {
            let src = match &entry.source_file {
                Some(file) => format!("{} ({file})", entry.source),
                None => entry.source.clone(),
            };
            let prof = match &entry.profile_source_file {
                Some(file) => format!("\"{}\" ({file})", entry.profile),
                None => format!("\"{}\"", entry.profile),
            };
            println!("  - {src} -> profile {prof} ({})", entry.reason);
        }
    }
    if !report.skipped_ip_groups.is_empty() {
        println!(
            "Skipped groups:  {} (raw IP literal rejected by allow_ip_literals = false)",
            report.skipped_ip_groups.join(", ")
        );
    }
    if !report.excluded_groups.is_empty() {
        println!(
            "Excluded groups: {} (match_hosts matched only names in exclude_hosts)",
            report.excluded_groups.join(", ")
        );
    }
    println!(
        "Effective policy (strictest-wins across {} match{}):",
        report.matched.len(),
        if report.matched.len() == 1 { "" } else { "es" }
    );
    if report.allowed {
        println!("  allowed:         yes");
    } else {
        println!(
            "  allowed:         no ({})",
            report.reason.as_deref().unwrap_or("denied")
        );
    }
    match &report.effective.max_tier_source {
        Some(src) => println!(
            "  max_tier:        {:<10} ({src})",
            report.effective.max_tier.as_str()
        ),
        None => println!("  max_tier:        {}", report.effective.max_tier.as_str()),
    }
    match &report.effective.require_preview_source {
        Some(src) => println!(
            "  require_preview: {:<10} ({src})",
            report.effective.require_preview
        ),
        None => println!("  require_preview: {}", report.effective.require_preview),
    }
    if let Some(threshold) = report.effective.require_confirmation_above {
        println!(
            "  confirmation:    above {:<4} ({})",
            threshold.as_str(),
            report
                .effective
                .require_confirmation_source
                .as_deref()
                .unwrap_or("profile policy")
        );
    }
    if report.effective.require_confirmation_for_probes {
        println!(
            "  confirm probes:  yes        ({})",
            report
                .effective
                .require_confirmation_for_probes_source
                .as_deref()
                .unwrap_or("profile policy")
        );
    }
    println!(
        "  capabilities:    {}",
        format_caps(report.effective.capabilities)
    );
    println!(
        "  sudo:            {}",
        sudo_mode_name(report.effective.sudo_mode)
    );
    println!(
        "  tools:           {} permitted (observe: {}, inspect: {}, preview: {}, change: {}, exec: {})",
        report.tools.total,
        report.tools.by_tier.observe,
        report.tools.by_tier.inspect,
        report.tools.by_tier.preview,
        report.tools.by_tier.change,
        report.tools.by_tier.exec,
    );
    if !report.tools.requires_confirmation.is_empty() {
        println!(
            "  must confirm:    {}",
            report.tools.requires_confirmation.join(", ")
        );
    }
}

fn format_can_i_allowed(
    requires_preview: bool,
    reason: &str,
    confirmation_source: Option<&str>,
) -> String {
    match (requires_preview, confirmation_source) {
        (false, None) => "yes".to_owned(),
        (true, None) => format!("yes  ({reason})"),
        (false, Some(source)) => format!("yes  (the user must confirm: {source})"),
        (true, Some(source)) => format!("yes  ({reason}; the user must confirm: {source})"),
    }
}

#[cfg(test)]
mod tests {
    use super::format_can_i_allowed;

    #[test]
    fn can_i_text_reports_both_preview_and_confirmation_when_both_apply() {
        assert_eq!(format_can_i_allowed(false, "ok", None), "yes");
        assert_eq!(
            format_can_i_allowed(true, "requires a matching preview", None),
            "yes  (requires a matching preview)"
        );
        assert_eq!(
            format_can_i_allowed(false, "ok", Some("group \"prod\"")),
            "yes  (the user must confirm: group \"prod\")"
        );
        assert_eq!(
            format_can_i_allowed(true, "requires a matching preview", Some("group \"prod\"")),
            "yes  (requires a matching preview; the user must confirm: group \"prod\")"
        );
    }
}

#[cfg(test)]
mod confirmation_tests {
    use super::*;

    #[test]
    fn quarantine_clear_needs_confirmation_without_any_profile() {
        let effective = EffectivePolicy::unconstrained();
        assert_eq!(
            confirmation_source(
                &effective,
                Some(ToolId::ClearTargetQuarantine),
                RiskTier::Change,
                false
            ),
            Some(QUARANTINE_CLEAR_CONFIRMATION)
        );
        assert_eq!(
            confirmation_source(&effective, Some(ToolId::Exec), RiskTier::Exec, false),
            None
        );
    }
}
