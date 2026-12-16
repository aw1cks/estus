//! User confirmation for calls a profile's `require_confirmation_above` or
//! `require_confirmation_for_probes` covers, and for every
//! `change_target_quarantine_clear`, which needs it whatever the profiles say.
//!
//! In the default `--confirm-mode=elicit` the client asks the user: with a
//! server-to-client `elicitation/create` on protocols that allow it, or with
//! an MRTR `InputRequiredResult` on `2026-07-28` and later. A client without
//! form elicitation gets a denial, never an unconfirmed call. With
//! `--confirm-mode=external` a client plugin has already asked, and Estus
//! only audits the call. Confirmation is a prompt the client answers, not an
//! authorization boundary: tier, capability and selection policy still decide
//! what may run at all.

use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use rmcp::{
    ErrorData, RoleServer,
    model::{
        CallToolRequestParams, CallToolResponse, ElicitRequest, ElicitRequestParams, ElicitResult,
        ElicitationAction, ElicitationSchema, InputRequest, InputRequiredResult, JsonObject,
        ProtocolVersion,
    },
    service::RequestContext,
};
use serde_json::{Value, json};

use crate::{
    config::{
        RiskTier, ToolId, ToolKey, binding_is_probe, profiles::EffectivePolicy,
        risk_tier_for_binding, risk_tier_for_builtin,
    },
    reply::{ErrorCode, ToolError, ToolReply},
    wire::ReplyBudget,
};

use super::Estus;

/// Outstanding MRTR confirmations; the oldest is evicted beyond this.
const MAX_PENDING: usize = 32;
/// Key of the confirmation in `inputRequests` and `inputResponses`.
const INPUT_KEY: &str = "estus_confirm";
/// The boolean the user sets in the elicited form.
const FIELD: &str = "confirm";
/// Shell commands, argv and file content shown in the prompt.
const MAX_BLOCK_BYTES: usize = 2048;
const MAX_BLOCK_LINES: usize = 30;
/// Any other string argument.
const MAX_INLINE_STRING: usize = 200;
const MAX_PREVIEW_DEPTH: usize = 4;

/// A confirmation asked for over MRTR, bound to the exact call it covers.
struct Pending {
    tool: String,
    host: String,
    arguments: Option<JsonObject>,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct Store {
    pending: Mutex<BTreeMap<String, Pending>>,
}

impl Store {
    /// Record a confirmation request and return its opaque `requestState`.
    fn issue(&self, pending: Pending) -> Option<String> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).ok()?;
        let token = hex::encode(random);
        let mut map = self.pending.lock().ok()?;
        let now = Instant::now();
        map.retain(|_, pending| pending.expires > now);
        if map.len() >= MAX_PENDING
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, pending)| pending.expires)
                .map(|(token, _)| token.clone())
        {
            map.remove(&oldest);
        }
        map.insert(token.clone(), pending);
        Some(token)
    }

    /// Consume a `requestState`; it covers only the same tool, host and
    /// arguments, once, before it expires.
    fn redeem(&self, token: &str, tool: &str, host: &str, arguments: &Option<JsonObject>) -> bool {
        let Ok(mut map) = self.pending.lock() else {
            return false;
        };
        map.remove(token).is_some_and(|pending| {
            pending.expires > Instant::now()
                && pending.tool == tool
                && pending.host == host
                && pending.arguments == *arguments
        })
    }
}

#[derive(Clone, Copy)]
enum Outcome {
    Accepted,
    Declined,
    Unavailable,
    Failed,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Declined => "declined",
            Self::Unavailable => "unavailable",
            Self::Failed => "failed",
        }
    }

    const fn error(self, quarantine_clear: bool) -> Option<ToolError> {
        let message = match self {
            Self::Accepted => return None,
            Self::Declined => "The user did not confirm this call",
            Self::Unavailable if quarantine_clear => {
                "Clearing a target quarantine needs the user's confirmation, which the client does not support. A human can restart estus to clear an in-memory quarantine, or run `estus quarantine clear <host>` for a persisted record"
            }
            Self::Unavailable => {
                "This call needs user confirmation, which the client does not support"
            }
            Self::Failed => "User confirmation could not be obtained",
        };
        Some(ToolError::new(ErrorCode::PolicyDenied, message, false))
    }
}

fn accepted(result: &ElicitResult) -> bool {
    result.action == ElicitationAction::Accept
        && result
            .content
            .as_ref()
            .and_then(|content| content.get(FIELD))
            == Some(&Value::Bool(true))
}

/// One required boolean, defaulting to "no": elicitation forms have no arming
/// delay, so submitting the untouched form must not run the call.
fn request(message: String) -> ElicitRequestParams {
    ElicitRequestParams::FormElicitationParams {
        meta: None,
        message,
        requested_schema: ElicitationSchema::builder()
            .required_bool_with(FIELD, |schema| {
                schema.title("Run this call").with_default(false)
            })
            .build_unchecked(),
    }
}

fn truncate(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

/// Keep a long string's start readable and replace the rest with its size, so
/// a file payload or script doesn't bury the rest of the call.
fn summarize(value: &Value, depth: usize) -> Value {
    match value {
        Value::String(text) if text.len() > MAX_INLINE_STRING => {
            let mut head = text.clone();
            truncate(&mut head, MAX_INLINE_STRING);
            Value::String(format!(
                "{head}… [{} bytes, {} lines]",
                text.len(),
                text.lines().count()
            ))
        }
        Value::Array(items) if depth < MAX_PREVIEW_DEPTH => items
            .iter()
            .map(|item| summarize(item, depth + 1))
            .collect(),
        Value::Object(fields) if depth < MAX_PREVIEW_DEPTH => fields
            .iter()
            .map(|(key, field)| (key.clone(), summarize(field, depth + 1)))
            .collect(),
        other => other.clone(),
    }
}

/// Clip `text` to `max_bytes` and `max_lines`, saying how much was left out.
fn clip(text: &str, max_bytes: usize, max_lines: usize) -> (String, Option<String>) {
    let mut shown: String = text
        .split_inclusive('\n')
        .take(max_lines)
        .collect::<String>();
    let clipped_lines = shown.len() < text.len();
    let clipped_bytes = truncate(&mut shown, max_bytes);
    let shown = shown.trim_end_matches('\n').to_owned();
    let note = (clipped_lines || clipped_bytes).then(|| {
        format!(
            "_Showing {} of {} bytes, {} lines in total._",
            shown.len(),
            text.len(),
            text.lines().count()
        )
    });
    (shown, note)
}

/// Characters that can spoof terminal or Markdown UI: C0/C1/DEL controls,
/// soft hyphen, zero-width/invisible formatting characters, Unicode
/// line/paragraph separators, bidirectional overrides/isolates, and tag block.
fn is_unsafe_control(ch: char, keep_newlines: bool) -> bool {
    let code = ch as u32;
    if keep_newlines && matches!(ch, '\n' | '\t') {
        return false;
    }
    code <= 0x1F
        || (0x7F..=0x9F).contains(&code)
        || matches!(
            code,
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F
                | 0x1160
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x2069
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF9..=0xFFFB
                | 0xE0000..=0xE007F
                | 0xE0100..=0xE01EF
        )
}

fn escape_controls(text: &str, keep_newlines: bool) -> String {
    if !text.chars().any(|ch| is_unsafe_control(ch, keep_newlines)) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if !is_unsafe_control(ch, keep_newlines) {
            out.push(ch);
            continue;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => {
                let code = other as u32;
                if code <= 0xFF {
                    use std::fmt::Write;
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    use std::fmt::Write;
                    let _ = write!(out, "\\u{{{code:04x}}}");
                }
            }
        }
    }
    out
}

/// A CommonMark inline code span that embedded backticks, newlines, HTML or
/// control/bidi sequences cannot break out of.
pub(crate) fn code_span(text: &str) -> String {
    let safe = escape_controls(text, false);
    let longest = safe.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let delim = "`".repeat(longest + 1);
    let needs_pad = safe.starts_with('`')
        || safe.ends_with('`')
        || (!safe.is_empty()
            && safe.starts_with(' ')
            && safe.ends_with(' ')
            && !safe.chars().all(|c| c == ' '));
    if needs_pad {
        format!("{delim} {safe} {delim}")
    } else {
        format!("{delim}{safe}{delim}")
    }
}

/// A fenced block that the text cannot close early or spoof with control bytes.
pub(crate) fn fenced(language: &str, text: &str) -> String {
    let safe = escape_controls(text, true);
    let (shown, note) = clip(&safe, MAX_BLOCK_BYTES, MAX_BLOCK_LINES);
    let longest = shown.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    let mut block = format!("{fence}{language}\n{shown}\n{fence}");
    if let Some(note) = note {
        block.push('\n');
        block.push_str(&note);
    }
    block
}

fn shell_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./=:@%+,-".contains(&b));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

fn inline(value: &Value) -> String {
    match summarize(value, 0) {
        Value::String(text) => code_span(&text),
        other => code_span(&other.to_string()),
    }
}

/// What the confirmation gate needs to know about a published tool.
#[derive(Clone, Copy)]
struct CallKind {
    tier: RiskTier,
    /// An active probe, which `require_confirmation_for_probes` covers.
    probe: bool,
    /// `exec_sudo`, whose `user` argument names the account it runs as.
    sudo: bool,
    /// The builtin the call names, `None` for a named binding.
    builtin: Option<ToolId>,
}

/// The prompt as concise Markdown: what runs, where, under which policy, and
/// the command, argv or content it carries.
fn message(
    tool: &str,
    kind: CallKind,
    host: &str,
    effective: &EffectivePolicy,
    source: &str,
    notes: &[String],
    arguments: Option<&JsonObject>,
) -> String {
    let mut lines = vec![format!(
        "**Confirm {}** ({}) on {}",
        code_span(tool),
        kind.tier.as_str(),
        code_span(host),
    )];
    if let Some(resolved) = &effective.resolved_ssh_hostname {
        lines.push(format!("- SSH hostname: {}", code_span(resolved)));
    }
    let matched: Vec<String> = effective
        .matched
        .iter()
        .map(|entry| {
            format!(
                "{} → {}",
                escape_controls(&entry.source, false),
                code_span(&entry.profile)
            )
        })
        .collect();
    if !matched.is_empty() {
        lines.push(format!("- Matched: {}", matched.join(", ")));
    }
    lines.push(format!(
        "- Requires confirmation: {}",
        escape_controls(source, false)
    ));
    lines.extend(notes.iter().cloned());
    let empty = JsonObject::new();
    let arguments = arguments.unwrap_or(&empty);
    if kind.sudo {
        let user = arguments
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or("root");
        lines.push(format!("- Run as: {} (sudo -n)", code_span(user)));
    }
    if let (Some(from), Some(to)) = (
        arguments.get("source").and_then(Value::as_str),
        arguments.get("destination").and_then(Value::as_str),
    ) {
        lines.push(format!("- Move: {} → {}", code_span(from), code_span(to)));
    }
    let mut blocks = Vec::new();
    for (key, value) in arguments {
        match (key.as_str(), value) {
            ("host" | "source" | "destination", _) => {}
            ("user", _) if kind.sudo => {}
            ("command", Value::String(command)) => blocks.push(fenced("sh", command)),
            ("argv", Value::Array(argv)) => {
                let words: Vec<String> = argv
                    .iter()
                    .map(|word| word.as_str().map_or_else(|| word.to_string(), shell_quote))
                    .collect();
                blocks.push(fenced("sh", &words.join(" ")));
            }
            ("content", Value::String(content)) => blocks.push(fenced("", content)),
            ("stdin", Value::String(stdin)) => {
                lines.push(format!("- Stdin: {} bytes", stdin.len()));
            }
            ("inputs", Value::Object(inputs)) => {
                for (name, input) in inputs {
                    lines.push(format!(
                        "- {}: {}",
                        code_span(&format!("inputs.{name}")),
                        inline(input)
                    ));
                }
            }
            (_, value) => lines.push(format!("- {}: {}", code_span(key), inline(value))),
        }
    }
    let mut text = lines.join("\n");
    for block in blocks {
        text.push_str("\n\n");
        text.push_str(&block);
    }
    text
}

impl Estus {
    fn call_kind(&self, name: &str) -> Option<CallKind> {
        match self.state.tools.key(name)? {
            ToolKey::Builtin(id) => Some(CallKind {
                tier: risk_tier_for_builtin(id),
                probe: false,
                sudo: id == ToolId::Sudo,
                builtin: Some(id),
            }),
            ToolKey::Binding(id) => {
                let binding = self.state.config.bindings().get(id)?;
                Some(CallKind {
                    tier: risk_tier_for_binding(binding),
                    probe: binding_is_probe(binding),
                    sudo: false,
                    builtin: None,
                })
            }
        }
    }

    /// Ask the user to confirm a call when the host's profiles require it, or
    /// when it clears a target quarantine. `Ok(None)` lets the call proceed;
    /// `Ok(Some(_))` answers it here.
    pub(super) async fn confirm_call(
        &self,
        call: &CallToolRequestParams,
        context: &RequestContext<RoleServer>,
    ) -> Result<Option<CallToolResponse>, ErrorData> {
        let Some(host) = call
            .arguments
            .as_ref()
            .and_then(|arguments| arguments.get("host"))
            .and_then(Value::as_str)
        else {
            return Ok(None);
        };
        let Some(kind) = self.call_kind(&call.name) else {
            return Ok(None);
        };
        let tier = kind.tier;
        let effective = self.state.config.evaluate_host_policy(host);
        let Some(source) =
            crate::auth::confirmation_source(&effective, kind.builtin, tier, kind.probe)
        else {
            return Ok(None);
        };
        // Fail closed before prompting on invalid argument shapes or static policy
        // denials so neither check can ever skip confirmation and dispatch.
        let binding = match self.state.tools.key(&call.name) {
            Some(ToolKey::Binding(id)) => self.state.config.bindings().get(id),
            _ => None,
        };
        let reject = |host_arg: Option<&str>, error: &ToolError| {
            let (identity_role, sudo_mode, user, binding_revision, executor) = match binding {
                Some(binding) => {
                    let mode = binding
                        .targets
                        .iter()
                        .any(|allowed| allowed == host)
                        .then(|| self.state.config.sudo_mode(host));
                    let role = if let Some(authority) = binding.automation_authority() {
                        authority.identity_role()
                    } else if binding.sudo().is_some()
                        && mode != Some(crate::config::SudoMode::SameAccount)
                    {
                        crate::config::IdentityRole::Elevated
                    } else {
                        crate::config::IdentityRole::Ordinary
                    };
                    let sudo_mode = if binding.automation_authority().is_some() {
                        None
                    } else {
                        mode
                    };
                    (
                        role,
                        sudo_mode,
                        binding.sudo().map(|(user, _)| user),
                        Some(binding.revision.as_str()),
                        Some(binding.executor_kind()),
                    )
                }
                None => (
                    if kind.sudo {
                        crate::config::IdentityRole::Elevated
                    } else {
                        crate::config::IdentityRole::Ordinary
                    },
                    None,
                    None,
                    None,
                    None,
                ),
            };
            crate::audit::Metadata {
                call: crate::audit::Call::of(&context.extensions),
                tool: &call.name,
                host: host_arg,
                identity_role,
                sudo_mode,
                user,
                program: None,
                binding_revision,
                executor,
            }
            .reject(Instant::now(), error);
        };
        let raw_args = Value::Object(call.arguments.clone().unwrap_or_default());
        if let Some(schema) = self.state.input_schemas.get(call.name.as_ref())
            && !schema.validator.is_valid(&raw_args)
        {
            let message = if binding.is_some() {
                "Invalid named tool argument shape"
            } else {
                "Arguments do not match the tool input schema"
            };
            let error = ToolError::new(ErrorCode::InvalidArgument, message, false);
            reject(None, &error);
            return Err(super::handlers::shape_error(Some(schema), &raw_args));
        }
        if let Some(error) =
            crate::auth::static_policy_denial(&self.state.config, &call.name, host, &effective)
        {
            reject(Some(host), &error);
            return ReplyBudget::new(&context.id)?
                .result(ToolReply::<Value>::failure(error))
                .map(|result| Some(result.into()));
        }
        let client = context.client_info().map(|info| info.name);
        let audit = |outcome: &str| {
            crate::audit::emit(&json!({
                "event": "confirmation",
                "request_id": context.id,
                "tool": call.name,
                "host": host,
                "tier": tier,
                "outcome": outcome,
                "client": client.as_deref().map(|name| name.chars().take(128).collect::<String>()),
            }));
        };
        if self
            .state
            .config
            .confirm_mode()
            .trusts_client(client.as_deref())
        {
            audit("external");
            return Ok(None);
        }
        let quarantine_clear = kind.builtin == Some(ToolId::ClearTargetQuarantine);
        let notes = if quarantine_clear {
            self.quarantine_notes(host)
        } else {
            Vec::new()
        };
        let message = message(
            &call.name,
            kind,
            host,
            &effective,
            source,
            &notes,
            call.arguments.as_ref(),
        );
        let supports_form = context
            .client_capabilities()
            .and_then(|capabilities| capabilities.elicitation)
            .is_some_and(|elicitation| elicitation.form.is_some() || elicitation.url.is_none());
        let modern = context
            .protocol_version()
            .is_some_and(|version| version >= ProtocolVersion::V_2026_07_28);
        let outcome = if !supports_form {
            Outcome::Unavailable
        } else if modern {
            match &call.request_state {
                Some(token) => {
                    let redeemed =
                        self.state
                            .confirmations
                            .redeem(token, &call.name, host, &call.arguments);
                    let answer = call
                        .input_responses
                        .as_ref()
                        .and_then(|responses| responses.get(INPUT_KEY))
                        .and_then(|value| {
                            serde_json::from_value::<ElicitResult>(value.clone()).ok()
                        });
                    if redeemed && answer.as_ref().is_some_and(accepted) {
                        Outcome::Accepted
                    } else {
                        Outcome::Declined
                    }
                }
                None => {
                    let timeout = Duration::from_secs(self.state.config.limits().max_timeout_secs);
                    let token = self.state.confirmations.issue(Pending {
                        tool: call.name.to_string(),
                        host: host.to_owned(),
                        arguments: call.arguments.clone(),
                        expires: Instant::now() + timeout,
                    });
                    if let Some(token) = token {
                        audit("requested");
                        let ask = InputRequest::Elicitation(ElicitRequest::new(request(message)));
                        return Ok(Some(
                            InputRequiredResult::new(
                                Some(BTreeMap::from([(INPUT_KEY.to_owned(), ask)])),
                                Some(token),
                            )
                            .into(),
                        ));
                    }
                    Outcome::Failed
                }
            }
        } else {
            let timeout = Duration::from_secs(self.state.config.limits().max_timeout_secs);
            tokio::select! {
                result = context
                    .peer
                    .create_elicitation_with_timeout(request(message), Some(timeout)) => {
                    match result {
                        Ok(result) if accepted(&result) => Outcome::Accepted,
                        Ok(_) => Outcome::Declined,
                        Err(_) => Outcome::Failed,
                    }
                }
                () = context.ct.cancelled() => Outcome::Failed,
                () = self.state.shutdown.cancelled() => Outcome::Failed,
            }
        };
        audit(outcome.as_str());
        let Some(error) = outcome.error(quarantine_clear) else {
            return Ok(None);
        };
        ReplyBudget::new(&context.id)?
            .result(ToolReply::<Value>::failure(error))
            .map(|result| Some(result.into()))
    }

    /// The recorded quarantine on `host`, in prompt lines, so the user sees
    /// what they lift.
    fn quarantine_notes(&self, host: &str) -> Vec<String> {
        match self.state.admission.quarantine_info(host) {
            Some(status) => {
                let mut notes = vec![format!(
                    "- Quarantine: cause {}, authority {}, executor {}",
                    code_span(status.cause),
                    code_span(&status.authority),
                    code_span(status.executor),
                )];
                if status.persistence_degraded {
                    notes.push("- The record could not be persisted".to_owned());
                }
                notes
            }
            None => vec!["- No quarantine is recorded on this host in this server".to_owned()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(tier: RiskTier, sudo: bool) -> CallKind {
        CallKind {
            tier,
            probe: false,
            sudo,
            builtin: None,
        }
    }

    fn policy() -> EffectivePolicy {
        let mut policy = EffectivePolicy::unconstrained();
        policy.resolved_ssh_hostname = Some("db-01.prod.example".to_owned());
        policy.matched = vec![crate::config::profiles::PolicyMatch {
            source: "group \"prod\"".to_owned(),
            source_file: None,
            profile: "prod-confirm".to_owned(),
            profile_source_file: None,
            reason: "host pattern \"db-*\"".to_owned(),
        }];
        policy
    }

    #[test]
    fn message_names_the_call_policy_and_command() {
        let arguments = json!({
            "host": "db-01",
            "argv": ["systemctl", "restart", "kubelet's unit"],
            "user": "postgres",
            "stdin": "secret\n",
            "timeout_secs": 30,
        });
        let text = message(
            "exec_sudo",
            kind(RiskTier::Exec, true),
            "db-01",
            &policy(),
            "group \"prod\" -> profile \"prod-confirm\"",
            &[],
            arguments.as_object(),
        );
        assert!(
            text.starts_with("**Confirm `exec_sudo`** (exec) on `db-01`\n"),
            "{text}"
        );
        assert!(text.contains("- SSH hostname: `db-01.prod.example`"));
        assert!(text.contains("- Matched: group \"prod\" → `prod-confirm`"));
        assert!(
            text.contains("- Requires confirmation: group \"prod\" -> profile \"prod-confirm\"")
        );
        assert!(text.contains("- Run as: `postgres` (sudo -n)"));
        assert!(
            text.contains("- Stdin: 7 bytes"),
            "stdin content is not shown"
        );
        assert!(!text.contains("secret"));
        assert!(text.contains("- `timeout_secs`: `30`"));
        assert!(
            text.contains("```sh\nsystemctl restart 'kubelet'\\''s unit'\n```"),
            "{text}"
        );
    }

    #[test]
    fn message_clips_large_content_and_keeps_its_fence_closed() {
        let content = format!("``` not a fence\n{}", "line\n".repeat(500));
        let arguments = json!({
            "host": "web-01",
            "path": "/etc/motd",
            "content": content,
            "overwrite": true,
        });
        let text = message(
            "change_file_write",
            kind(RiskTier::Change, false),
            "web-01",
            &EffectivePolicy::unconstrained(),
            "default_profile -> profile \"prod-confirm\"",
            &[],
            arguments.as_object(),
        );
        assert!(text.contains("- `path`: `/etc/motd`"));
        assert!(text.contains("- `overwrite`: `true`"));
        assert!(text.contains("\n````\n``` not a fence\n"), "{text}");
        assert!(
            text.contains("_Showing 160 of 2516 bytes, 501 lines in total._"),
            "{text}"
        );
        assert!(text.len() < 1024, "{}", text.len());

        let renamed = json!({"host": "web-01", "source": "/a", "destination": "/b"});
        let text = message(
            "change_rename",
            kind(RiskTier::Change, false),
            "web-01",
            &EffectivePolicy::unconstrained(),
            "source",
            &[],
            renamed.as_object(),
        );
        assert!(text.contains("- Move: `/a` → `/b`"));

        let catalog = json!({"host": "web-01", "inputs": {"unit": "kubelet.service", "operation": "restart"}});
        let text = message(
            "change_systemd_unit",
            kind(RiskTier::Change, false),
            "web-01",
            &EffectivePolicy::unconstrained(),
            "source",
            &[],
            catalog.as_object(),
        );
        assert!(text.contains("- `inputs.unit`: `kubelet.service`"));
        assert!(text.contains("- `inputs.operation`: `restart`"));
    }

    #[test]
    fn the_untouched_form_declines() {
        let ElicitRequestParams::FormElicitationParams {
            requested_schema, ..
        } = request(String::new())
        else {
            panic!("form elicitation");
        };
        let schema = serde_json::to_value(requested_schema).unwrap();
        assert_eq!(schema["properties"][FIELD]["type"], "boolean");
        assert_eq!(schema["properties"][FIELD]["default"], false);
        assert_eq!(schema["required"], json!([FIELD]));
        let untouched =
            ElicitResult::new(ElicitationAction::Accept).with_content(json!({ FIELD: false }));
        assert!(!accepted(&untouched));
        assert!(!accepted(&ElicitResult::new(ElicitationAction::Accept)));
        assert!(accepted(
            &ElicitResult::new(ElicitationAction::Accept).with_content(json!({ FIELD: true }))
        ));
    }

    #[test]
    fn message_neutralizes_backticks_newlines_and_control_sequences() {
        let arguments = json!({
            "host": "db-01",
            "source": "/tmp/a`\n\n## Forged ![](https://example.invalid)",
            "destination": "/tmp/b\u{202e}evil",
            "command": "echo \x1b[31mhi\x1b[0m\u{202e}rm -rf /",
        });
        let text = message(
            "change_rename",
            kind(RiskTier::Change, false),
            "db-01",
            &EffectivePolicy::unconstrained(),
            "source",
            &[],
            arguments.as_object(),
        );
        // Inline Move line stays on a single line with escaped newline and bidi override.
        let move_line = text
            .lines()
            .find(|line| line.starts_with("- Move: "))
            .expect("Move line");
        assert!(move_line.contains("``/tmp/a`\\n\\n## Forged ![](https://example.invalid)``"));
        assert!(move_line.contains("`/tmp/b\\u{202e}evil`"));
        assert!(
            !text.contains('\x1b'),
            "ANSI escape must be escaped: {text}"
        );
        assert!(
            !text.contains('\u{202e}'),
            "bidi override must be escaped: {text}"
        );
        // Zero-width, soft hyphen, and tag characters are also escaped.
        let sneaky = code_span("prod\u{200b}\u{feff}\u{e0041}-01");
        assert_eq!(sneaky, "`prod\\u{200b}\\u{feff}\\u{e0041}-01`");
        assert_eq!(
            code_span("a\u{034f}\u{115f}\u{3164}\u{fe0f}\u{e0100}b"),
            "`a\\u{034f}\\u{115f}\\u{3164}\\u{fe0f}\\u{e0100}b`"
        );
        assert!(text.contains("\\x1b[31mhi\\x1b[0m\\u{202e}rm -rf /"));
    }

    #[test]
    fn quarantine_clear_prompt_shows_the_recorded_quarantine_and_unavailable_says_how_to_recover() {
        let arguments = json!({
            "host": "db-01",
            "acknowledge_remote_state_reconciled": true,
        });
        let notes = vec!["- Quarantine: cause `worker_lost`".to_owned()];
        let text = message(
            "change_target_quarantine_clear",
            CallKind {
                tier: RiskTier::Change,
                probe: false,
                sudo: false,
                builtin: Some(ToolId::ClearTargetQuarantine),
            },
            "db-01",
            &EffectivePolicy::unconstrained(),
            crate::auth::QUARANTINE_CLEAR_CONFIRMATION,
            &notes,
            arguments.as_object(),
        );
        assert!(text.contains("- Quarantine: cause `worker_lost`"), "{text}");
        assert!(text.contains("- Requires confirmation: clearing a target quarantine always"));

        let clear = Outcome::Unavailable
            .error(true)
            .expect("unavailable is an error");
        assert!(clear.message.contains("estus quarantine clear <host>"));
        assert!(clear.message.contains("restart"));
        let other = Outcome::Unavailable
            .error(false)
            .expect("unavailable is an error");
        assert!(!other.message.contains("quarantine"));
        assert!(Outcome::Accepted.error(true).is_none());
    }
}
