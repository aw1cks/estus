//! User confirmation for calls a profile's `require_confirmation_above` or
//! `require_confirmation_for_probes` covers.
//!
//! The client asks the user: with a server-to-client `elicitation/create` on
//! protocols that allow it, or with an MRTR `InputRequiredResult` on
//! `2026-07-28` and later. A client without form elicitation gets a denial,
//! never an unconfirmed call. Confirmation is a prompt the client answers, not
//! an authorization boundary: tier, capability and selection policy still
//! decide what may run at all.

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
    config::{RiskTier, ToolKey, binding_is_probe, risk_tier_for_binding, risk_tier_for_builtin},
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
const MAX_ARGUMENT_PREVIEW: usize = 1024;
/// Longer strings (file content, scripts) show this many bytes and their size.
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
        let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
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

    const fn error(self) -> Option<ToolError> {
        let message = match self {
            Self::Accepted => return None,
            Self::Declined => "The user did not confirm this call",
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

fn preview(arguments: Option<&JsonObject>) -> String {
    let Some(arguments) = arguments else {
        return String::new();
    };
    let mut text = arguments
        .iter()
        .filter(|(key, _)| key.as_str() != "host")
        .map(|(key, value)| format!("{key}: {}", summarize(value, 0)))
        .collect::<Vec<_>>()
        .join("\n");
    let total = text.len();
    if truncate(&mut text, MAX_ARGUMENT_PREVIEW) {
        text.push_str(&format!("… [{total} bytes]"));
    }
    text
}

const fn tier_name(tier: RiskTier) -> &'static str {
    match tier {
        RiskTier::Observe => "observe",
        RiskTier::Inspect => "inspect",
        RiskTier::Preview => "preview",
        RiskTier::Change => "change",
        RiskTier::Exec => "exec",
    }
}

impl Estus {
    /// The tier of a published tool and whether it is an active probe.
    fn call_tier(&self, name: &str) -> Option<(RiskTier, bool)> {
        match self.state.tools.key(name)? {
            ToolKey::Builtin(id) => Some((risk_tier_for_builtin(id), false)),
            ToolKey::Binding(id) => {
                let binding = self.state.config.bindings().get(id)?;
                Some((risk_tier_for_binding(binding), binding_is_probe(binding)))
            }
        }
    }

    /// Ask the user to confirm a call when the host's profiles require it.
    /// `Ok(None)` lets the call proceed; `Ok(Some(_))` answers it here.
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
        let Some((tier, probe)) = self.call_tier(&call.name) else {
            return Ok(None);
        };
        let effective = self.state.config.evaluate_host_policy(host);
        // A call policy denies anyway is refused by its handler, unprompted.
        if !effective.permits_tier(tier) {
            return Ok(None);
        }
        let Some(source) = effective.confirmation_source(tier, probe) else {
            return Ok(None);
        };
        let message = format!(
            "Run {} on {host}? ({} tier; {} confirms above {})\n{}",
            call.name,
            tier_name(tier),
            source,
            effective
                .require_confirmation_above
                .map_or("exec", tier_name),
            preview(call.arguments.as_ref()),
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
            match (&call.request_state, &call.input_responses) {
                (Some(token), Some(responses)) => {
                    let redeemed =
                        self.state
                            .confirmations
                            .redeem(token, &call.name, host, &call.arguments);
                    let answer = responses.get(INPUT_KEY).and_then(|value| {
                        serde_json::from_value::<ElicitResult>(value.clone()).ok()
                    });
                    if redeemed && answer.as_ref().is_some_and(accepted) {
                        Outcome::Accepted
                    } else {
                        Outcome::Declined
                    }
                }
                _ => {
                    let timeout = Duration::from_secs(self.state.config.limits().max_timeout_secs);
                    let token = self.state.confirmations.issue(Pending {
                        tool: call.name.to_string(),
                        host: host.to_owned(),
                        arguments: call.arguments.clone(),
                        expires: Instant::now() + timeout,
                    });
                    if let Some(token) = token {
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
        crate::audit::emit(&json!({
            "event": "confirmation",
            "request_id": context.id,
            "tool": call.name,
            "host": host,
            "tier": tier,
            "outcome": outcome.as_str(),
        }));
        let Some(error) = outcome.error() else {
            return Ok(None);
        };
        ReplyBudget::new(&context.id)?
            .result(ToolReply::<Value>::failure(error))
            .map(|result| Some(result.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_keeps_short_arguments_and_sizes_long_payloads() {
        let arguments = json!({
            "host": "db-01",
            "command": "systemctl restart kubelet",
            "path": "/etc/hosts",
            "content": format!("{}\n", "x".repeat(99)).repeat(30),
        });
        let text = preview(arguments.as_object());
        assert!(!text.contains("db-01"), "host is already in the prompt");
        assert!(text.contains("command: \"systemctl restart kubelet\""));
        assert!(text.contains("path: \"/etc/hosts\""));
        assert!(text.contains("… [3000 bytes, 30 lines]"), "{text}");
        assert!(text.len() < 400, "{text}");

        let many = json!({ "argv": vec!["y".repeat(150); 40] });
        let text = preview(many.as_object());
        assert!(text.len() <= MAX_ARGUMENT_PREVIEW + 32, "{}", text.len());
        assert!(text.ends_with(" bytes]"), "{text}");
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
}
