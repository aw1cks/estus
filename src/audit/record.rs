use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rmcp::model::RequestId;
use serde::Serialize;

use super::{Call, emit, emit_in_span, emit_in_span_with_arguments};
#[cfg(unix)]
use crate::reply::ControllerReply;
use crate::{
    config::{IdentityRole, SudoMode},
    reply::{ControllerError, ErrorCode, GroupCleanup, ToolError},
};

#[cfg(unix)]
#[derive(Serialize)]
struct QuarantineRecord {
    event: &'static str,
    timestamp_ms: u64,
    phase: &'static str,
    child_reap: usize,
    workspace_remove: usize,
    quarantined: usize,
    capacity: usize,
}

#[cfg(unix)]
pub(crate) fn cleanup_quarantine(
    phase: &'static str,
    child_reap: usize,
    workspace_remove: usize,
    capacity: usize,
) {
    emit(&QuarantineRecord {
        event: "cleanup_quarantine",
        timestamp_ms: millis(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        ),
        phase,
        child_reap,
        workspace_remove,
        quarantined: child_reap + workspace_remove,
        capacity,
    });
}

#[derive(Serialize)]
struct TargetQuarantineRecord<'a> {
    event: &'static str,
    timestamp_ms: u64,
    phase: &'static str,
    target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    authority: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executor: Option<&'static str>,
    cause: &'static str,
}

pub(crate) fn target_quarantine(
    phase: &'static str,
    target: &str,
    authority: Option<&str>,
    executor: Option<&'static str>,
    cause: &'static str,
) {
    emit(&TargetQuarantineRecord {
        event: "target_quarantine",
        timestamp_ms: millis(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        ),
        phase,
        target,
        authority,
        executor,
        cause,
    });
}

#[derive(Clone, Copy)]
pub(crate) struct Metadata<'a> {
    pub(crate) call: &'a Call,
    pub(crate) tool: &'a str,
    pub(crate) host: Option<&'a str>,
    pub(crate) identity_role: IdentityRole,
    pub(crate) sudo_mode: Option<SudoMode>,
    pub(crate) user: Option<&'a str>,
    pub(crate) program: Option<&'a str>,
    pub(crate) binding_revision: Option<&'a str>,
    pub(crate) executor: Option<&'static str>,
}

#[derive(Serialize)]
struct Record<'a> {
    event: &'static str,
    timestamp_ms: u64,
    request_id: &'a RequestId,
    tool: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    identity_role: IdentityRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    sudo_mode: Option<SudoMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    program: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_revision: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executor: Option<&'static str>,
    /// How a consumed preview was established: `qualified` (the catalog's
    /// pre-state was checked) or `declared` (an operator-declared dry run with
    /// no pre-state check). Only on a start record, and only when one was consumed.
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_state_unknown: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owned_group_cleanup: Option<GroupCleanup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<crate::reply::AutomationStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    complete: Option<bool>,
}

impl<'a> Metadata<'a> {
    fn emit(
        self,
        event: &'static str,
        duration_ms: Option<u64>,
        exit_code: Option<i32>,
        error: Option<&ToolError>,
    ) {
        self.emit_with_preview(event, duration_ms, exit_code, error, None);
    }

    fn emit_with_preview(
        self,
        event: &'static str,
        duration_ms: Option<u64>,
        exit_code: Option<i32>,
        error: Option<&ToolError>,
        preview: Option<&'static str>,
    ) {
        let controller = matches!(self.identity_role, IdentityRole::Controller);
        // Only the records that say what was asked carry argument data.
        let arguments = matches!(event, "start" | "reject")
            .then(|| self.call.arguments())
            .flatten();
        emit_in_span_with_arguments(
            self.call.span(),
            &{
                let mut record = self.record(
                    event,
                    duration_ms,
                    exit_code,
                    error.map(|error| ErrorCode::as_str(error.code())),
                    duration_ms.map(|_| error.is_some_and(|error| error.remote_state_unknown)),
                    None,
                );
                record.preview = preview;
                // A fixed reason code only: never ssh's own text, which names hosts.
                // Controller records carry no target detail.
                if !controller {
                    record.connect_reason = error
                        .and_then(|error| error.connect_reason)
                        .map(crate::reply::SshConnectReason::as_str);
                }
                record
            },
            arguments,
        );
    }

    fn record(
        self,
        event: &'static str,
        duration_ms: Option<u64>,
        exit_code: Option<i32>,
        error_code: Option<&'static str>,
        remote_state_unknown: Option<bool>,
        owned_group_cleanup: Option<GroupCleanup>,
    ) -> Record<'a> {
        let controller = matches!(self.identity_role, IdentityRole::Controller);
        // Even validated/configured identifiers belong only to execution
        // records. No rejection path may disclose caller sudo user/program.
        let execution_identity = !controller && event != "reject";
        let host = if controller { None } else { self.host };
        if let Some(host) = host {
            self.call.span().record("host", host);
        }
        Record {
            event,
            timestamp_ms: millis(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default(),
            ),
            request_id: self.call.request_id(),
            tool: self.tool,
            host,
            identity_role: self.identity_role,
            sudo_mode: if controller { None } else { self.sudo_mode },
            user: if execution_identity { self.user } else { None },
            program: if execution_identity {
                self.program
            } else {
                None
            },
            binding_revision: self.binding_revision,
            executor: self.executor,
            preview: None,
            status: None,
            complete: None,
            duration_ms,
            exit_code,
            error_code,
            connect_reason: None,
            remote_state_unknown: if controller {
                None
            } else {
                remote_state_unknown
            },
            owned_group_cleanup: if controller {
                owned_group_cleanup
            } else {
                None
            },
        }
    }

    pub(crate) fn reject_controller(self, started: Instant, error: &ControllerError) {
        emit_in_span_with_arguments(
            self.call.span(),
            &self.record(
                "reject",
                Some(millis(started.elapsed())),
                None,
                Some(error.code()),
                None,
                None,
            ),
            self.call.arguments(),
        );
    }

    pub(crate) fn reject(self, started: Instant, error: &ToolError) {
        self.emit("reject", Some(millis(started.elapsed())), None, Some(error));
    }
}

pub(crate) struct Audit<'a> {
    metadata: Metadata<'a>,
    started: Instant,
    finished: bool,
}

impl<'a> Audit<'a> {
    pub(crate) fn start(metadata: Metadata<'a>, started: Instant) -> Self {
        Self::start_with_preview(metadata, started, None)
    }

    /// Starts the audit of a change that consumed a preview, recording how the
    /// preview was established (`qualified` or `declared`).
    pub(crate) fn start_with_preview(
        metadata: Metadata<'a>,
        started: Instant,
        preview: Option<&'static str>,
    ) -> Self {
        metadata.emit_with_preview("start", None, None, None, preview);
        Self {
            metadata,
            started,
            finished: false,
        }
    }

    pub(crate) fn finish(mut self, exit_code: Option<i32>, error: Option<&ToolError>) {
        self.metadata.emit(
            "finish",
            Some(millis(self.started.elapsed())),
            exit_code,
            error,
        );
        self.finished = true;
    }

    #[cfg(unix)]
    pub(crate) fn finish_controller(mut self, reply: &ControllerReply) {
        emit_in_span(
            self.metadata.call.span(),
            &self.metadata.record(
                "finish",
                Some(millis(self.started.elapsed())),
                reply.data().and_then(|data| data.exit_code),
                reply.error().map(ControllerError::code),
                None,
                reply.data().map(|data| data.owned_group_cleanup),
            ),
        );
        self.finished = true;
    }

    pub(crate) fn finish_automation(
        mut self,
        reply: &crate::reply::ToolReply<crate::reply::AutomationData>,
    ) {
        let mut record = self.metadata.record(
            "finish",
            Some(millis(self.started.elapsed())),
            reply.data().and_then(|data| data.runner_rc),
            reply.error().map(|error| ErrorCode::as_str(error.code())),
            Some(
                reply
                    .error()
                    .is_some_and(|error| error.remote_state_unknown),
            ),
            reply.data().map(|data| data.owned_group_cleanup),
        );
        record.status = reply.data().map(|data| data.status);
        record.complete = reply.data().map(|data| data.complete);
        emit_in_span(self.metadata.call.span(), &record);
        self.finished = true;
    }
}

impl Drop for Audit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.metadata.emit(
                "finish",
                Some(millis(self.started.elapsed())),
                None,
                Some(&ToolError::new(
                    ErrorCode::Cancelled,
                    "Request cleanup interrupted",
                    true,
                )),
            );
        }
    }
}

fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_records_exclude_remote_and_private_identity_even_on_drop_path() {
        let id = RequestId::Number(7);
        let call = Call::begin(&id, "observe_controller", None);
        let metadata = Metadata {
            call: &call,
            tool: "observe_controller",
            host: Some("private-host"),
            identity_role: IdentityRole::Controller,
            sudo_mode: None,
            user: Some("private-user"),
            program: Some("/private/interpreter"),
            binding_revision: Some("1"),
            executor: Some("controller_script"),
        };
        for (event, remote, cleanup) in [
            ("start", None, None),
            ("reject", Some(false), None),
            ("finish", Some(true), Some(GroupCleanup::Incomplete)),
        ] {
            // Drop/panic passes native uncertainty to this constructor too.
            let record = metadata.record(event, Some(1), None, Some("cancelled"), remote, cleanup);
            let value = serde_json::to_value(record).unwrap();
            for forbidden in [
                "host",
                "sudo_mode",
                "user",
                "program",
                "remote_state_unknown",
            ] {
                assert!(value.get(forbidden).is_none(), "{event}: {forbidden}");
            }
            assert_eq!(value["identity_role"], "controller");
            assert_eq!(value["tool"], "observe_controller");
            if cleanup.is_some() {
                assert_eq!(value["owned_group_cleanup"], "incomplete");
            } else {
                assert!(value.get("owned_group_cleanup").is_none());
            }
        }
    }
}
