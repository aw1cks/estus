use std::{sync::Arc, time::Instant};

use rmcp::{ErrorData, RoleServer, model::CallToolResult, service::RequestContext};

use crate::{
    audit::{Audit, Call, Metadata},
    command::Invocation,
    exec::{self, RunContext},
    reply::{CommandData, ErrorCode, Termination, ToolError, ToolReply},
    ssh::MasterHealth,
    wire::ReplyBudget,
};

use super::{
    Estus, State,
    preparation::{Operation, PreparedCommand, request_deadline},
};

impl Estus {
    pub(super) async fn command(
        &self,
        request: Operation,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let started = Instant::now();
        let metadata = request.metadata(&self.state, Call::of(&context.extensions));
        let budget = ReplyBudget::new(&context.id)?;
        let capture_limit = match budget.command_capture_limit(request.retain_output()) {
            Ok(limit) => limit,
            Err(error) => {
                metadata.reject(
                    started,
                    &ToolError::new(
                        ErrorCode::InvalidArgument,
                        "Insufficient response budget",
                        false,
                    ),
                );
                return Err(error);
            }
        };
        if self.state.shutdown.is_cancelled() || context.ct.is_cancelled() {
            let error = ToolError::new(
                ErrorCode::Cancelled,
                "Request cancelled before dispatch",
                false,
            );
            metadata.reject(started, &error);
            return budget.result(ToolReply::<CommandData>::failure(error));
        }
        let deadline = match request
            .prepare(&self.state.config)
            .and_then(|prepared| request_deadline(started, prepared.duration))
        {
            Ok(deadline) => deadline,
            Err(error) => {
                metadata.reject(started, &error);
                return budget.result(ToolReply::<CommandData>::failure(error));
            }
        };
        let permit = match self
            .state
            .acquire_permit(&self.state.operations, deadline, &context.ct)
            .await
        {
            Ok(permit) => permit,
            Err(error) => {
                metadata.reject(started, &error);
                return budget.result(ToolReply::<CommandData>::failure(error));
            }
        };
        let state = Arc::clone(&self.state);
        // Keep cleanup/audit alive even if RMCP suppresses the cancelled reply and
        // drops this handler's future. Admission above bounds these tasks.
        let reply =
            match super::launch::spawn_surviving(&self.state.tasks, move |sender| async move {
                let reply = state
                    .command(request, context, started, capture_limit)
                    .await;
                let _ = sender.send((permit, reply));
            })
            .await
            {
                Some((_permit, reply)) => reply,
                None => {
                    return budget.result(ToolReply::<CommandData>::failure(ToolError::new(
                        ErrorCode::IoError,
                        "Command task could not complete; remote state is unknown",
                        true,
                    )));
                }
            };
        budget.command_result(reply)
    }
}

impl State {
    pub(super) async fn command(
        &self,
        request: Operation,
        context: RequestContext<RoleServer>,
        started: Instant,
        capture_limit: u64,
    ) -> ToolReply<CommandData> {
        let progress = crate::progress::Reporter::from_context(&context);
        let call = Call::of(&context.extensions);
        let ct = context.ct;
        let metadata = request.metadata(self, call);
        if self.shutdown.is_cancelled() || ct.is_cancelled() {
            let error = ToolError::new(
                ErrorCode::Cancelled,
                "Request cancelled before dispatch",
                false,
            );
            metadata.reject(started, &error);
            return ToolReply::failure(error);
        }
        let validated = request.prepare(&self.config).and_then(|prepared| {
            request_deadline(started, prepared.duration).map(|deadline| (prepared, deadline))
        });
        let (
            PreparedCommand {
                target,
                invocation,
                stdin,
                max_output_bytes,
                ..
            },
            deadline,
        ) = match validated {
            Ok(validated) => validated,
            Err(error) => {
                metadata.reject(started, &error);
                return ToolReply::failure(error);
            }
        };
        let (admission_mode, admission_executor, admission_authority) =
            request.admission_policy(&self.config);
        let mut target_lease = match self
            .admission
            .acquire(target.name, admission_mode, deadline, &ct, &self.shutdown)
            .await
        {
            Ok(lease) => lease,
            Err(error) => {
                metadata.reject(started, &error);
                return ToolReply::failure(error);
            }
        };
        // A declared preview is consumed after authorization and admission,
        // just before dispatch, so a refused call leaves it unspent.
        let mut preview_source = None;
        if let Operation::Binding {
            id,
            request: call_request,
        } = &request
        {
            let binding = Operation::binding(*id, &self.config);
            if matches!(
                binding.preview(),
                Some(crate::bindings::PreviewPairing::Declared { .. })
            ) && self.config.requires_preview(&call_request.host)
            {
                let consumed = binding
                    .declared_intent_digest(&binding.name, call_request)
                    .is_some_and(|intent| {
                        self.previews.consume(&super::preview::PreviewKey::declared(
                            &call_request.host,
                            metadata.identity_role,
                            &binding.name,
                            intent,
                        ))
                    });
                if !consumed {
                    let error = ToolError::new(
                        ErrorCode::PreviewRequired,
                        "A matching non-expired preview is required before apply",
                        false,
                    );
                    target_lease.finish(false, Some(error.code())).await;
                    metadata.reject(started, &error);
                    return ToolReply::failure(error);
                }
                preview_source = Some("declared");
            }
        }
        let metadata = match (&request, &invocation) {
            (Operation::Sudo(_), Invocation::Sudo { user, argv }) => Metadata {
                user: Some(user),
                program: argv.first().map(String::as_str),
                ..metadata
            },
            _ => metadata,
        };
        let audit = Audit::start_with_preview(metadata, started, preview_source);
        let retention = request.retain_output().then(|| self.outputs.reserve());
        let reply = match self
            .pool
            .acquire(target.name, target.destination, target.role, deadline, &ct)
            .await
        {
            Ok(lease) => {
                target_lease.mark_dispatched(
                    target.name.to_owned(),
                    admission_authority,
                    admission_executor,
                );
                let reply = exec::run(
                    lease.session(),
                    invocation,
                    stdin,
                    RunContext {
                        max_output_bytes: max_output_bytes.min(capture_limit),
                        deadline,
                        ct: &ct,
                        shutdown: &self.shutdown,
                        started,
                        retention,
                        progress,
                        call_id: call.id().as_str(),
                    },
                )
                .await;
                // A declared preview tool that ran to a zero exit authorizes
                // each change tool that names it, for this host, authority
                // and these arguments. Nothing observes the target.
                if let Operation::Binding {
                    id,
                    request: call_request,
                } = &request
                    && self.config.requires_preview(&call_request.host)
                    && reply.error().is_none()
                    && reply.data().is_some_and(|data| {
                        data.exit_code == Some(0) && matches!(data.termination, Termination::Exited)
                    })
                {
                    let preview_tool = Operation::binding(*id, &self.config);
                    for (_, change) in self.config.bindings().entries() {
                        if matches!(
                            change.preview(),
                            Some(crate::bindings::PreviewPairing::Declared { tool })
                                if *tool == preview_tool.name
                        ) && let Some(intent) =
                            preview_tool.declared_intent_digest(&change.name, call_request)
                        {
                            self.previews.insert(super::preview::PreviewKey::declared(
                                &call_request.host,
                                metadata.identity_role,
                                &change.name,
                                intent,
                            ));
                        }
                    }
                }
                target_lease
                    .finish(
                        reply.error().is_some_and(|e| e.remote_state_unknown),
                        reply.error().map(|error| error.code()),
                    )
                    .await;
                if matches!(
                    reply.data().map(|data| &data.termination),
                    Some(Termination::ConnectionLost)
                ) && matches!(lease.check_health().await, MasterHealth::Lost)
                {
                    lease.invalidate();
                }
                reply
            }
            Err(error) => {
                target_lease.finish(false, Some(error.code())).await;
                ToolReply::failure(error)
            }
        };
        audit.finish(reply.data().and_then(|data| data.exit_code), reply.error());
        reply
    }
}
