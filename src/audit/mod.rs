//! Audit records. Each record is a JSON object emitted as a `tracing` event on
//! the `estus::audit` target, inside the span of the tool call it belongs to.
//! The layer in [`layer`] adds `process_id` and `call_id`, and a writer thread
//! delivers the line to stderr and to any configured file or journald sink.
//! Delivery is best effort: it never waits for a sink or for queue capacity,
//! and drops are counted and reported as `diagnostic_loss`.

use std::{
    io::{self, Write},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::Ordering,
        mpsc::{self, Receiver},
    },
    thread::JoinHandle,
    time::Duration,
};

use rmcp::model::{Extensions, JsonObject, RequestId};
use serde::Serialize;
use tracing::{Level, Span};

use crate::config::{AuditSettings, ConfigError};

mod arguments;
mod id;
mod layer;
mod queue;
mod record;
mod sink;

use arguments::Arguments;
use layer::TARGET;
use queue::{Delivery, Diagnostics, MAX_RECORD_BYTES, MAX_RECORDS, Message};
use sink::Sink;

pub(crate) use id::Id;
pub(crate) use queue::with_ids;
#[cfg(unix)]
pub(crate) use record::cleanup_quarantine;
pub(crate) use record::{Audit, Metadata, target_quarantine};
pub(crate) use sink::journal_datagram;

const SHUTDOWN_GRACE: Duration = Duration::from_millis(100);
static DIAGNOSTICS: OnceLock<Arc<Diagnostics>> = OnceLock::new();

/// Owns only diagnostics, never requests, admission permits or cleanup work.
pub(crate) struct Writer {
    done: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

/// Initialize once, before any application diagnostics or async work.
pub(crate) fn start() -> io::Result<Writer> {
    let (sender, receiver) = mpsc::sync_channel(MAX_RECORDS);
    let (finished, done) = mpsc::sync_channel(1);
    let delivery = Arc::new(Delivery::default());
    let sinks = Arc::new(Mutex::new(Vec::new()));
    let thread = sink::spawn(
        receiver,
        Arc::clone(&delivery),
        Arc::clone(&sinks),
        finished,
    )?;
    let diagnostics = Arc::new(Diagnostics {
        sender,
        delivery,
        sinks,
    });
    // A subscriber installed earlier (never by Estus itself) keeps the slot;
    // the queue then simply receives nothing.
    let _ = tracing::subscriber::set_global_default(layer::subscriber(
        Arc::clone(&diagnostics),
        Id::process(),
    ));
    let _ = DIAGNOSTICS.set(diagnostics);
    Ok(Writer {
        done,
        thread: Some(thread),
    })
}

/// Attach the configured sinks. Opening happens here, on the caller's thread,
/// so an unusable sink is a startup error; writing stays on the writer thread.
pub(crate) fn configure(settings: &AuditSettings) -> Result<(), ConfigError> {
    let mut added = Vec::new();
    let mut world_accessible_file = false;
    arguments::set_mode(settings.arguments());
    if let Some(path) = settings.file() {
        let (sink, world_accessible) =
            Sink::file(path).map_err(|reason| ConfigError::new("audit.file", reason))?;
        added.push(sink);
        world_accessible_file = world_accessible;
    }
    if settings.journald() {
        #[cfg(target_os = "linux")]
        added.push(Sink::journald().map_err(|reason| ConfigError::new("audit.journald", reason))?);
        #[cfg(not(target_os = "linux"))]
        return Err(ConfigError::new(
            "audit.journald",
            "is supported only on Linux",
        ));
    }
    if !added.is_empty()
        && let Some(diagnostics) = DIAGNOSTICS.get()
    {
        diagnostics
            .sinks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .append(&mut added);
        let _ = diagnostics.sender.try_send(Message::Wake);
    }
    if world_accessible_file {
        emit(&serde_json::json!({
            "event": "config_warning",
            "code": "audit_file_world_accessible",
            "field": "audit.file",
            "message": "existing audit file is world-accessible",
        }));
    }
    Ok(())
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Some(diagnostics) = DIAGNOSTICS.get() {
            diagnostics.delivery.closing.store(true, Ordering::Release);
            // A full queue already wakes the writer; an empty queue needs this.
            let _ = diagnostics.sender.try_send(Message::Wake);
        }
        if self.done.recv_timeout(SHUTDOWN_GRACE).is_ok()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
        // A blocked OS write cannot be cancelled safely. Detach after the grace;
        // process exit terminates this diagnostic-only thread.
    }
}

/// The id of the tool call whose span is current, if any. Only the Unix SSH
/// master pool needs it.
#[cfg(unix)]
pub(crate) fn current_call_id() -> Option<Id> {
    layer::current_call()
}

/// One tool call: a globally unique id and the span its audit records live in.
pub(crate) struct Call {
    id: Id,
    request_id: RequestId,
    span: Span,
    arguments: Option<Arguments>,
}

impl Call {
    /// `arguments` are the request's tool arguments; they are digested (and in
    /// `full` mode kept) here, once, only if `[audit] arguments` asks for it.
    pub(crate) fn begin(
        request_id: &RequestId,
        tool: &str,
        arguments: Option<&JsonObject>,
    ) -> Self {
        let id = Id::call();
        let span = tracing::info_span!(
            target: TARGET,
            "tool_call",
            call_id = id.as_str(),
            tool = tool,
            request_id = %request_id,
            host = tracing::field::Empty,
        );
        let mode = arguments::mode();
        Self {
            id,
            request_id: request_id.clone(),
            span,
            arguments: arguments.and_then(|arguments| Arguments::capture(mode, arguments)),
        }
    }

    /// The call `Estus::call_tool` registered for this request; every handler
    /// runs inside that dispatch.
    pub(crate) fn of(extensions: &Extensions) -> &Self {
        extensions
            .get::<Arc<Self>>()
            .map(|call| &**call)
            .expect("call_tool registers the call before any handler runs")
    }

    pub(crate) fn id(&self) -> &Id {
        &self.id
    }

    pub(crate) fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    pub(crate) fn span(&self) -> &Span {
        &self.span
    }

    fn arguments(&self) -> Option<&Arguments> {
        self.arguments.as_ref()
    }
}

/// Best-effort JSON diagnostics; never wait for stderr or queue capacity.
/// Inside a call's task they join that call by the ambient span.
pub(crate) fn emit(record: &impl Serialize) {
    dispatch(None, record, None);
}

fn emit_in_span(span: &Span, record: &impl Serialize) {
    dispatch(Some(span), record, None);
}

/// A record of a tool call that carries the call's argument data to the
/// durable sinks (never to stderr) when `arguments` is present.
fn emit_in_span_with_arguments(
    span: &Span,
    record: &impl Serialize,
    arguments: Option<&Arguments>,
) {
    dispatch(Some(span), record, arguments);
}

fn dispatch(parent: Option<&Span>, record: &impl Serialize, arguments: Option<&Arguments>) {
    let Some(json) = serialize(record) else {
        // The layer counts it and wakes the writer so the loss is reported.
        match parent {
            Some(span) => tracing::event!(target: TARGET, parent: span, Level::INFO, lost = true),
            None => tracing::event!(target: TARGET, Level::INFO, lost = true),
        }
        return;
    };
    // The layer reads the argument fields before `record`: keep this order.
    let sha256 = arguments.map(Arguments::sha256);
    let full = arguments.and_then(Arguments::full);
    let truncated = arguments.and_then(Arguments::truncated);
    match parent {
        Some(span) => {
            tracing::event!(
                target: TARGET,
                parent: span,
                Level::INFO,
                arguments_sha256 = sha256,
                arguments = full,
                arguments_truncated = truncated,
                record = json.as_str()
            );
        }
        None => tracing::event!(target: TARGET, Level::INFO, record = json.as_str()),
    }
}

struct Bounded(Vec<u8>);

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RECORD_BYTES - self.0.len() {
            return Err(io::Error::other("diagnostic record limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize(record: &impl Serialize) -> Option<String> {
    let mut buffer = Bounded(Vec::new());
    serde_json::to_writer(&mut buffer, record).ok()?;
    String::from_utf8(buffer.0).ok()
}
