//! The audit `tracing` layer. Audit records are events on `TARGET`; a call's
//! span carries `call_id`. The layer appends `process_id` and the enclosing
//! call's `call_id` to each record and enqueues it; another layer (such as an
//! OpenTelemetry exporter) can be composed next to it without touching callers.

use std::{fmt, sync::Arc};

use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
    span,
};
use tracing_subscriber::{
    Layer, Registry,
    filter::filter_fn,
    layer::{Context, SubscriberExt},
    registry::LookupSpan,
};

use super::{
    id::Id,
    queue::{Diagnostics, Extension},
};

pub(super) const TARGET: &str = "estus::audit";

/// Span extension: the call id read from the span's `call_id` field.
#[derive(Clone, Copy)]
struct CallField(Id);

struct AuditLayer {
    diagnostics: Arc<Diagnostics>,
    process_id: Id,
}

/// Only audit spans and events reach the layer; everything else is disabled
/// at the callsite.
pub(super) fn subscriber(
    diagnostics: Arc<Diagnostics>,
    process_id: Id,
) -> impl Subscriber + Send + Sync {
    Registry::default().with(
        AuditLayer {
            diagnostics,
            process_id,
        }
        .with_filter(filter_fn(|metadata| metadata.target() == TARGET)),
    )
}

/// The call whose span is current, for work that outlives the call's task
/// (such as a shared SSH master that one call happens to launch).
#[cfg(any(unix, test))]
pub(super) fn current_call() -> Option<Id> {
    span::Span::current()
        .with_subscriber(|(id, dispatch)| {
            let registry = dispatch.downcast_ref::<Registry>()?;
            registry
                .span(id)?
                .scope()
                .find_map(|span| span.extensions().get::<CallField>().map(|field| field.0))
        })
        .flatten()
}

struct FindCall(Option<Id>);

impl Visit for FindCall {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "call_id" {
            self.0 = Id::from_text(value);
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn fmt::Debug) {}
}

/// Argument fields are recorded before `record` (the order the event is
/// declared in), so they are held here until the record itself arrives.
struct Enqueue<'a> {
    layer: &'a AuditLayer,
    call_id: Option<&'a str>,
    arguments_sha256: Option<String>,
    arguments: Option<String>,
    truncated: bool,
}

impl Visit for Enqueue<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "arguments_sha256" => self.arguments_sha256 = Some(value.to_owned()),
            "arguments" => self.arguments = Some(value.to_owned()),
            "record" => {
                let extension = self.arguments_sha256.as_deref().map(|sha256| Extension {
                    sha256,
                    arguments: self.arguments.as_deref(),
                    truncated: self.truncated,
                });
                self.layer.diagnostics.enqueue(
                    value,
                    extension.as_ref(),
                    self.layer.process_id.as_str(),
                    self.call_id,
                );
            }
            _ => {}
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        match field.name() {
            "lost" if value => self.layer.diagnostics.lost_and_wake(),
            "arguments_truncated" => self.truncated = value,
            _ => {}
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn fmt::Debug) {}
}

impl<S> Layer<S> for AuditLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attributes: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        let mut call = FindCall(None);
        attributes.record(&mut call);
        if let (Some(call), Some(span)) = (call.0, ctx.span(id)) {
            span.extensions_mut().insert(CallField(call));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let call = ctx.event_scope(event).and_then(|scope| {
            scope
                .into_iter()
                .find_map(|span| span.extensions().get::<CallField>().map(|field| field.0))
        });
        event.record(&mut Enqueue {
            layer: self,
            call_id: call.as_ref().map(Id::as_str),
            arguments_sha256: None,
            arguments: None,
            truncated: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, atomic::Ordering, mpsc};

    use tracing::Level;

    use super::*;
    use crate::audit::queue::{Delivery, MAX_RECORDS, Message};

    const PROCESS: &str = "11111111-1111-4111-8111-111111111111";

    fn harness() -> (Arc<Diagnostics>, mpsc::Receiver<Message>, impl Subscriber) {
        let (sender, receiver) = mpsc::sync_channel(MAX_RECORDS);
        let diagnostics = Arc::new(Diagnostics {
            sender,
            delivery: Arc::new(Delivery::default()),
            sinks: Arc::new(Mutex::new(Vec::new())),
        });
        let subscriber = subscriber(Arc::clone(&diagnostics), Id::from_text(PROCESS).unwrap());
        (diagnostics, receiver, subscriber)
    }

    fn line(receiver: &mpsc::Receiver<Message>) -> serde_json::Value {
        let Ok(Message::Record(record)) = receiver.try_recv() else {
            panic!("expected a record");
        };
        serde_json::from_slice(&record.line).unwrap()
    }

    #[test]
    fn records_carry_process_and_enclosing_call_ids() {
        let (_diagnostics, receiver, subscriber) = harness();
        let call = Id::call();
        tracing::subscriber::with_default(subscriber, || {
            crate::audit::emit(&serde_json::json!({"event": "outside"}));
            let span = tracing::info_span!(target: TARGET, "tool_call", call_id = call.as_str());
            crate::audit::emit_in_span(&span, &serde_json::json!({"event": "explicit"}));
            let _entered = span.enter();
            crate::audit::emit(&serde_json::json!({"event": "ambient"}));
            assert_eq!(current_call(), Some(call));
            // Unrelated events never reach the queue.
            tracing::event!(Level::INFO, record = "{\"event\":\"other\"}");
        });
        let outside = line(&receiver);
        assert_eq!(outside["event"], "outside");
        assert_eq!(outside["process_id"], PROCESS);
        assert!(outside.get("call_id").is_none());
        for expected in ["explicit", "ambient"] {
            let record = line(&receiver);
            assert_eq!(record["event"], expected);
            assert_eq!(record["process_id"], PROCESS);
            assert_eq!(record["call_id"], call.as_str());
        }
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn unserializable_records_are_counted_and_wake_the_writer() {
        let (diagnostics, receiver, subscriber) = harness();
        tracing::subscriber::with_default(subscriber, || {
            crate::audit::emit(&serde_json::json!({"x": "y".repeat(8192)}));
        });
        assert!(matches!(receiver.try_recv(), Ok(Message::Wake)));
        assert_eq!(diagnostics.delivery.dropped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn argument_fields_ride_in_the_extension_and_never_in_the_line() {
        use crate::{audit::arguments::Arguments, config::AuditArguments};
        let (_diagnostics, receiver, subscriber) = harness();
        let arguments = |mode| {
            let serde_json::Value::Object(map) = serde_json::json!({"b": "id", "a": 1}) else {
                panic!("object");
            };
            Arguments::capture(mode, &map).unwrap()
        };
        let call = Id::call();
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(target: TARGET, "tool_call", call_id = call.as_str());
            for mode in [AuditArguments::Digest, AuditArguments::Full] {
                let captured = arguments(mode);
                crate::audit::emit_in_span_with_arguments(
                    &span,
                    &serde_json::json!({"event": "start"}),
                    Some(&captured),
                );
            }
        });
        let mut extensions = Vec::new();
        while let Ok(Message::Record(record)) = receiver.try_recv() {
            let plain: serde_json::Value = serde_json::from_slice(&record.line).unwrap();
            assert!(plain.get("arguments").is_none() && plain.get("arguments_sha256").is_none());
            assert_eq!(plain["call_id"], call.as_str());
            extensions.push(String::from_utf8(record.extension.clone()).unwrap());
        }
        assert_eq!(extensions.len(), 2);
        assert!(extensions[0].starts_with(r#","arguments_sha256":""#));
        assert!(!extensions[0].contains("truncated"));
        assert_eq!(extensions[1], r#","arguments":{"a":1,"b":"id"}"#);
    }
}
