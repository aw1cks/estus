//! The bounded hand-off between request threads and the writer thread. A full
//! queue, an oversized record or a closing writer drops the record and counts
//! it; nothing here ever waits.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc::SyncSender,
};

use super::sink::Sink;

// These bounds include queued records and the in-flight write: at most 64
// records, each retaining at most 4096 bytes (256 KiB total). A durable-only
// extension counts against the same 4096 bytes: the line plus its extension is
// the record the file and journald sinks write.
pub(super) const MAX_RECORDS: usize = 64;
pub(super) const MAX_RECORD_BYTES: usize = 4096;

#[derive(Default)]
pub(super) struct Delivery {
    pub(super) retained: AtomicUsize,
    pub(super) dropped: AtomicU64,
    pub(super) closing: AtomicBool,
}

impl Delivery {
    pub(super) fn lost(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) struct PendingRecord {
    /// One complete JSON line, newline included. This is what stderr gets.
    pub(super) line: Vec<u8>,
    /// Fields for the durable sinks only, as `,"key":value` pairs to insert
    /// before the line's closing `}`; empty when there are none.
    pub(super) extension: Vec<u8>,
    delivery: Arc<Delivery>,
}

/// Argument data riding along with a record, for the durable sinks only.
pub(super) struct Extension<'a> {
    pub(super) sha256: &'a str,
    /// Canonical JSON of the arguments, when `full` captured them.
    pub(super) arguments: Option<&'a str>,
    /// `full` was requested but the arguments exceeded the record bound.
    pub(super) truncated: bool,
}

impl Drop for PendingRecord {
    fn drop(&mut self) {
        self.delivery.retained.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) enum Message {
    Record(PendingRecord),
    Wake,
}

pub(super) struct Diagnostics {
    pub(super) sender: SyncSender<Message>,
    pub(super) delivery: Arc<Delivery>,
    /// Sinks added after start (the configuration loads later); the writer
    /// adopts them before its next write.
    pub(super) sinks: Arc<Mutex<Vec<Sink>>>,
}

impl Diagnostics {
    /// Count a record that could not be serialized and wake an idle writer so
    /// the loss is reported.
    pub(super) fn lost_and_wake(&self) {
        self.delivery.lost();
        let _ = self.sender.try_send(Message::Wake);
    }

    /// Enqueue one serialized JSON object with the ids appended, plus an
    /// optional durable-only extension.
    pub(super) fn enqueue(
        &self,
        record: &str,
        extension: Option<&Extension<'_>>,
        process_id: &str,
        call_id: Option<&str>,
    ) {
        if self.delivery.closing.load(Ordering::Acquire) {
            return;
        }
        let mut retained = self.delivery.retained.load(Ordering::Relaxed);
        loop {
            if retained >= MAX_RECORDS {
                self.delivery.lost();
                return;
            }
            match self.delivery.retained.compare_exchange_weak(
                retained,
                retained + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => retained = next,
            }
        }
        // Constructed before the fallible step so a failure releases the slot.
        let mut pending = PendingRecord {
            line: Vec::new(),
            extension: Vec::new(),
            delivery: Arc::clone(&self.delivery),
        };
        match with_ids(record.as_bytes(), process_id, call_id) {
            Some(line) => pending.line = line,
            None => {
                self.lost_and_wake();
                return;
            }
        }
        // Argument data never costs the record: when even the digest does not
        // fit, the durable sinks get the plain line.
        if let Some(extension) = extension {
            pending.extension = durable_extension(pending.line.len(), extension);
        }
        if self.sender.try_send(Message::Record(pending)).is_err() {
            self.delivery.lost();
        }
    }
}

/// The pairs to insert into a line of `line_len` bytes so that the durable
/// record stays within [`MAX_RECORD_BYTES`]: the arguments themselves if they
/// fit, else the digest with `arguments_truncated`, else nothing. A digest
/// request (neither arguments nor the flag) never adds `arguments_truncated`.
fn durable_extension(line_len: usize, extension: &Extension<'_>) -> Vec<u8> {
    let room = MAX_RECORD_BYTES.saturating_sub(line_len);
    if let Some(arguments) = extension.arguments {
        const KEY: &str = r#","arguments":"#;
        if KEY.len() + arguments.len() <= room {
            let mut pairs = Vec::with_capacity(KEY.len() + arguments.len());
            pairs.extend_from_slice(KEY.as_bytes());
            pairs.extend_from_slice(arguments.as_bytes());
            return pairs;
        }
    }
    let flagged = extension.arguments.is_some() || extension.truncated;
    let mut pairs = format!(r#","arguments_sha256":"{}""#, extension.sha256);
    if flagged {
        pairs.push_str(r#","arguments_truncated":true"#);
    }
    if pairs.len() <= room {
        pairs.into_bytes()
    } else {
        Vec::new()
    }
}

/// Append `process_id` (and `call_id`) to a serialized JSON object and end the
/// line. `None` when the input is not an object or the line exceeds the bound.
pub(crate) fn with_ids(record: &[u8], process_id: &str, call_id: Option<&str>) -> Option<Vec<u8>> {
    const PROCESS: &[u8] = br#","process_id":""#;
    const CALL: &[u8] = br#","call_id":""#;
    let body = record.strip_suffix(b"}")?;
    let empty = body == b"{";
    let call = call_id.map(|id| (CALL, id));
    let needed = body.len()
        + PROCESS.len()
        + process_id.len()
        + 1
        + call.map_or(0, |(key, id)| key.len() + id.len() + 1)
        + 2;
    if needed > MAX_RECORD_BYTES {
        return None;
    }
    let mut line = Vec::with_capacity(needed);
    line.extend_from_slice(body);
    line.extend_from_slice(if empty { &PROCESS[1..] } else { PROCESS });
    line.extend_from_slice(process_id.as_bytes());
    line.push(b'"');
    if let Some((key, id)) = call {
        line.extend_from_slice(key);
        line.extend_from_slice(id.as_bytes());
        line.push(b'"');
    }
    line.extend_from_slice(b"}\n");
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    use crate::audit::sink::Wire;

    const PROCESS: &str = "11111111-1111-4111-8111-111111111111";
    const CALL: &str = "22222222-2222-4222-8222-222222222222";

    fn queue() -> (Diagnostics, mpsc::Receiver<Message>) {
        let (sender, receiver) = mpsc::sync_channel(MAX_RECORDS);
        let diagnostics = Diagnostics {
            sender,
            delivery: Arc::new(Delivery::default()),
            sinks: Arc::default(),
        };
        (diagnostics, receiver)
    }

    #[test]
    fn ids_are_appended_to_the_object() {
        let line = with_ids(br#"{"event":"start"}"#, PROCESS, Some(CALL)).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["event"], "start");
        assert_eq!(value["process_id"], PROCESS);
        assert_eq!(value["call_id"], CALL);
        assert_eq!(line.last(), Some(&b'\n'));
        let bare = with_ids(b"{}", PROCESS, None).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bare).unwrap();
        assert_eq!(value["process_id"], PROCESS);
        assert!(value.get("call_id").is_none());
        assert!(with_ids(b"[1]", PROCESS, None).is_none());
    }

    #[test]
    fn oversized_records_are_dropped_whole_and_capacity_recovers() {
        let (diagnostics, receiver) = queue();
        let delivery = Arc::clone(&diagnostics.delivery);
        let huge = serde_json::json!({"private": "x".repeat(MAX_RECORD_BYTES)}).to_string();
        diagnostics.enqueue(&huge, None, PROCESS, None);
        assert!(matches!(receiver.try_recv(), Ok(Message::Wake)));
        assert_eq!(delivery.retained.load(Ordering::Relaxed), 0);
        assert_eq!(delivery.dropped.load(Ordering::Relaxed), 1);
        for sequence in 0..MAX_RECORDS {
            diagnostics.enqueue(
                &format!("{{\"sequence\":{sequence}}}"),
                None,
                PROCESS,
                Some(CALL),
            );
        }
        diagnostics.enqueue(r#"{"overflow":true}"#, None, PROCESS, None);
        assert_eq!(delivery.dropped.load(Ordering::Relaxed), 2);
        for sequence in 0..MAX_RECORDS {
            let Message::Record(record) = receiver.try_recv().unwrap() else {
                panic!("expected a complete diagnostic");
            };
            assert!(record.line.len() <= MAX_RECORD_BYTES);
            let value: serde_json::Value = serde_json::from_slice(&record.line).unwrap();
            assert_eq!(value["sequence"], sequence);
            assert_eq!(value["call_id"], CALL);
        }
        assert_eq!(delivery.retained.load(Ordering::Relaxed), 0);
        diagnostics.enqueue(r#"{"recovered":true}"#, None, PROCESS, None);
        assert!(matches!(receiver.try_recv(), Ok(Message::Record(_))));
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const START: &str = r#"{"event":"start"}"#;

    fn queued(
        diagnostics: &Diagnostics,
        receiver: &mpsc::Receiver<Message>,
        extension: &Extension<'_>,
    ) -> (Vec<u8>, serde_json::Value) {
        diagnostics.enqueue(START, Some(extension), PROCESS, Some(CALL));
        let Ok(Message::Record(record)) = receiver.try_recv() else {
            panic!("expected a record");
        };
        // Stderr gets the line as it is; only durable sinks see the extension.
        let plain: serde_json::Value = serde_json::from_slice(&record.line).unwrap();
        assert!(plain.get("arguments").is_none() && plain.get("arguments_sha256").is_none());
        let wire = Wire {
            line: &record.line,
            extension: &record.extension,
        };
        let durable = wire.durable().into_owned();
        assert!(durable.len() <= MAX_RECORD_BYTES);
        let value = serde_json::from_slice(&durable).unwrap();
        (durable, value)
    }

    #[test]
    fn digest_extension_adds_only_the_digest() {
        let (diagnostics, receiver) = queue();
        let (_, value) = queued(
            &diagnostics,
            &receiver,
            &Extension {
                sha256: SHA,
                arguments: None,
                truncated: false,
            },
        );
        assert_eq!(value["event"], "start");
        assert_eq!(value["call_id"], CALL);
        assert_eq!(value["arguments_sha256"], SHA);
        assert!(value.get("arguments").is_none() && value.get("arguments_truncated").is_none());
    }

    #[test]
    fn full_extension_fits_exactly_at_the_bound_and_falls_back_one_byte_over() {
        let (diagnostics, receiver) = queue();
        let line_len = with_ids(START.as_bytes(), PROCESS, Some(CALL))
            .unwrap()
            .len();
        let key = r#","arguments":"#.len();
        // A JSON string value of `n` bytes costs n + 2 quotes.
        let fitting = MAX_RECORD_BYTES - line_len - key - 2;
        let text = format!("\"{}\"", "x".repeat(fitting));
        let (durable, value) = queued(
            &diagnostics,
            &receiver,
            &Extension {
                sha256: SHA,
                arguments: Some(&text),
                truncated: false,
            },
        );
        assert_eq!(durable.len(), MAX_RECORD_BYTES);
        assert_eq!(value["arguments"], "x".repeat(fitting));
        assert!(
            value.get("arguments_sha256").is_none() && value.get("arguments_truncated").is_none()
        );

        let text = format!("\"{}\"", "x".repeat(fitting + 1));
        let (_, value) = queued(
            &diagnostics,
            &receiver,
            &Extension {
                sha256: SHA,
                arguments: Some(&text),
                truncated: false,
            },
        );
        assert!(value.get("arguments").is_none());
        assert_eq!(value["arguments_sha256"], SHA);
        assert_eq!(value["arguments_truncated"], true);
        assert_eq!(value["event"], "start");
        assert_eq!(diagnostics.delivery.dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn capture_time_truncation_carries_the_flag() {
        let (diagnostics, receiver) = queue();
        let (_, value) = queued(
            &diagnostics,
            &receiver,
            &Extension {
                sha256: SHA,
                arguments: None,
                truncated: true,
            },
        );
        assert_eq!(value["arguments_sha256"], SHA);
        assert_eq!(value["arguments_truncated"], true);
    }

    #[test]
    fn arguments_never_cost_the_record_even_when_nothing_of_them_fits() {
        let (diagnostics, receiver) = queue();
        // A base line that leaves 100 bytes: less than the digest plus flag.
        let filler = "x".repeat(MAX_RECORD_BYTES - 180);
        let record = format!(r#"{{"event":"start","pad":"{filler}"}}"#);
        let arguments = format!("\"{}\"", "y".repeat(200));
        let extension = Extension {
            sha256: SHA,
            arguments: Some(&arguments),
            truncated: false,
        };
        diagnostics.enqueue(&record, Some(&extension), PROCESS, Some(CALL));
        let Ok(Message::Record(pending)) = receiver.try_recv() else {
            panic!("the record must survive");
        };
        assert!(pending.extension.is_empty());
        assert!(pending.line.len() + pending.extension.len() <= MAX_RECORD_BYTES);
        assert_eq!(diagnostics.delivery.dropped.load(Ordering::Relaxed), 0);
    }
}
