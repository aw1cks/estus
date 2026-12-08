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
// records, each retaining at most 4096 bytes (256 KiB total).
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
        let mut current = self.dropped.load(Ordering::Relaxed);
        while let Err(next) = self.dropped.compare_exchange_weak(
            current,
            current.saturating_add(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            current = next;
        }
    }
}

pub(super) struct PendingRecord {
    /// One complete JSON line, newline included.
    pub(super) line: Vec<u8>,
    delivery: Arc<Delivery>,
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

    /// Enqueue one serialized JSON object with the ids appended.
    pub(super) fn enqueue(&self, record: &str, process_id: &str, call_id: Option<&str>) {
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
            delivery: Arc::clone(&self.delivery),
        };
        match with_ids(record.as_bytes(), process_id, call_id) {
            Some(line) => pending.line = line,
            None => {
                self.lost_and_wake();
                return;
            }
        }
        if self.sender.try_send(Message::Record(pending)).is_err() {
            self.delivery.lost();
        }
    }
}

/// Append `process_id` (and `call_id`) to a serialized JSON object and end the
/// line. `None` when the input is not an object or the line exceeds the bound.
fn with_ids(record: &[u8], process_id: &str, call_id: Option<&str>) -> Option<Vec<u8>> {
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
        diagnostics.enqueue(&huge, PROCESS, None);
        assert!(matches!(receiver.try_recv(), Ok(Message::Wake)));
        assert_eq!(delivery.retained.load(Ordering::Relaxed), 0);
        assert_eq!(delivery.dropped.load(Ordering::Relaxed), 1);
        for sequence in 0..MAX_RECORDS {
            diagnostics.enqueue(&format!("{{\"sequence\":{sequence}}}"), PROCESS, Some(CALL));
        }
        diagnostics.enqueue(r#"{"overflow":true}"#, PROCESS, None);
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
        diagnostics.enqueue(r#"{"recovered":true}"#, PROCESS, None);
        assert!(matches!(receiver.try_recv(), Ok(Message::Record(_))));
    }
}
