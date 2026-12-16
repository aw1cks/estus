//! Argument data for the durable sinks. A tool call's arguments are captured
//! once, when the call begins, as a SHA-256 over their canonical JSON and, in
//! `full` mode, the canonical JSON text itself when it can possibly fit a
//! record. Nothing here ever reaches stderr: the writer appends it only for
//! the file and journald sinks.
//!
//! Canonical JSON: compact separators, object keys sorted bytewise at every
//! depth, array order and scalar spelling (`serde_json`'s) unchanged.

use std::{
    io::{self, Write},
    sync::atomic::{AtomicU8, Ordering},
};

use rmcp::model::JsonObject;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::queue::MAX_RECORD_BYTES;
use crate::config::AuditArguments;

static MODE: AtomicU8 = AtomicU8::new(0);

pub(super) fn set_mode(mode: AuditArguments) {
    MODE.store(
        match mode {
            AuditArguments::None => 0,
            AuditArguments::Digest => 1,
            AuditArguments::Full => 2,
        },
        Ordering::Relaxed,
    );
}

pub(super) fn mode() -> AuditArguments {
    match MODE.load(Ordering::Relaxed) {
        1 => AuditArguments::Digest,
        2 => AuditArguments::Full,
        _ => AuditArguments::None,
    }
}

enum Detail {
    Digest,
    /// Canonical JSON text of the arguments, at most [`MAX_RECORD_BYTES`].
    Full(String),
    /// `full` was requested but the text can never fit a record.
    Truncated,
}

/// What one call's `start` and `reject` records add for durable sinks.
pub(super) struct Arguments {
    sha256: String,
    detail: Detail,
}

impl Arguments {
    pub(super) fn capture(mode: AuditArguments, arguments: &JsonObject) -> Option<Self> {
        let keep = match mode {
            AuditArguments::None => return None,
            AuditArguments::Digest => 0,
            AuditArguments::Full => MAX_RECORD_BYTES,
        };
        let mut tee = Tee {
            hasher: Sha256::new(),
            kept: Vec::new(),
            keep,
            overflowed: false,
        };
        write_object(arguments, &mut tee).ok()?;
        let detail = match (mode, tee.overflowed) {
            (AuditArguments::Full, false) => Detail::Full(String::from_utf8(tee.kept).ok()?),
            (AuditArguments::Full, true) => Detail::Truncated,
            _ => Detail::Digest,
        };
        Some(Self {
            sha256: hex::encode(tee.hasher.finalize()),
            detail,
        })
    }

    pub(super) fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The arguments, when `full` captured them.
    pub(super) fn full(&self) -> Option<&str> {
        match &self.detail {
            Detail::Full(text) => Some(text),
            _ => None,
        }
    }

    /// `Some(true)` when `full` was requested and the arguments are too large.
    pub(super) fn truncated(&self) -> Option<bool> {
        matches!(self.detail, Detail::Truncated).then_some(true)
    }
}

/// Hashes everything written and keeps at most `keep` bytes of it; past that
/// the kept copy is dropped (a large file body costs only its hash).
struct Tee {
    hasher: Sha256,
    kept: Vec<u8>,
    keep: usize,
    overflowed: bool,
}

impl Write for Tee {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.hasher.update(bytes);
        if self.keep > 0 && !self.overflowed {
            if bytes.len() > self.keep - self.kept.len() {
                self.overflowed = true;
                self.kept = Vec::new();
            } else {
                self.kept.extend_from_slice(bytes);
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_value(value: &Value, out: &mut impl Write) -> io::Result<()> {
    match value {
        Value::Object(map) => write_object(map, out),
        Value::Array(items) => {
            out.write_all(b"[")?;
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.write_all(b",")?;
                }
                write_value(item, out)?;
            }
            out.write_all(b"]")
        }
        scalar => serde_json::to_writer(out, scalar).map_err(io::Error::from),
    }
}

fn write_object(map: &JsonObject, out: &mut impl Write) -> io::Result<()> {
    let mut entries: Vec<(&String, &Value)> = map.iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    out.write_all(b"{")?;
    for (index, (key, value)) in entries.into_iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        serde_json::to_writer(&mut *out, key)?;
        out.write_all(b":")?;
        write_value(value, out)?;
    }
    out.write_all(b"}")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> JsonObject {
        let Value::Object(map) = value else {
            panic!("object");
        };
        map
    }

    fn capture(mode: AuditArguments, value: Value) -> Arguments {
        Arguments::capture(mode, &object(value)).unwrap()
    }

    #[test]
    fn digest_is_over_canonical_json_independent_of_key_order() {
        let first = capture(
            AuditArguments::Digest,
            json!({"host": "web1", "argv": ["ls", "-l"], "nested": {"b": 1, "a": [{"y": 2, "x": 1}]}}),
        );
        let second = capture(
            AuditArguments::Digest,
            json!({"nested": {"a": [{"x": 1, "y": 2}], "b": 1}, "argv": ["ls", "-l"], "host": "web1"}),
        );
        assert_eq!(first.sha256(), second.sha256());
        let canonical =
            r#"{"argv":["ls","-l"],"host":"web1","nested":{"a":[{"x":1,"y":2}],"b":1}}"#;
        assert_eq!(first.sha256(), hex::encode(Sha256::digest(canonical)));
        assert_eq!(first.sha256().len(), 64);
        // Array order and values still matter.
        let reordered = capture(
            AuditArguments::Digest,
            json!({"host": "web1", "argv": ["-l", "ls"], "nested": {"b": 1, "a": [{"y": 2, "x": 1}]}}),
        );
        assert_ne!(first.sha256(), reordered.sha256());
        assert!(first.full().is_none() && first.truncated().is_none());
    }

    #[test]
    fn full_keeps_the_canonical_text_and_agrees_with_the_digest() {
        let value = json!({"b": "é\n\"quoted\"", "a": null, "c": [1, 2.5, true]});
        let full = capture(AuditArguments::Full, value.clone());
        let digest = capture(AuditArguments::Digest, value);
        let text = full.full().unwrap();
        assert_eq!(text, r#"{"a":null,"b":"é\n\"quoted\"","c":[1,2.5,true]}"#);
        assert_eq!(full.sha256(), hex::encode(Sha256::digest(text)));
        assert_eq!(full.sha256(), digest.sha256());
        assert!(full.truncated().is_none());
    }

    #[test]
    fn oversized_full_arguments_keep_only_the_digest_and_the_flag() {
        let big = "x".repeat(MAX_RECORD_BYTES);
        let full = capture(AuditArguments::Full, json!({"content": big}));
        assert!(full.full().is_none());
        assert_eq!(full.truncated(), Some(true));
        let digest = capture(AuditArguments::Digest, json!({"content": big}));
        assert_eq!(full.sha256(), digest.sha256());
        // Exactly at the capture limit still counts as kept.
        let exact = MAX_RECORD_BYTES - r#"{"content":""}"#.len();
        let kept = capture(AuditArguments::Full, json!({"content": "x".repeat(exact)}));
        assert_eq!(kept.full().unwrap().len(), MAX_RECORD_BYTES);
        let over = capture(
            AuditArguments::Full,
            json!({"content": "x".repeat(exact + 1)}),
        );
        assert!(over.full().is_none());
    }

    #[test]
    fn none_captures_nothing() {
        assert!(Arguments::capture(AuditArguments::None, &object(json!({"a": 1}))).is_none());
    }
}
