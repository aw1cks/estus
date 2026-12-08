//! Process and call identifiers: random (version 4) UUIDs in lowercase
//! hyphenated text, kept as a fixed array so they copy, never allocate and can
//! sit in span extensions.

use std::{
    fmt,
    sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const LEN: usize = 36;
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Id([u8; LEN]);

impl Id {
    fn v4(mut bytes: [u8; 16]) -> Self {
        bytes[6] = bytes[6] & 0x0f | 0x40;
        bytes[8] = bytes[8] & 0x3f | 0x80;
        let mut text = [b'-'; LEN];
        let mut at = 0;
        for (index, byte) in bytes.into_iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                at += 1;
            }
            text[at] = HEX[usize::from(byte >> 4)];
            text[at + 1] = HEX[usize::from(byte & 0x0f)];
            at += 2;
        }
        Self(text)
    }

    /// A fresh identifier from the operating system's entropy.
    pub(crate) fn random() -> Option<Self> {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).ok()?;
        Some(Self::v4(bytes))
    }

    /// A call identifier. If the entropy source fails, a clock, OS process id
    /// and counter still keep identifiers distinct within this machine; the
    /// call must run and be audited either way.
    pub(crate) fn call() -> Self {
        static FALLBACK: AtomicU32 = AtomicU32::new(0);
        Self::random().unwrap_or_else(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos() as u64);
            let mut bytes = [0_u8; 16];
            bytes[..8].copy_from_slice(&nanos.to_be_bytes());
            bytes[8..12].copy_from_slice(&std::process::id().to_be_bytes());
            bytes[12..].copy_from_slice(&FALLBACK.fetch_add(1, Ordering::Relaxed).to_be_bytes());
            Self::v4(bytes)
        })
    }

    /// The identifier of this server process, fixed for its lifetime.
    pub(crate) fn process() -> Self {
        static PROCESS: LazyLock<Id> = LazyLock::new(Id::call);
        *PROCESS
    }

    /// Accepts exactly the lowercase hyphenated v4 UUID text this type produces;
    /// used to read a span field back while preserving the JSON-safe invariant.
    pub(super) fn from_text(text: &str) -> Option<Self> {
        let bytes: [u8; LEN] = text.as_bytes().try_into().ok()?;
        let hyphens =
            bytes[8] == b'-' && bytes[13] == b'-' && bytes[18] == b'-' && bytes[23] == b'-';
        let hex = bytes.iter().enumerate().all(|(index, &byte)| {
            matches!(index, 8 | 13 | 18 | 23) || matches!(byte, b'0'..=b'9' | b'a'..=b'f')
        });
        if !hyphens || !hex || bytes[14] != b'4' || !matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        {
            return None;
        }
        Some(Self(bytes))
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_v4(text: &str) -> bool {
        let groups: Vec<_> = text.split('-').map(str::len).collect();
        groups == [8, 4, 4, 4, 12]
            && text
                .bytes()
                .all(|b| b == b'-' || b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && text.as_bytes()[14] == b'4'
            && matches!(text.as_bytes()[19], b'8' | b'9' | b'a' | b'b')
    }

    #[test]
    fn identifiers_are_distinct_lowercase_v4_uuids() {
        let first = Id::call();
        let second = Id::call();
        assert!(is_v4(first.as_str()), "{first}");
        assert!(is_v4(second.as_str()), "{second}");
        assert_ne!(first, second);
        assert_eq!(Id::process(), Id::process());
        assert_eq!(
            Id::v4([0xff; 16]).as_str(),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
    }

    #[test]
    fn from_text_validates_lowercase_v4_uuid_grammar() {
        let id = Id::call();
        assert_eq!(Id::from_text(id.as_str()), Some(id));
        assert_eq!(Id::from_text(&id.as_str()[1..]), None);
        assert_eq!(Id::from_text(""), None);
        // Wrong version / variant / uppercase / JSON injection of length 36 are rejected.
        assert_eq!(Id::from_text(&id.as_str().to_ascii_uppercase()), None);
        assert_eq!(Id::from_text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), None);
        assert_eq!(
            Id::from_text("bad\"}\n{\"forged\":true,\"padding\":\"1234"),
            None
        );
        assert_eq!(Id::from_text("ffffffff-ffff-3fff-bfff-ffffffffffff"), None);
        assert_eq!(Id::from_text("ffffffff-ffff-4fff-0fff-ffffffffffff"), None);
    }
}
