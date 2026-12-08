#![no_main]

use std::net::IpAddr;

use estus::internal::{audit, confirmation, profiles};
use libfuzzer_sys::fuzz_target;
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_INPUT_BYTES: usize = 8192;

#[derive(Deserialize)]
enum Fixture {
    HostPattern {
        pattern: String,
        candidate: String,
    },
    Destination {
        destination: String,
    },
    AuditFraming {
        id: String,
        event: String,
        host: String,
        raw_line: String,
    },
    Prompt {
        language: String,
        text: String,
    },
}

fn has_unsafe_control(text: &str, allow_newlines: bool) -> bool {
    text.chars().any(|ch| {
        let code = ch as u32;
        if allow_newlines && matches!(ch, '\n' | '\t') {
            return false;
        }
        code <= 0x1F
            || (0x7F..=0x9F).contains(&code)
            ||
            matches!(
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
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(fixture) = serde_json::from_slice::<Fixture>(data) else {
        return;
    };
    match fixture {
        Fixture::HostPattern { pattern, candidate } => {
            let valid = profiles::validate_host_pattern(&pattern);
            let matched_lower = profiles::glob_match(&pattern, &candidate.to_ascii_lowercase());
            let matched_upper = profiles::glob_match(&pattern, &candidate.to_ascii_uppercase());
            assert_eq!(
                matched_lower, matched_upper,
                "glob_match must be ASCII case-insensitive"
            );
            if valid && !pattern.contains('*') && !pattern.contains('?') && !pattern.contains('[') {
                assert!(
                    profiles::glob_match(&pattern, &pattern),
                    "literal valid pattern must match itself"
                );
            }
        }
        Fixture::Destination { destination } => {
            let stripped = profiles::strip_ssh_user(&destination);
            let expected_ip = stripped
                .split('%')
                .next()
                .unwrap_or(stripped)
                .parse::<IpAddr>()
                .is_ok();
            assert_eq!(profiles::is_ip_destination(&destination), expected_ip);
        }
        Fixture::AuditFraming {
            id,
            event,
            host,
            raw_line,
        } => {
            let id_valid = audit::valid_id(&id);
            if id_valid {
                let record = serde_json::to_vec(&json!({
                    "event": event,
                    "host": host,
                }))
                .unwrap();
                if let Some(framed) = audit::with_ids(&record, &id, Some(&id)) {
                    let parsed: Value = serde_json::from_slice(&framed)
                        .expect("valid Id spliced by with_ids must produce valid JSON");
                    assert_eq!(parsed["process_id"], id);
                    assert_eq!(parsed["call_id"], id);
                }
            }
            let datagram = audit::journal_datagram(raw_line.as_bytes());
            assert!(datagram.starts_with(b"SYSLOG_IDENTIFIER=estus\nPRIORITY=6\nMESSAGE"));
            assert!(datagram.ends_with(b"\n"));
        }
        Fixture::Prompt { language, text } => {
            let span = confirmation::code_span(&text);
            assert!(
                !has_unsafe_control(&span, false),
                "code_span leaked control/bidi/newline: {span:?}"
            );
            assert!(span.starts_with('`') && span.ends_with('`'));
            let block = confirmation::fenced(&language, &text);
            assert!(
                !has_unsafe_control(&block, true),
                "fenced leaked unsafe control/bidi: {block:?}"
            );
        }
    }
});
