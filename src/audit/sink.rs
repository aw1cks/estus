//! Sinks and the writer thread. Only this thread writes; request threads never
//! touch a sink.

use std::{
    borrow::Cow,
    fs::File,
    io::{self, Write},
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::Ordering,
        mpsc::{Receiver, SyncSender},
    },
    thread::JoinHandle,
};

use serde::Deserialize;

use super::{
    id::Id,
    queue::{Delivery, Message},
};

#[cfg(target_os = "linux")]
const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

pub(super) enum Sink {
    Stderr,
    File(File),
    #[cfg(target_os = "linux")]
    Journald(std::os::unix::net::UnixDatagram),
    #[cfg(test)]
    Buffer {
        lines: Vec<Vec<u8>>,
        fail_next: usize,
    },
}

impl Sink {
    /// Append-only, created owner-only, regular files only (never follows symlinks).
    /// Opened without blocking so a FIFO cannot hang startup; the metadata check
    /// below rejects non-regular files and reports whether an existing file is
    /// world-accessible (`mode & 0o007 != 0`).
    pub(super) fn file(path: &Path) -> Result<(Self, bool), &'static str> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW);
            options
                .open(path)
                .map_err(|_| "cannot open the audit file for appending")?
        };
        #[cfg(windows)]
        let file = crate::windows_fs::open_no_follow(&mut options, path)
            .map_err(|_| "cannot open the audit file for appending")?;
        #[cfg(not(any(unix, windows)))]
        let file = options
            .open(path)
            .map_err(|_| "cannot open the audit file for appending")?;
        match file.metadata() {
            Ok(metadata) if metadata.is_file() => {
                #[cfg(unix)]
                let world_accessible = {
                    use std::os::unix::fs::PermissionsExt;
                    (metadata.permissions().mode() & 0o007) != 0
                };
                #[cfg(not(unix))]
                let world_accessible = false;
                Ok((Self::File(file), world_accessible))
            }
            _ => Err("must be a regular file"),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn journald() -> Result<Self, &'static str> {
        use std::os::unix::{fs::FileTypeExt, net::UnixDatagram};
        let socket = std::fs::symlink_metadata(JOURNAL_SOCKET)
            .ok()
            .filter(|metadata| metadata.file_type().is_socket())
            .and_then(|_| UnixDatagram::unbound().ok())
            .ok_or("the journald socket is not available")?;
        // A full socket buffer drops the record; it must not stall the writer.
        socket
            .set_nonblocking(true)
            .map_err(|_| "the journald socket is not available")?;
        Ok(Self::Journald(socket))
    }

    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        match self {
            // Lock only while writing: CLI parsing may also use stderr.
            Self::Stderr => io::stderr().lock().write_all(line),
            Self::File(file) => file.write_all(line),
            #[cfg(target_os = "linux")]
            Self::Journald(socket) => socket
                .send_to(&journal_datagram(line), JOURNAL_SOCKET)
                .map(drop),
            #[cfg(test)]
            Self::Buffer { lines, fail_next } => {
                if *fail_next > 0 {
                    *fail_next -= 1;
                    return Err(io::Error::other("injected sink failure"));
                }
                lines.push(line.to_vec());
                Ok(())
            }
        }
    }
}

struct ActiveSink {
    sink: Sink,
    unsent_losses: u64,
}

impl ActiveSink {
    fn new(sink: Sink) -> Self {
        Self {
            sink,
            unsent_losses: 0,
        }
    }
}

#[derive(Default, Deserialize)]
struct Head<'a> {
    #[serde(borrow)]
    event: Option<Cow<'a, str>>,
    #[serde(borrow)]
    tool: Option<Cow<'a, str>>,
    #[serde(borrow)]
    host: Option<Cow<'a, str>>,
    #[serde(borrow)]
    call_id: Option<Cow<'a, str>>,
    #[serde(borrow)]
    process_id: Option<Cow<'a, str>>,
}

/// One native-protocol journal entry: the JSON line is `MESSAGE`; the ids,
/// event, tool and host are also fields so `journalctl ESTUS_CALL_ID=...` works.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_datagram(line: &[u8]) -> Vec<u8> {
    let message = line.strip_suffix(b"\n").unwrap_or(line);
    let head: Head<'_> = serde_json::from_slice(message).unwrap_or_default();
    let mut datagram = Vec::with_capacity(message.len() + 256);
    journal_field(&mut datagram, "SYSLOG_IDENTIFIER", b"estus");
    journal_field(&mut datagram, "PRIORITY", b"6");
    journal_field(&mut datagram, "MESSAGE", message);
    for (name, value) in [
        ("ESTUS_EVENT", &head.event),
        ("ESTUS_TOOL", &head.tool),
        ("ESTUS_HOST", &head.host),
        ("ESTUS_CALL_ID", &head.call_id),
        ("ESTUS_PROCESS_ID", &head.process_id),
    ] {
        if let Some(value) = value {
            journal_field(&mut datagram, name, value.as_bytes());
        }
    }
    datagram
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn journal_field(datagram: &mut Vec<u8>, name: &str, value: &[u8]) {
    datagram.extend_from_slice(name.as_bytes());
    if value.contains(&b'\n') {
        // Values with a newline use the length-prefixed form.
        datagram.push(b'\n');
        datagram.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        datagram.push(b'=');
    }
    datagram.extend_from_slice(value);
    datagram.push(b'\n');
}

pub(super) fn spawn(
    receiver: Receiver<Message>,
    delivery: Arc<Delivery>,
    sinks: Arc<Mutex<Vec<Sink>>>,
    finished: SyncSender<()>,
) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("estus-diagnostics".into())
        .spawn(move || {
            run(&receiver, &delivery, &sinks);
            let _ = finished.send(());
        })
}

fn run(receiver: &Receiver<Message>, delivery: &Delivery, pending: &Mutex<Vec<Sink>>) {
    let process = Id::process();
    let mut active = vec![ActiveSink::new(Sink::Stderr)];
    let mut next = receiver.recv().ok();
    while let Some(message) = next {
        for sink in pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            active.push(ActiveSink::new(sink));
        }
        let record_line = match &message {
            Message::Record(record) => Some(record.line.as_slice()),
            Message::Wake => None,
        };
        let queue_drops = delivery.dropped.swap(0, Ordering::Relaxed);
        deliver_step(&mut active, record_line, queue_drops, process);
        if active.is_empty() {
            break;
        }
        next = if delivery.closing.load(Ordering::Acquire) {
            receiver.try_recv().ok()
        } else {
            receiver.recv().ok()
        };
    }
}

/// Deliver one record and any accumulated losses per sink.
///
/// Each sink tracks its own unsent drop count so a transient failure on one
/// durable sink (such as ENOSPC or EAGAIN) neither loses previous counts nor
/// emits spurious `diagnostic_loss` records to other healthy sinks.
fn deliver_step(
    active: &mut Vec<ActiveSink>,
    record_line: Option<&[u8]>,
    queue_drops: u64,
    process: Id,
) {
    if queue_drops != 0 {
        for entry in active.iter_mut() {
            entry.unsent_losses = entry.unsent_losses.saturating_add(queue_drops);
        }
    }
    if let Some(line) = record_line {
        active.retain_mut(|entry| match entry.sink.write(line) {
            Ok(()) => true,
            Err(_) if matches!(entry.sink, Sink::Stderr) => false,
            Err(_) => {
                entry.unsent_losses = entry.unsent_losses.saturating_add(1);
                true
            }
        });
    }
    active.retain_mut(|entry| {
        if entry.unsent_losses == 0 {
            return true;
        }
        let dropped = entry.unsent_losses;
        let loss = format!(
            "{{\"event\":\"diagnostic_loss\",\"dropped_records\":{dropped},\"process_id\":\"{process}\"}}\n"
        );
        match entry.sink.write(loss.as_bytes()) {
            Ok(()) => {
                entry.unsent_losses = 0;
                true
            }
            Err(_) if matches!(entry.sink, Sink::Stderr) => false,
            Err(_) => true,
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_entry_carries_the_json_line_and_join_fields() {
        let line = br#"{"event":"start","tool":"exec_command","host":"web1","call_id":"c","process_id":"p"}"#;
        let mut line = line.to_vec();
        line.push(b'\n');
        let text = String::from_utf8(journal_datagram(&line)).unwrap();
        assert!(text.starts_with("SYSLOG_IDENTIFIER=estus\nPRIORITY=6\nMESSAGE={"));
        for field in [
            "ESTUS_EVENT=start\n",
            "ESTUS_TOOL=exec_command\n",
            "ESTUS_HOST=web1\n",
            "ESTUS_CALL_ID=c\n",
            "ESTUS_PROCESS_ID=p\n",
        ] {
            assert!(text.contains(field), "{field}");
        }
        assert_eq!(text.matches("MESSAGE=").count(), 1);
    }

    #[test]
    fn newlines_use_the_length_prefixed_form_and_absent_fields_are_omitted() {
        let mut datagram = Vec::new();
        journal_field(&mut datagram, "ESTUS_HOST", b"a\nb");
        let mut expected = b"ESTUS_HOST\n".to_vec();
        expected.extend_from_slice(&3_u64.to_le_bytes());
        expected.extend_from_slice(b"a\nb\n");
        assert_eq!(datagram, expected);
        let text = String::from_utf8(journal_datagram(b"not json\n")).unwrap();
        assert!(text.contains("MESSAGE=not json\n"));
        assert!(!text.contains("ESTUS_"));
    }

    #[test]
    fn file_sink_appends_owner_only_rejects_symlinks_and_flags_world_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        for line in [&b"{\"a\":1}\n"[..], b"{\"b\":2}\n"] {
            let Ok((mut sink, world_accessible)) = Sink::file(&path) else {
                panic!("file sink");
            };
            assert!(!world_accessible);
            sink.write(line).unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}\n{\"b\":2}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            // Symlinks must be rejected via O_NOFOLLOW.
            let link = dir.path().join("link.jsonl");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(Sink::file(&link).is_err());

            // Group-readable (0640) is accepted without warning; world-readable (0644) flags warning.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(!Sink::file(&path).unwrap().1);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(Sink::file(&path).unwrap().1);
        }
        assert!(Sink::file(dir.path()).is_err());
        assert!(Sink::file(&dir.path().join("missing/audit.jsonl")).is_err());
    }

    #[test]
    fn per_sink_loss_accounting_preserves_counts_and_isolates_healthy_sinks() {
        let process = Id::call();
        let mut active = vec![
            ActiveSink::new(Sink::Buffer {
                lines: Vec::new(),
                fail_next: 0,
            }),
            ActiveSink::new(Sink::Buffer {
                lines: Vec::new(),
                fail_next: 2,
            }),
        ];
        // 10 queue drops + 1 record: healthy sink receives the record and
        // dropped_records=10; failing sink fails on the record (+1 => 11) and
        // fails on its diagnostic_loss write (preserving 11).
        deliver_step(&mut active, Some(b"{\"event\":\"a\"}\n"), 10, process);
        assert_eq!(active[0].unsent_losses, 0);
        assert_eq!(active[1].unsent_losses, 11);

        // Next record succeeds on both: healthy sink gets ONLY the record (no
        // spurious diagnostic_loss from sink 1); recovering sink gets the record
        // followed by dropped_records=11.
        deliver_step(&mut active, Some(b"{\"event\":\"b\"}\n"), 0, process);
        assert_eq!(active[0].unsent_losses, 0);
        assert_eq!(active[1].unsent_losses, 0);
        let Sink::Buffer { lines: healthy, .. } = &active[0].sink else {
            panic!("buffer");
        };
        let Sink::Buffer {
            lines: recovered, ..
        } = &active[1].sink
        else {
            panic!("buffer");
        };
        assert_eq!(healthy.len(), 3, "a + loss(10) + b");
        assert!(String::from_utf8_lossy(&healthy[1]).contains("\"dropped_records\":10"));
        assert_eq!(healthy[2], b"{\"event\":\"b\"}\n");
        assert_eq!(recovered.len(), 2, "b + loss(11)");
        assert_eq!(recovered[0], b"{\"event\":\"b\"}\n");
        assert!(String::from_utf8_lossy(&recovered[1]).contains("\"dropped_records\":11"));
    }
}
