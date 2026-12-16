//! `estus quarantine list|clear`: the operator's offline path to the durable
//! target quarantine records in `[quarantine].state_dir`.
//!
//! This never reaches a running server. A server keeps its in-memory gate until
//! it restarts or `change_target_quarantine_clear` clears it, so clearing a
//! record here takes effect at the next server start.

use std::{io::Write, path::Path, process::ExitCode};

use clap::{Args, Subcommand};
use serde_json::json;

use crate::{
    config::Config,
    server::admission::{StoredQuarantine, clear_stored_quarantine, stored_quarantines},
};

#[derive(Args)]
pub(crate) struct QuarantineArgs {
    #[command(subcommand)]
    pub(crate) command: QuarantineCommand,
}

#[derive(Subcommand)]
pub(crate) enum QuarantineCommand {
    /// List the persisted target quarantine records.
    List {
        /// Emit structured JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Remove the persisted quarantine record for a host. A running server
    /// keeps its in-memory gate until it restarts or the tool clears it.
    Clear {
        /// Target name exactly as the record stores it.
        host: String,
    },
}

const NOTE: &str = "A running server keeps its in-memory gate until it restarts or \
change_target_quarantine_clear clears it.";

pub(crate) fn run(config: &Config, args: QuarantineArgs) -> ExitCode {
    let Some(dir) = config.quarantine_state_dir() else {
        eprintln!(
            "error: quarantine.state_dir is not configured; records are in memory only, \
and restarting the server clears them"
        );
        return ExitCode::from(2);
    };
    if let Err(error) = crate::audit::configure(config.audit()) {
        eprintln!("error: {error}");
        return ExitCode::from(2);
    }
    let mut out = std::io::stdout().lock();
    match execute(dir, args.command, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(
    dir: &Path,
    command: QuarantineCommand,
    out: &mut impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        QuarantineCommand::List { json } => {
            let records = stored_quarantines(dir)?;
            if json {
                let items: Vec<_> = records.iter().map(record_json).collect();
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"quarantines": items, "note": NOTE}))?
                )?;
            } else if records.is_empty() {
                writeln!(out, "no persisted quarantine records")?;
            } else {
                for record in &records {
                    writeln!(
                        out,
                        "{}\tcause={}\tauthority={}\texecutor={}",
                        record.host, record.cause, record.authority, record.executor
                    )?;
                }
                writeln!(out, "{NOTE}")?;
            }
        }
        QuarantineCommand::Clear { host } => match clear_stored_quarantine(dir, &host)? {
            Some(previous) => {
                crate::audit::target_quarantine(
                    "cleared_offline",
                    &previous.host,
                    Some(&previous.authority),
                    Some(previous.executor),
                    previous.cause,
                );
                writeln!(out, "cleared the persisted quarantine record for {host}")?;
                writeln!(out, "{NOTE}")?;
            }
            None => writeln!(out, "no persisted quarantine record for {host}")?,
        },
    }
    Ok(())
}

fn record_json(record: &StoredQuarantine) -> serde_json::Value {
    json!({
        "host": record.host,
        "cause": record.cause,
        "authority": record.authority,
        "executor": record.executor,
    })
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn write_record(dir: &Path, host: &str) {
        use sha2::{Digest, Sha256};
        let stem = hex::encode(Sha256::digest(host.as_bytes()));
        let body = json!({
            "schema": 1, "host": host, "authority": "ordinary",
            "executor": "native_shell", "cause": "worker_lost",
        });
        let path = dir.join(format!("{stem}.json"));
        std::fs::write(&path, body.to_string()).unwrap();
    }

    fn run_command(dir: &Path, command: QuarantineCommand) -> String {
        let mut out = Vec::new();
        execute(dir, command, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn list_and_clear_round_trip_and_clearing_an_unknown_host_is_a_no_op() {
        let dir = private_dir();
        let empty = run_command(dir.path(), QuarantineCommand::List { json: false });
        assert!(empty.contains("no persisted quarantine records"), "{empty}");

        write_record(dir.path(), "alpha");
        write_record(dir.path(), "beta");
        let listed = run_command(dir.path(), QuarantineCommand::List { json: true });
        let value: serde_json::Value = serde_json::from_str(&listed).unwrap();
        assert_eq!(value["quarantines"][0]["host"], "alpha");
        assert_eq!(value["quarantines"][1]["cause"], "worker_lost");

        let missing = run_command(
            dir.path(),
            QuarantineCommand::Clear {
                host: "gamma".into(),
            },
        );
        assert!(
            missing.contains("no persisted quarantine record"),
            "{missing}"
        );
        assert_eq!(stored_quarantines(dir.path()).unwrap().len(), 2);

        let cleared = run_command(
            dir.path(),
            QuarantineCommand::Clear {
                host: "alpha".into(),
            },
        );
        assert!(cleared.contains("cleared the persisted"), "{cleared}");
        let left = stored_quarantines(dir.path()).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].host, "beta");
    }
}
