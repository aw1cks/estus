//! `estus config check`: load the configuration as the server would, offline.
//! An invalid configuration never reaches this module: loading fails first and
//! the CLI reports the error and exits 2.

use std::{path::Path, process::ExitCode};

use serde::Serialize;

use crate::config::{Config, ConfigArgs, ConfigCommand, ConfigError, Limits, Mode, PathChecks};

#[derive(Serialize)]
struct CheckReport<'a> {
    valid: bool,
    mode: Mode,
    /// Configured logical targets; `None` means callers name SSH destinations.
    targets: Option<Vec<&'a str>>,
    limits: &'a Limits,
    unchecked_paths: Vec<&'static str>,
}

pub(crate) fn run(config: &Config, args: ConfigArgs) -> ExitCode {
    let path_checks = args.path_checks();
    let ConfigCommand::Check { json, .. } = args.command;
    let mut unchecked_paths = config.unchecked_paths().to_vec();
    match path_checks {
        PathChecks::Enforce => {
            if let Err(error) = check_audit_paths(config) {
                crate::audit::emit(&error.record());
                return ExitCode::from(2);
            }
        }
        PathChecks::Skip => {
            if config.audit().file().is_some() {
                unchecked_paths.push("audit.file");
            }
            if config.audit().journald() {
                unchecked_paths.push("audit.journald");
            }
        }
    }
    let report = CheckReport {
        valid: true,
        mode: config.mode(),
        targets: config.target_names().map(Iterator::collect),
        limits: config.limits(),
        unchecked_paths,
    };
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(_) => return ExitCode::from(2),
        }
    } else {
        print_text(&report);
    }
    ExitCode::SUCCESS
}

fn check_audit_paths(config: &Config) -> Result<(), ConfigError> {
    if let Some(path) = config.audit().file() {
        check_audit_file_path(path)?;
    }
    #[cfg(target_os = "linux")]
    if config.audit().journald() {
        use std::os::unix::fs::FileTypeExt;
        let available = std::fs::symlink_metadata("/run/systemd/journal/socket")
            .is_ok_and(|metadata| metadata.file_type().is_socket());
        if !available {
            return Err(ConfigError::new(
                "audit.journald",
                "the journald socket is not available",
            ));
        }
    }
    Ok(())
}

/// Verify `audit.file` read-only so `config check` never creates files on disk.
fn check_audit_file_path(path: &Path) -> Result<(), ConfigError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(ConfigError::new("audit.file", "must be a regular file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            let parent_ok = std::fs::metadata(parent).is_ok_and(|m| m.is_dir());
            if parent_ok {
                Ok(())
            } else {
                Err(ConfigError::new(
                    "audit.file",
                    "parent directory does not exist",
                ))
            }
        }
        Err(_) => Err(ConfigError::new(
            "audit.file",
            "cannot inspect audit file path",
        )),
    }
}

fn print_text(report: &CheckReport<'_>) {
    println!("configuration is valid");
    println!(
        "mode: {}",
        match report.mode {
            Mode::Headless => "headless",
            Mode::Workstation => "workstation",
        }
    );
    match &report.targets {
        Some(targets) if targets.is_empty() => println!("targets: none"),
        Some(targets) => println!("targets: {}", targets.join(", ")),
        None => println!("targets: any SSH destination"),
    }
    if !report.unchecked_paths.is_empty() {
        println!(
            "not checked (--no-path-checks): {}",
            report.unchecked_paths.join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::check_audit_file_path;

    #[test]
    fn audit_file_check_is_read_only_and_rejects_missing_parent_or_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join("audit.jsonl");
        assert!(check_audit_file_path(&fresh).is_ok());
        assert!(!fresh.exists(), "config check must not create audit.file");

        let missing_parent = dir.path().join("missing/audit.jsonl");
        assert!(check_audit_file_path(&missing_parent).is_err());

        assert!(check_audit_file_path(dir.path()).is_err());

        #[cfg(unix)]
        {
            let target = dir.path().join("real.jsonl");
            std::fs::write(&target, "").unwrap();
            let link = dir.path().join("link.jsonl");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(check_audit_file_path(&link).is_err());
        }
    }
}
