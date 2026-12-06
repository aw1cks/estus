//! `estus config check`: load the configuration as the server would, offline.
//! An invalid configuration never reaches this module: loading fails first and
//! the CLI reports the error and exits 2.

use std::process::ExitCode;

use serde::Serialize;

use crate::config::{Config, ConfigArgs, ConfigCommand, Limits, Mode};

#[derive(Serialize)]
struct CheckReport<'a> {
    valid: bool,
    mode: Mode,
    /// Configured logical targets; `None` means callers name SSH destinations.
    targets: Option<Vec<&'a str>>,
    limits: &'a Limits,
    unchecked_paths: &'a [&'static str],
}

pub(crate) fn run(config: &Config, args: ConfigArgs) -> ExitCode {
    let ConfigCommand::Check { json, .. } = args.command;
    let report = CheckReport {
        valid: true,
        mode: config.mode(),
        targets: config.target_names().map(Iterator::collect),
        limits: config.limits(),
        unchecked_paths: config.unchecked_paths(),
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
