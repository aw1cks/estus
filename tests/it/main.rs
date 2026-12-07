//! The integration suites, built as one test binary. Each suite is a module;
//! filter by module path, for example `cargo test --test it ssh_local_files::`.
#![cfg(unix)]

#[path = "../support/isolated.rs"]
mod isolated;
#[path = "../support/payload.rs"]
mod payload;
#[path = "../support/replace_relay.rs"]
mod replace_relay;
#[path = "../support/ssh_local.rs"]
mod sshl;
#[path = "../support/stdio.rs"]
mod stdio;
#[path = "../support/mod.rs"]
mod support;

mod bundle_cli;
mod catalog_cli;
mod catalog_distribution;
mod controller;
mod deployment_boundary;
mod doctor;
mod payloads;
mod progress;
mod sftp_protocol;
mod ssh_e2e;
mod ssh_local_exec;
mod ssh_local_files;
mod ssh_local_output;
mod ssh_local_payload;
mod ssh_local_quarantine;
mod stdio_auth;
mod stdio_catalog;
mod stdio_confirmation;
mod stdio_controller;
mod stdio_exec;
mod stdio_files;
mod stdio_output;
mod stdio_policy;
mod stdio_protocol;
mod stdio_tools;
mod wheel;
