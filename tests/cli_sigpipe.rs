#![cfg(unix)]
//! Integration tests verifying Unix `SIGPIPE` / `BrokenPipe` handling across CLI vs daemon modes.

use std::{
    io::pipe,
    os::unix::process::ExitStatusExt as _,
    process::{Command, Stdio},
};

#[test]
fn cli_broken_pipe_exits_via_sigpipe_without_abort() {
    let (reader, writer) = pipe().expect("create pipe");
    drop(reader);

    let output = Command::new(env!("CARGO_BIN_EXE_keelscaled"))
        .arg("help")
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn keelscaled help");

    assert_eq!(output.status.signal(), Some(libc::SIGPIPE));
    assert_ne!(output.status.signal(), Some(libc::SIGABRT));
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr on SIGPIPE, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn daemon_help_broken_pipe_exits_zero_and_keeps_sig_ign() {
    let (reader, writer) = pipe().expect("create pipe");
    drop(reader);

    let output = Command::new(env!("CARGO_BIN_EXE_keelscaled"))
        .arg("--help")
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn keelscaled --help");

    assert_eq!(output.status.code(), Some(0));
    assert_ne!(output.status.signal(), Some(libc::SIGPIPE));
    assert_ne!(output.status.signal(), Some(libc::SIGABRT));
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr on daemon --help broken pipe, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn derper_help_broken_pipe_exits_zero_and_keeps_sig_ign() {
    let (reader, writer) = pipe().expect("create pipe");
    drop(reader);

    let output = Command::new(env!("CARGO_BIN_EXE_keelscaled"))
        .args(["derper", "--help"])
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn keelscaled derper --help");

    assert_eq!(output.status.code(), Some(0));
    assert_ne!(output.status.signal(), Some(libc::SIGPIPE));
    assert_ne!(output.status.signal(), Some(libc::SIGABRT));
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr on derper --help broken pipe, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
