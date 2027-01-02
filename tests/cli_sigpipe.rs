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

#[cfg(feature = "derper")]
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

#[cfg(not(feature = "derper"))]
#[test]
fn derper_subcommand_exits_code_2_when_built_without_derper_feature() {
    use std::os::unix::process::CommandExt as _;

    for use_busybox_argv0 in [false, true] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_keelscaled"));
        if use_busybox_argv0 {
            cmd.arg0("keel-derper").arg("--help");
        } else {
            cmd.args(["derper", "--help"]);
        }
        let output = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn keelscaled derper without derper feature");

        assert_eq!(
            output.status.code(),
            Some(2),
            "derper invocation (argv0_mode={use_busybox_argv0}) without 'derper' feature must exit with code 2"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("built without 'derper' feature"),
            "stderr must explain missing 'derper' feature, got: {stderr}"
        );
    }
}
