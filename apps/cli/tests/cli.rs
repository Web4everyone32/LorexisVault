use std::ffi::OsStr;
use std::process::{Command, Output};

fn run_cli(args: &[impl AsRef<OsStr>]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lvault"))
        .args(args)
        .output()
        .expect("run the built lvault executable")
}

fn assert_usage_error(output: &Output) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = std::str::from_utf8(&output.stderr).expect("UTF-8 usage error");
    assert!(stderr.contains("Unsupported arguments"));
    assert!(stderr.contains("lvault --help"));
}

#[test]
fn no_arguments_prints_help() {
    let output = run_cli(&[] as &[&str]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());

    let stdout = std::str::from_utf8(&output.stdout).expect("UTF-8 help output");
    assert!(stdout.contains("Usage: lvault"));
    assert!(stdout.contains("--help"));
    assert!(stdout.contains("--version"));
}

#[test]
fn help_flags_match_the_default_output() {
    let default_help = run_cli(&[] as &[&str]);
    for flag in ["--help", "-h"] {
        let output = run_cli(&[flag]);
        assert!(output.status.success(), "{flag}");
        assert!(output.stderr.is_empty(), "{flag}");
        assert_eq!(output.stdout, default_help.stdout, "{flag}");
    }
}

#[test]
fn version_flags_print_the_package_version() {
    for flag in ["--version", "-V"] {
        let output = run_cli(&[flag]);
        assert!(output.status.success(), "{flag}");
        assert!(output.stderr.is_empty(), "{flag}");

        let stdout = std::str::from_utf8(&output.stdout).expect("UTF-8 version output");
        assert_eq!(
            stdout.trim_end(),
            concat!("lvault ", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn unsupported_arguments_are_rejected_without_echoing_input() {
    const SYNTHETIC_SECRET: &str = "lvault-test-only-secret";
    let output = run_cli(&[SYNTHETIC_SECRET]);
    assert_usage_error(&output);
    let stderr = std::str::from_utf8(&output.stderr).expect("UTF-8 usage error");
    assert!(!stderr.contains(SYNTHETIC_SECRET));
}

#[test]
fn supported_flags_reject_trailing_arguments() {
    for flag in ["--help", "-h", "--version", "-V"] {
        assert_usage_error(&run_cli(&[flag, "unexpected-argument"]));
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_arguments_are_usage_errors() {
    use std::os::unix::ffi::OsStrExt;

    assert_usage_error(&run_cli(&[OsStr::from_bytes(&[0xFF])]));
}
