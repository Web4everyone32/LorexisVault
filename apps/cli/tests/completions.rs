//! `lvault completions`: every script names every command, hides test-only
//! options, and parses in its shell where that shell is installed.
//!
//! A syntax check whose shell is missing prints `NOT RUN` and returns; it is
//! not evidence that the script parses. The bash, zsh, and fish checks run
//! only on Unix, because `bash` on Windows may be the WSL launcher.
//!
//! With `LVAULT_REQUIRE_INTERACTIVE_CHECKS=1` every such skip fails the test
//! instead, so CI cannot pass without running the check. A missing fish may
//! still be skipped (and reported) when `LVAULT_ALLOW_MISSING_FISH=1` is also
//! set.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// What a skipped check does.
#[derive(Debug, PartialEq, Eq)]
enum Skip {
    /// Print `NOT RUN` and pass.
    Report,
    /// Fail, because the environment requires the check.
    Fail,
}

/// Decide what a skip does from the two environment values. `fish` marks
/// a missing fish, which `LVAULT_ALLOW_MISSING_FISH=1` may excuse.
fn skip_policy(require: Option<&OsStr>, allow_fish: Option<&OsStr>, fish: bool) -> Skip {
    let on = |value: Option<&OsStr>| value == Some(OsStr::new("1"));
    if on(require) && !(fish && on(allow_fish)) {
        Skip::Fail
    } else {
        Skip::Report
    }
}

/// Report a skipped check on the real standard error, which the test
/// harness does not capture, so a skip is visible in normal test output and
/// is never mistaken for a pass; or fail if the environment requires it.
fn not_run(message: &str, fish: bool) {
    use std::io::Write as _;
    let require = std::env::var_os("LVAULT_REQUIRE_INTERACTIVE_CHECKS");
    let allow_fish = std::env::var_os("LVAULT_ALLOW_MISSING_FISH");
    match skip_policy(require.as_deref(), allow_fish.as_deref(), fish) {
        Skip::Fail => panic!("NOT RUN: {message}; LVAULT_REQUIRE_INTERACTIVE_CHECKS=1 requires it"),
        Skip::Report => {
            let _ = writeln!(std::io::stderr(), "NOT RUN: {message}");
        }
    }
}

#[test]
fn required_checks_fail_instead_of_skipping() {
    let one = Some(OsStr::new("1"));
    assert_eq!(skip_policy(None, None, false), Skip::Report);
    assert_eq!(
        skip_policy(Some(OsStr::new("0")), None, false),
        Skip::Report
    );
    assert_eq!(skip_policy(one, None, false), Skip::Fail);
    assert_eq!(skip_policy(one, None, true), Skip::Fail);
    assert_eq!(skip_policy(one, one, true), Skip::Report);
    // The fish allowance never excuses another check.
    assert_eq!(skip_policy(one, one, false), Skip::Fail);
}

const COMMANDS: [&str; 26] = [
    "init",
    "unlock",
    "lock",
    "status",
    "add",
    "get",
    "list",
    "search",
    "edit",
    "remove",
    "trash",
    "untrash",
    "empty-trash",
    "history",
    "duplicates",
    "generate",
    "backup",
    "export",
    "verify-package",
    "restore",
    "change-password",
    "rotate-key",
    "config",
    "doctor",
    "completions",
    "version",
];

const SHELLS: [&str; 4] = ["bash", "zsh", "fish", "powershell"];

fn lvault(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lvault"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run the built lvault executable")
}

fn script(shell: &str) -> String {
    let output = lvault(&["completions", shell]);
    assert_eq!(output.status.code(), Some(0), "{shell}");
    assert!(output.stderr.is_empty(), "{shell}");
    String::from_utf8(output.stdout).expect("UTF-8 script")
}

/// Write the script for `shell` to a fresh file and return its path.
fn script_file(shell: &str, extension: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lvault-completions");
    std::fs::create_dir_all(&dir).expect("create the script directory");
    let path = dir.join(format!("lvault.{extension}"));
    std::fs::write(&path, script(shell)).expect("write the script");
    path
}

/// Run a syntax checker. `None` means the checker is not installed.
#[cfg_attr(not(unix), allow(dead_code))]
fn check(program: &str, args: &[&std::ffi::OsStr]) -> Option<Output> {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => Some(output),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("run {program}: {error}"),
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn expect_parses(shell: &str, program: &str, flag: &str, extension: &str) {
    let path = script_file(shell, extension);
    match check(program, &[flag.as_ref(), path.as_os_str()]) {
        None => not_run(
            &format!("{program} is not installed; {shell} syntax unchecked"),
            shell == "fish",
        ),
        Some(output) => assert!(
            output.status.success(),
            "{program} {flag} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

#[test]
fn every_script_offers_every_command_and_hides_test_options() {
    for shell in SHELLS {
        let text = script(shell);
        for command in COMMANDS {
            assert!(text.contains(command), "{shell} misses {command}");
        }
        for option in [
            "--vault",
            "--passphrase-stdin",
            "--show-password",
            "--favorites",
        ] {
            assert!(
                text.contains(option) || text.contains(option.trim_start_matches('-')),
                "{shell} misses {option}"
            );
        }
        assert!(
            !text.contains("kdf-profile"),
            "{shell} shows a hidden option"
        );
        assert!(text.contains("lvault"), "{shell}");
    }
    assert!(script("bash").contains("complete -o bashdefault -o default -F _lvault lvault"));
    assert!(script("zsh").starts_with("#compdef lvault\n"));
    assert!(script("fish").contains("complete -c lvault -n __fish_use_subcommand -a init"));
    assert!(
        script("powershell").contains("Register-ArgumentCompleter -Native -CommandName lvault")
    );
}

#[test]
fn completions_rejects_unknown_or_missing_shells_without_echo() {
    const SECRET: &str = "synthetic-shell-name";
    for args in [
        &["completions"][..],
        &["completions", SECRET],
        &["completions", "bash", "zsh"],
        &["completions", "--vault"],
    ] {
        let output = lvault(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(SECRET));
    }
}

#[cfg(unix)]
#[test]
fn bash_script_parses() {
    expect_parses("bash", "bash", "-n", "bash");
}

#[cfg(unix)]
#[test]
fn zsh_script_parses() {
    expect_parses("zsh", "zsh", "-n", "zsh");
}

#[cfg(unix)]
#[test]
fn fish_script_parses() {
    expect_parses("fish", "fish", "--no-execute", "fish");
}

#[cfg(not(unix))]
#[test]
fn posix_shell_scripts_are_not_checked_here() {
    not_run("bash, zsh, and fish syntax checks run only on Unix", false);
}

/// Parse the PowerShell script, then load it and ask PowerShell itself to
/// complete `lvault` command lines.
#[test]
fn powershell_script_parses_and_completes() {
    let program = if cfg!(windows) { "powershell" } else { "pwsh" };
    let path = script_file("powershell", "ps1");
    let bin_dir = Path::new(env!("CARGO_BIN_EXE_lvault"))
        .parent()
        .unwrap()
        .to_path_buf();
    let probe = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $errors = $null\n\
         [System.Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$null, [ref]$errors) | Out-Null\n\
         if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ $_.Message }}; exit 3 }}\n\
         $env:PATH = '{bin}' + [System.IO.Path]::PathSeparator + $env:PATH\n\
         Get-Content -Raw -LiteralPath '{script}' | Invoke-Expression\n\
         foreach ($line in @('lvault versi', 'lvault list --fav', 'lvault --vault x.lvault rot', 'lvault completions po')) {{\n\
             $result = TabExpansion2 -inputScript $line -cursorColumn $line.Length\n\
             Write-Output (($result.CompletionMatches | ForEach-Object {{ $_.CompletionText }}) -join ',')\n\
         }}\n",
        script = path.display().to_string().replace('\'', "''"),
        bin = bin_dir.display().to_string().replace('\'', "''"),
    );
    // -EncodedCommand avoids both quoting and script-file execution policy.
    let output = match Command::new(program)
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand"])
        .arg(encode_command(&probe))
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            not_run(
                &format!("{program} is not installed; PowerShell script unchecked"),
                false,
            );
            return;
        }
        Err(error) => panic!("run {program}: {error}"),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    assert_eq!(
        lines,
        ["version", "--favorites", "rotate-key", "powershell"],
        "{stdout}"
    );
}

/// Base64 of the UTF-16LE text, as `-EncodedCommand` expects.
fn encode_command(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn encoded_command_matches_known_base64() {
    // "ab" in UTF-16LE is 61 00 62 00.
    assert_eq!(encode_command("ab"), "YQBiAA==");
    assert_eq!(encode_command("a"), "YQA=");
}
