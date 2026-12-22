"""Decrypt a Rust-written recovery package with the reference `age` binary.

`crates/vault-recovery/tests/package.rs` writes `target/tmp/rust-recovery.age`
and its plaintext `target/tmp/rust-recovery.bin` during `cargo test`. This
script runs `age -d` on that package and requires the exact plaintext, then
requires a wrong passphrase to fail.

The reference `age` command (github.com/FiloSottile/age) reads a decryption
passphrase only from the terminal: `/dev/tty` on Unix, falling back to
standard input only when standard input is itself a terminal, and `CONIN$`
on Windows. It has no passphrase environment variable or flag. This script
therefore runs `age` under a pseudo-terminal from Python's standard `pty`
module, waits for the prompt, and types the passphrase into it. It runs on
Linux and macOS only. The passphrase is a public synthetic value; it never
appears in a command line or in the printed output.

Usage: python age_binary_interop.py [--age PATH] [--min-version X.Y.Z] PACKAGE
"""

import os
import re
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RUST_PASSPHRASE = b"public synthetic rust recovery passphrase"
WRONG_PASSPHRASE = b"wrong synthetic passphrase"
PROMPT = b"Enter passphrase"
TIMEOUT_SECONDS = 120


def age_version(age):
    """Return the version reported by `age --version` as a tuple."""
    text = subprocess.run(
        [age, "--version"], check=True, capture_output=True, text=True
    ).stdout.strip()
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    if not match:
        raise SystemExit(f"cannot parse the age version from {text!r}")
    return text, tuple(int(part) for part in match.groups())


def run_with_terminal(argv, passphrase):
    """Run argv under a new pseudo-terminal, type passphrase at the prompt,
    and return the exit status and the redacted terminal transcript."""
    import pty  # Unix only; imported here so the usage error is clear.

    pid, master = pty.fork()
    if pid == 0:
        try:
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)

    transcript = b""
    sent = False
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            raise SystemExit("age did not finish in time")
        ready, _, _ = select.select([master], [], [], remaining)
        if not ready:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:  # EIO once the child closes the terminal on Linux.
            chunk = b""
        if not chunk:
            break
        transcript += chunk
        if not sent and PROMPT in transcript:
            # age prints the prompt and then turns echo off; give it a moment
            # so the passphrase is not echoed back into the transcript.
            time.sleep(0.5)
            os.write(master, passphrase + b"\n")
            sent = True
    os.close(master)
    _, status = os.waitpid(pid, 0)
    if not sent:
        raise SystemExit(
            "age never prompted for a passphrase: "
            + transcript.decode("utf-8", "replace")
        )
    transcript = transcript.replace(passphrase, b"<redacted>")
    return os.waitstatus_to_exitcode(status), transcript.decode("utf-8", "replace")


def main(argv):
    age = "age"
    minimum = (1, 2, 0)
    args = list(argv)
    while args and args[0].startswith("--"):
        flag = args.pop(0)
        if flag == "--age" and args:
            age = args.pop(0)
        elif flag == "--min-version" and args:
            minimum = tuple(int(part) for part in args.pop(0).split("."))
        else:
            raise SystemExit(__doc__)
    if len(args) != 1:
        raise SystemExit(__doc__)
    if os.name != "posix":
        raise SystemExit("this check needs a Unix pseudo-terminal")

    package = Path(args[0])
    expected = package.with_suffix(".bin").read_bytes()
    text, version = age_version(age)
    if version < minimum:
        raise SystemExit(f"age {text} is older than {'.'.join(map(str, minimum))}")
    print(f"reference age binary: {text}")

    with tempfile.TemporaryDirectory() as work:
        output = Path(work) / "decrypted.bin"
        code, transcript = run_with_terminal(
            [age, "--decrypt", "--output", str(output), str(package)], RUST_PASSPHRASE
        )
        if code != 0:
            raise SystemExit(f"age -d failed with exit code {code}: {transcript}")
        if output.read_bytes() != expected:
            raise SystemExit("age -d produced different plaintext")
        output.unlink()

        code, transcript = run_with_terminal(
            [age, "--decrypt", "--output", str(output), str(package)], WRONG_PASSPHRASE
        )
        if code == 0:
            raise SystemExit("age -d accepted a wrong passphrase")
        if output.exists() and output.stat().st_size:
            raise SystemExit("age -d wrote output for a wrong passphrase")
    print("Rust-written recovery package decrypted by the reference age binary")


if __name__ == "__main__":
    main(sys.argv[1:])
