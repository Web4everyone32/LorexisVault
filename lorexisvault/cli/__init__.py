"""``lvault``, the command-line client.

It parses arguments, reads secrets from protected prompts or standard input,
and maps typed failures to documented exit codes. Each command authenticates
on its own; no session outlives a command. Nothing here needs the desktop
application.
"""
