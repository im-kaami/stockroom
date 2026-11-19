"""Offline helper for sign-in accounts. It never opens a database connection.

    hash [--username NAME]    read a password on standard input, print ONLY its Argon2id hash

Standard output carries nothing but the hash and a newline, so the output can be captured
directly. Problems go to standard error with a non-zero exit status, and the password is never
echoed. The administrator stores the hash in public.app_users.password_hash.

Piping a password from a terminal: send it as UTF-8 with a single trailing newline
(PowerShell 5.1 pipes may alter non-ASCII characters; prefer a file redirect or an ASCII password).
With no pipe, the password is requested twice without echo.
"""
import argparse
import getpass
import sys

from auth import hash_password, password_problem


def read_password() -> str:
    if sys.stdin.isatty():
        first = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != first:
            raise SystemExit("error: the passwords do not match")
        return first
    raw = sys.stdin.buffer.read()
    try:
        # utf-8-sig drops a byte-order mark that some shells prepend to piped text.
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SystemExit("error: the password must be UTF-8 text") from None
    # Remove exactly one line ending added by echo/Write-Output; other whitespace is part of the password.
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    return text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    hash_command = commands.add_parser("hash", help="print the Argon2id hash of a password read from stdin")
    hash_command.add_argument("--username", help="reject a password equal to this username")
    arguments = parser.parse_args(argv)

    password = read_password()
    problem = password_problem(password, arguments.username)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2
    sys.stdout.write(hash_password(password) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
