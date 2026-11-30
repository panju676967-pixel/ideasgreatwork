"""
Create a .env file from .env.example with freshly generated random secrets.

Usage:
    python scripts/generate_env.py            # create .env (refuses to overwrite an existing one)
    python scripts/generate_env.py --force    # overwrite an existing .env

Standard library only. Secret values are written to .env and are NEVER printed.
"""

import argparse
import base64
import os
import re
import secrets
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_FILE = PROJECT_ROOT / ".env.example"
ENV_FILE = PROJECT_ROOT / ".env"

SECRET_NAMES = ("JWT_SECRET", "VERIFICATION_SECRET", "ENCRYPTION_KEY", "CSRF_SECRET")


def new_secret(name: str) -> str:
    if name == "ENCRYPTION_KEY":
        # Valid Fernet key: urlsafe base64 of 32 random bytes
        return base64.urlsafe_b64encode(os.urandom(32)).decode()
    return secrets.token_hex(32)


def build_env_text(example_text: str) -> tuple[str, list[str]]:
    """Return (new .env text, list of variable names that were set)."""
    values = {name: new_secret(name) for name in SECRET_NAMES}
    done: list[str] = []
    out_lines: list[str] = []
    for line in example_text.splitlines():
        match = re.match(r"^\s*([A-Z0-9_]+)\s*=", line)
        if match and match.group(1) in values:
            name = match.group(1)
            out_lines.append(f'{name}="{values[name]}"')
            done.append(name)
        else:
            out_lines.append(line)
    # Any secret missing from .env.example is appended so the result is always complete
    for name in SECRET_NAMES:
        if name not in done:
            out_lines.append(f'{name}="{values[name]}"')
            done.append(name)
    return "\n".join(out_lines) + "\n", done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate .env with fresh random secrets.")
    parser.add_argument("--force", action="store_true", help="overwrite an existing .env")
    args = parser.parse_args(argv)

    if not EXAMPLE_FILE.exists():
        print(f"ERROR: {EXAMPLE_FILE.name} not found next to the project root.", file=sys.stderr)
        return 1

    if ENV_FILE.exists() and not args.force:
        print(
            "ERROR: .env already exists and was NOT changed. "
            "Re-run with --force to overwrite it (this replaces your current secrets).",
            file=sys.stderr,
        )
        return 1

    text, names = build_env_text(EXAMPLE_FILE.read_text(encoding="utf-8"))
    # Owner-only permissions where the OS supports it
    fd = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)

    print("Success: .env created with newly generated secrets.")
    print("Variables set: " + ", ".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
