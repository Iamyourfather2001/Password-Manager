#!/usr/bin/env python3
"""Basic password manager with JSON storage and a master password."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

VAULT_FILE = Path("basic_vault.json")
PBKDF2_NAME = "sha256"
PBKDF2_ITERATIONS = 160_000


@dataclass
class Entry:
    entry_id: str
    service: str
    username: str
    password: str
    notes: str
    created_at: str
    updated_at: str

    @classmethod
    def new(cls, service: str, username: str, password: str, notes: str) -> "Entry":
        timestamp = datetime.utcnow().isoformat(timespec="seconds") + "Z"
        return cls(
            entry_id=secrets.token_hex(5),
            service=service,
            username=username,
            password=password,
            notes=notes,
            created_at=timestamp,
            updated_at=timestamp,
        )


def _load_vault() -> Dict[str, Any]:
    if not VAULT_FILE.exists():
        raise RuntimeError("Vault not initialized. Run `init` first.")
    try:
        return json.loads(VAULT_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Vault file is corrupted: {exc}") from exc


def _save_vault(content: Dict[str, Any]) -> None:
    VAULT_FILE.write_text(json.dumps(content, indent=2), encoding="utf-8")
    if os.name != "nt":
        os.chmod(VAULT_FILE, 0o600)


def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(PBKDF2_NAME, password.encode("utf-8"), salt, iterations)


def _prompt(secret_prompt: str) -> str:
    try:
        return getpass.getpass(secret_prompt)
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.")
        sys.exit(1)


def init_vault(force: bool) -> None:
    if VAULT_FILE.exists() and not force:
        print("Vault already exists. Use --force to overwrite it.", file=sys.stderr)
        sys.exit(1)

    master_password = _prompt("Create master password: ")
    confirm = _prompt("Confirm master password: ")
    if master_password != confirm:
        print("Master passwords do not match.", file=sys.stderr)
        sys.exit(1)
    if len(master_password) < 8:
        print("Master password must be at least 8 characters long.", file=sys.stderr)
        sys.exit(1)

    salt = secrets.token_bytes(16)
    master_hash = _derive(master_password, salt, PBKDF2_ITERATIONS)

    vault = {
        "master": {
            "salt": base64.b64encode(salt).decode("ascii"),
            "hash": base64.b64encode(master_hash).decode("ascii"),
            "iterations": PBKDF2_ITERATIONS,
        },
        "entries": [],
    }
    _save_vault(vault)
    print(f"Vault created at {VAULT_FILE.resolve()}")


def _verify_master(vault: Dict[str, Any]) -> None:
    password = _prompt("Master password: ")
    metadata = vault.get("master")
    if not metadata:
        raise RuntimeError("Vault metadata missing. Re-initialize with `init --force`.")

    salt = base64.b64decode(metadata["salt"])
    expected = base64.b64decode(metadata["hash"])
    candidate = _derive(password, salt, metadata["iterations"])
    if not hmac.compare_digest(candidate, expected):
        raise RuntimeError("Incorrect master password.")


def add_entry(args: argparse.Namespace) -> None:
    vault = _load_vault()
    _verify_master(vault)

    password = args.password or _prompt("Password for this entry: ")
    entry = Entry.new(
        service=args.service,
        username=args.username,
        password=password,
        notes=args.notes or "",
    )
    vault.setdefault("entries", []).append(asdict(entry))
    _save_vault(vault)
    print(f"Added entry {entry.entry_id} for service '{entry.service}'.")


def list_entries(args: argparse.Namespace) -> None:
    vault = _load_vault()
    _verify_master(vault)
    entries = vault.get("entries", [])
    if not entries:
        print("No entries stored yet.")
        return
    for item in entries:
        print(f"{item['entry_id']} :: {item['service']} (username: {item['username']})")


def show_entry(args: argparse.Namespace) -> None:
    vault = _load_vault()
    _verify_master(vault)
    entry = next((e for e in vault.get("entries", []) if e["entry_id"] == args.entry_id), None)
    if not entry:
        print("Entry not found.", file=sys.stderr)
        sys.exit(1)
    print(f"Service  : {entry['service']}")
    print(f"Username : {entry['username']}")
    print(f"Password : {entry['password']}")
    print(f"Notes    : {entry['notes'] or '-'}")
    print(f"Created  : {entry['created_at']}")
    print(f"Updated  : {entry['updated_at']}")


def delete_entry(args: argparse.Namespace) -> None:
    vault = _load_vault()
    _verify_master(vault)
    before = len(vault.get("entries", []))
    vault["entries"] = [e for e in vault.get("entries", []) if e["entry_id"] != args.entry_id]
    if len(vault["entries"]) == before:
        print("Entry not found.", file=sys.stderr)
        sys.exit(1)
    _save_vault(vault)
    print(f"Deleted entry {args.entry_id}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Basic password manager (plaintext storage).")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Initialize a new vault.")
    init_parser.add_argument("--force", action="store_true", help="Overwrite existing vault file.")
    init_parser.set_defaults(func=lambda ns: init_vault(force=ns.force))

    add_parser = subparsers.add_parser("add", help="Add a password entry.")
    add_parser.add_argument("--service", required=True)
    add_parser.add_argument("--username", required=True)
    add_parser.add_argument("--password", help="Password (omit to be prompted securely).")
    add_parser.add_argument("--notes", help="Any notes for this entry.")
    add_parser.set_defaults(func=add_entry)

    list_parser = subparsers.add_parser("list", help="List stored entries.")
    list_parser.set_defaults(func=list_entries)

    show_parser = subparsers.add_parser("show", help="Show full details for an entry.")
    show_parser.add_argument("entry_id")
    show_parser.set_defaults(func=show_entry)

    delete_parser = subparsers.add_parser("delete", help="Remove an entry.")
    delete_parser.add_argument("entry_id")
    delete_parser.set_defaults(func=delete_entry)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
