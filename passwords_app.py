#!/usr/bin/env python3
"""Minimal password storage CLI with username/password login and encrypted vault.

The vault uses a PBKDF2-derived key to drive a simple stream cipher (HMAC-SHA256
keystream + HMAC authentication). This improves over plaintext storage but is
not a substitute for a vetted cryptography library."""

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

VAULT_PATH = Path("passwords_vault.json")
PBKDF2_HASH_NAME = "sha256"
PBKDF2_ITERATIONS = 150_000


@dataclass
class PasswordEntry:
    entry_id: str
    service: str
    username: str
    password: str
    notes: str
    created_at: str
    updated_at: str

    @classmethod
    def new(cls, service: str, username: str, password: str, notes: str) -> "PasswordEntry":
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


def _derive_master_hash(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(PBKDF2_HASH_NAME, password.encode("utf-8"), salt, iterations)


def _prompt_secret(prompt: str) -> str:
    try:
        return getpass.getpass(prompt)
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.", file=sys.stderr)
        sys.exit(1)


def _read_vault() -> Dict[str, Any]:
    if not VAULT_PATH.exists():
        raise RuntimeError("Vault not initialised. Run `init` first.")
    try:
        return json.loads(VAULT_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Vault file is corrupted: {exc}") from exc


def _write_vault(data: Dict[str, Any]) -> None:
    VAULT_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    if os.name != "nt":
        os.chmod(VAULT_PATH, 0o600)


def _derive_encryption_keys(master_key: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"encryption", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"mac", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, size: int) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < size:
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:size])


def _encrypt_entries(master_key: bytes, entries: List[Dict[str, Any]]) -> Dict[str, str]:
    plaintext = json.dumps(entries, ensure_ascii=False).encode("utf-8")
    enc_key, mac_key = _derive_encryption_keys(master_key)
    nonce = secrets.token_bytes(16)
    keystream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream))
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def _decrypt_entries(master_key: bytes, blob: Dict[str, str]) -> List[Dict[str, Any]]:
    try:
        nonce = base64.b64decode(blob["nonce"])
        ciphertext = base64.b64decode(blob["ciphertext"])
        tag = base64.b64decode(blob["tag"])
    except KeyError as exc:
        raise RuntimeError("Vault data missing encryption fields.") from exc

    enc_key, mac_key = _derive_encryption_keys(master_key)
    expected = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise RuntimeError("Vault data integrity check failed.")

    keystream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(c ^ k for c, k in zip(ciphertext, keystream))

    if not plaintext:
        return []

    try:
        return json.loads(plaintext.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError("Vault data is corrupted.") from exc


def _load_entries(vault: Dict[str, Any], master_key: bytes) -> List[Dict[str, Any]]:
    if "data" in vault:
        blob = vault.get("data") or {}
        if not blob:
            return []
        return _decrypt_entries(master_key, blob)

    # Backwards compatibility: older vaults stored entries in plaintext.
    entries = vault.get("entries")
    if entries is None:
        return []
    if isinstance(entries, list):
        return entries
    raise RuntimeError("Vault entries format is unrecognised.")


def _store_entries(vault: Dict[str, Any], master_key: bytes, entries: List[Dict[str, Any]]) -> None:
    vault["data"] = _encrypt_entries(master_key, entries)
    if "entries" in vault:
        vault.pop("entries", None)
    _write_vault(vault)


def _display_entry(entry: Dict[str, Any], *, allow_reveal_prompt: bool = True) -> None:
    print("-" * 40)
    print(f"Service  : {entry['service']}")
    print(f"Username : {entry['username']}")
    masked = "*" * len(entry["password"]) if entry["password"] else "(empty)"
    print(f"Password : {masked}")
    print(f"Notes    : {entry['notes'] or '-'}")
    print(f"Created  : {entry['created_at']}")
    print(f"Updated  : {entry['updated_at']}")
    if allow_reveal_prompt:
        reveal = input("Reveal password? [y/N]: ").strip().lower()
        if reveal in {"y", "yes"}:
            print(f"Password : {entry['password']}")
    print("-" * 40)


def _edit_entry(vault: Dict[str, Any], master_key: bytes, entry_id: str) -> bool:
    entries = _load_entries(vault, master_key)
    target_index = next((idx for idx, item in enumerate(entries) if item["entry_id"] == entry_id), None)
    if target_index is None:
        print("Entry not found.")
        return False

    current = entries[target_index]
    print("Leave a field blank to keep its current value.")
    updated = dict(current)
    changed = False

    new_service = input(f"Service [{current['service']}]: ").strip()
    if new_service and new_service != current["service"]:
        updated["service"] = new_service
        changed = True

    new_username = input(f"Username [{current['username']}]: ").strip()
    if new_username and new_username != current["username"]:
        updated["username"] = new_username
        changed = True

    change_password = input("Change password? [y/N]: ").strip().lower()
    if change_password in {"y", "yes"}:
        provided = input("New password (leave blank to type securely): ").strip()
        new_password = provided or _prompt_secret("New password: ")
        if new_password != current["password"]:
            updated["password"] = new_password
            changed = True

    notes_prompt = input("Notes (leave blank to keep, type '-' to clear): ")
    if notes_prompt.strip() == "-":
        if current.get("notes"):
            updated["notes"] = ""
            changed = True
    elif notes_prompt != "":
        if notes_prompt != current.get("notes", ""):
            updated["notes"] = notes_prompt
            changed = True

    if not changed:
        print("No changes made.")
        return False

    timestamp = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    updated["updated_at"] = timestamp
    entries[target_index] = updated
    _store_entries(vault, master_key, entries)
    print("Entry updated.")
    return True


def _entry_detail_menu(vault: Dict[str, Any], master_key: bytes, entry_id: str) -> None:
    while True:
        entries = _load_entries(vault, master_key)
        entry = next((item for item in entries if item["entry_id"] == entry_id), None)
        if not entry:
            print("Entry no longer exists.")
            input("Press Enter to return to the list...")
            return

        _display_entry(entry, allow_reveal_prompt=False)
        action = input("Options: [r] Reveal password, [e] Edit, [b] Back: ").strip().lower()

        if not action or action in {"b", "back"}:
            return
        if action in {"r", "reveal"}:
            print(f"Password : {entry['password']}")
            input("Press Enter to continue...")
            continue
        if action in {"e", "edit"}:
            _edit_entry(vault, master_key, entry_id)
            continue

        print("Unknown option. Choose 'r', 'e', or 'b'.")


def _select_entry(vault: Dict[str, Any], master_key: bytes, action_description: str) -> Optional[Dict[str, Any]]:
    filter_text = ""
    while True:
        entries = _load_entries(vault, master_key)
        if not entries:
            print("No entries stored yet.")
            return None

        filtered = [item for item in entries if filter_text.lower() in item["service"].lower()] if filter_text else entries
        if not filtered:
            print(f"No services match '{filter_text}'.")
        else:
            print("-" * 40)
            print(f"Select an entry to {action_description} " + (f"(filter: '{filter_text}')" if filter_text else ""))
            for idx, item in enumerate(filtered, start=1):
                print("-" * 40)
                print(f"{idx}) Service  : {item['service']}")
                print(f"    Username : {item['username']}")
                print(f"    Updated  : {item['updated_at']}")
            print("-" * 40)

        prompt = (
            f"Enter a number to {action_description}, type a new filter, press Enter to clear the filter, "
            "or 'b' to cancel: "
        )
        choice = input(prompt).strip()

        if not choice:
            filter_text = ""
            continue

        lowered = choice.lower()
        if lowered in {"b", "back"}:
            return None

        if lowered.startswith("filter "):
            filter_text = lowered.partition(" ")[2]
            continue

        if not choice.isdigit():
            filter_text = choice
            continue

        index = int(choice)
        if not (1 <= index <= len(filtered)):
            print("Choice out of range.")
            continue

        return filtered[index - 1]


def _view_all_entries(vault: Dict[str, Any], master_key: bytes) -> None:
    filter_text = ""
    while True:
        entries = _load_entries(vault, master_key)
        if not entries:
            print("No entries stored yet.")
            input("Press Enter to return to the menu...")
            return

        filtered = [item for item in entries if filter_text.lower() in item["service"].lower()] if filter_text else entries
        if not filtered:
            print(f"No services match '{filter_text}'.")
        else:
            print("-" * 40)
            print(f"Showing {len(filtered)} entr{'y' if len(filtered)==1 else 'ies'}" + (f" (filter: '{filter_text}')" if filter_text else ""))
            for idx, item in enumerate(filtered, start=1):
                masked = "*" * len(item["password"]) if item["password"] else "(empty)"
                print("-" * 40)
                print(f"{idx}) Service  : {item['service']}")
                print(f"    Username : {item['username']}")
                print(f"    Password : {masked}")
                print(f"    Notes    : {item['notes'] or '-'}")
                print(f"    Updated  : {item['updated_at']}")
            print("-" * 40)
            print("Tip: enter a number to edit, or type 'view <number>' for details.")

        prompt = (
            "Enter a number to edit, type 'view <number>' for details, type a new filter, press Enter to clear the filter, "
            "or 'b' to return: "
        )
        choice = input(prompt).strip()

        if not choice:
            # Blank input clears filter and redisplays all entries.
            filter_text = ""
            continue

        lowered = choice.lower()
        if lowered in {"b", "back"}:
            return

        if lowered.startswith("filter "):
            filter_text = lowered.partition(" ")[2]
            continue

        def _extract_index(text: str, prefix: str) -> Optional[int]:
            remainder = text[len(prefix):].strip()
            if not remainder:
                print("Please provide a number after the command.")
                return None
            if not remainder.isdigit():
                print("Please provide a numeric selection.")
                return None
            value = int(remainder)
            if not (1 <= value <= len(filtered)):
                print("Choice out of range.")
                return None
            return value - 1

        if lowered.startswith(("view", "v")):
            idx: Optional[int] = None
            for prefix in ("view ", "v ", "view", "v"):
                if lowered.startswith(prefix):
                    idx = _extract_index(lowered, prefix)
                    break
            if idx is None:
                continue
            _entry_detail_menu(vault, master_key, filtered[idx]["entry_id"])
            continue

        if not choice.isdigit():
            filter_text = choice
            continue

        index = int(choice)
        if not (1 <= index <= len(filtered)):
            print("Choice out of range.")
            continue

        _edit_entry(vault, master_key, filtered[index - 1]["entry_id"])


def _view_entries_lookup(vault: Dict[str, Any], master_key: bytes) -> None:
    while True:
        query = input("Search for a service name (or 'b' to return): ").strip()
        if not query or query.lower() in {"b", "back"}:
            return

        entries = _load_entries(vault, master_key)
        if not entries:
            print("No entries stored yet.")
            continue

        matches = [item for item in entries if query.lower() in item["service"].lower()]
        if not matches:
            print("No matching services.")
            continue

        for idx, entry in enumerate(matches, start=1):
            print(f"{idx}) {entry['service']} ({entry['username']})")

        selection = input("Choose a number to view details, 's' to search again, or 'b' to return: ").strip().lower()
        if not selection or selection in {"b", "back"}:
            return
        if selection in {"s", "search"}:
            continue
        if not selection.isdigit():
            print("Please enter a number, 's', or 'b'.")
            continue

        index = int(selection)
        if not (1 <= index <= len(matches)):
            print("Choice out of range.")
            continue

        _display_entry(matches[index - 1])
        input("Press Enter to return to search...")

def create_vault(username: str, password: str, *, force: bool = False) -> Path:
    if VAULT_PATH.exists() and not force:
        raise RuntimeError("Vault already exists. Use force=True to overwrite it.")
    username = username.strip()
    if not username:
        raise RuntimeError("Username cannot be blank.")
    if len(password) < 8:
        raise RuntimeError("Master password must be at least 8 characters.")

    salt = secrets.token_bytes(16)
    hashed = _derive_master_hash(password, salt, PBKDF2_ITERATIONS)

    vault = {
        "master": {
            "username": username,
            "salt": base64.b64encode(salt).decode("ascii"),
            "hash": base64.b64encode(hashed).decode("ascii"),
            "iterations": PBKDF2_ITERATIONS,
        },
        "data": _encrypt_entries(hashed, []),
    }
    _write_vault(vault)
    return VAULT_PATH


def init_vault(force: bool) -> None:
    if VAULT_PATH.exists() and not force:
        print("Vault already exists. Use --force to overwrite it.", file=sys.stderr)
        sys.exit(1)

    username = input("Create username: ").strip()
    if not username:
        print("Username cannot be blank.", file=sys.stderr)
        sys.exit(1)

    primary = _prompt_secret("Create master password: ")
    confirm = _prompt_secret("Confirm master password: ")

    if primary != confirm:
        print("Master passwords do not match.", file=sys.stderr)
        sys.exit(1)
    if len(primary) < 8:
        print("Master password must be at least 8 characters.", file=sys.stderr)
        sys.exit(1)

    path = create_vault(username, primary, force=True)
    print(f"Vault created at {path.resolve()}")


def verify_credentials(vault: Dict[str, Any], username: str, password: str) -> bytes:
    metadata = vault.get("master")
    if not metadata:
        raise RuntimeError("Vault metadata missing. Re-initialise with `init --force`.")

    if username != metadata.get("username"):
        raise RuntimeError("Unknown username.")

    salt = base64.b64decode(metadata["salt"])
    stored_hash = base64.b64decode(metadata["hash"])
    candidate = _derive_master_hash(password, salt, metadata["iterations"])

    if not hmac.compare_digest(candidate, stored_hash):
        raise RuntimeError("Incorrect password.")

    return candidate


def _verify_master(vault: Dict[str, Any]) -> bytes:
    username = input("Username: ").strip()
    secret = _prompt_secret("Password: ")
    return verify_credentials(vault, username, secret)


def add_entry(args: argparse.Namespace) -> None:
    vault = _read_vault()
    master_key = _verify_master(vault)
    entries = _load_entries(vault, master_key)

    password = args.password or _prompt_secret("Password for this entry: ")
    entry = PasswordEntry.new(
        service=args.service,
        username=args.username,
        password=password,
        notes=args.notes or "",
    )

    entries.append(asdict(entry))
    _store_entries(vault, master_key, entries)
    print(f"Added entry for service '{entry.service}'.")


def list_entries(args: argparse.Namespace) -> None:
    vault = _read_vault()
    master_key = _verify_master(vault)
    entries = _load_entries(vault, master_key)
    if not entries:
        print("No entries stored yet.")
        return

    for item in entries:
        print(f"{item['entry_id']} :: {item['service']} (username: {item['username']})")


def show_entry(args: argparse.Namespace) -> None:
    vault = _read_vault()
    master_key = _verify_master(vault)
    entries = _load_entries(vault, master_key)
    entry = next((item for item in entries if item["entry_id"] == args.entry_id), None)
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
    vault = _read_vault()
    master_key = _verify_master(vault)
    entries = _load_entries(vault, master_key)

    target = next((item for item in entries if item["entry_id"] == args.entry_id), None)
    if not target:
        print("Entry not found.", file=sys.stderr)
        sys.exit(1)

    remaining = [item for item in entries if item["entry_id"] != args.entry_id]
    _store_entries(vault, master_key, remaining)
    print(f"Deleted entry for service '{target['service']}'.")


def session_mode(args: argparse.Namespace) -> None:
    vault = _read_vault()
    master_key = _verify_master(vault)

    print("Login successful. Select an option from the menu below.")
    while True:
        print("""
Menu:
 1) View all services and passwords
 2) Add a new entry
 3) Delete an entry
 4) Logout
""")

        choice = input("Choose an option (1-5): ").strip().lower()

        try:
            if choice in {"4", "logout", "exit", "quit"}:
                print("Logging out...")
                break

            if choice == "1":
                _view_all_entries(vault, master_key)
                continue

            if choice == "2":
                service = input("Service name: ").strip()
                username = input("Username: ").strip()
                if not service or not username:
                    print("Service and username are required.", file=sys.stderr)
                    continue
                provided_password = input("Password (leave blank to type securely): ").strip()
                password_value = provided_password or _prompt_secret("Password for this entry: ")
                notes = input("Notes (optional): ").strip()

                entries = _load_entries(vault, master_key)
                entry = PasswordEntry.new(service=service, username=username, password=password_value, notes=notes)
                entries.append(asdict(entry))
                _store_entries(vault, master_key, entries)
                print(f"Added entry for '{entry.service}'.")
                continue

            if choice == "3":
                target = _select_entry(vault, master_key, "delete")
                if not target:
                    continue

                confirm = input(
                    f"Delete the entry for {target['service']} ({target['username']})? [y/N]: "
                ).strip().lower()
                if confirm not in {"y", "yes"}:
                    print("Deletion cancelled.")
                    continue

                current_entries = _load_entries(vault, master_key)
                remaining = [item for item in current_entries if item["entry_id"] != target["entry_id"]]
                if len(remaining) == len(current_entries):
                    print("Entry not found. It may have been removed already.")
                    continue

                _store_entries(vault, master_key, remaining)
                print(f"Deleted entry for {target['service']}.")
                continue

            print("Unknown option. Please choose 1-5.")
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Simple password storage CLI (stream-encrypted vault).")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create a new password vault.")
    init_parser.add_argument("--force", action="store_true", help="Overwrite an existing vault.")
    init_parser.set_defaults(func=lambda ns: init_vault(force=ns.force))

    add_parser = subparsers.add_parser("add", help="Add a new password entry.")
    add_parser.add_argument("--service", required=True, help="Service name, e.g. email provider.")
    add_parser.add_argument("--username", required=True, help="Login or identifier for the service.")
    add_parser.add_argument("--password", help="Password value (omit to be prompted securely).")
    add_parser.add_argument("--notes", help="Optional notes about this entry.")
    add_parser.set_defaults(func=add_entry)

    list_parser = subparsers.add_parser("list", help="List stored entries.")
    list_parser.set_defaults(func=list_entries)

    show_parser = subparsers.add_parser("show", help="Display a single entry in full.")
    show_parser.add_argument("entry_id", help="Identifier printed by the list command.")
    show_parser.set_defaults(func=show_entry)

    delete_parser = subparsers.add_parser("delete", help="Remove an entry from the vault.")
    delete_parser.add_argument("entry_id", help="Identifier printed by the list command.")
    delete_parser.set_defaults(func=delete_entry)

    session_parser = subparsers.add_parser("session", help="Open an interactive session after logging in once.")
    session_parser.set_defaults(func=session_mode)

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
