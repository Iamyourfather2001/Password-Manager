#!/usr/bin/env python3
"""Tkinter-based front end for the encrypted password vault."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from dataclasses import asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from passwords_app import (
    VAULT_PATH,
    PasswordEntry,
    _load_entries,
    _read_vault,
    _store_entries,
    verify_credentials,
)


class EntryDialog:
    """Modal dialog for creating or editing a password entry."""

    def __init__(self, parent: tk.Tk, title: str, entry: Optional[Dict[str, Any]] = None) -> None:
        self.result: Optional[Dict[str, str]] = None
        self._parent = parent
        self._window = tk.Toplevel(parent)
        self._window.title(title)
        self._window.transient(parent)
        self._window.resizable(False, False)

        self._service_var = tk.StringVar(value=entry.get("service") if entry else "")
        self._username_var = tk.StringVar(value=entry.get("username") if entry else "")
        self._password_var = tk.StringVar(value=entry.get("password") if entry else "")
        self._show_password = tk.BooleanVar(value=False)

        frame = ttk.Frame(self._window, padding=16)
        frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(frame, text="Service:").grid(row=0, column=0, sticky="w")
        service_entry = ttk.Entry(frame, textvariable=self._service_var, width=32)
        service_entry.grid(row=0, column=1, sticky="ew")

        ttk.Label(frame, text="Username:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        username_entry = ttk.Entry(frame, textvariable=self._username_var, width=32)
        username_entry.grid(row=1, column=1, sticky="ew", pady=(8, 0))

        ttk.Label(frame, text="Password:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self._password_entry = ttk.Entry(frame, textvariable=self._password_var, width=32, show="*")
        self._password_entry.grid(row=2, column=1, sticky="ew", pady=(8, 0))

        show_box = ttk.Checkbutton(
            frame,
            text="Show password",
            variable=self._show_password,
            command=self._toggle_password_visibility,
        )
        show_box.grid(row=3, column=1, sticky="w")

        ttk.Label(frame, text="Notes:").grid(row=4, column=0, sticky="nw", pady=(8, 0))
        self._notes_text = tk.Text(frame, width=32, height=4, wrap="word")
        self._notes_text.grid(row=4, column=1, sticky="ew", pady=(8, 0))
        if entry and entry.get("notes"):
            self._notes_text.insert("1.0", entry["notes"])

        button_row = ttk.Frame(frame)
        button_row.grid(row=5, column=0, columnspan=2, pady=(16, 0))
        ttk.Button(button_row, text="Cancel", command=self._window.destroy).pack(side="right")
        ttk.Button(button_row, text="Save", command=self._on_submit).pack(side="right", padx=(0, 8))

        self._window.bind("<Return>", lambda _: self._on_submit())
        self._window.bind("<Escape>", lambda _: self._window.destroy())
        service_entry.focus_set()

        self._window.grab_set()
        parent.wait_window(self._window)

    def _toggle_password_visibility(self) -> None:
        self._password_entry.configure(show="" if self._show_password.get() else "*")

    def _on_submit(self) -> None:
        service = self._service_var.get().strip()
        username = self._username_var.get().strip()
        password = self._password_var.get()
        notes = self._notes_text.get("1.0", "end").rstrip("\n")

        if not service or not username:
            messagebox.showerror("Missing information", "Service and username are required.", parent=self._window)
            return

        self.result = {
            "service": service,
            "username": username,
            "password": password,
            "notes": notes,
        }
        self._window.destroy()


class PasswordManagerGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Password Manager")
        self.root.geometry("720x520")

        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_: self._apply_filter())

        self.vault: Dict[str, Any] = {}
        self.master_key: Optional[bytes] = None
        self.entries: List[Dict[str, Any]] = []
        self.filtered_entries: List[Dict[str, Any]] = []
        self.selected_entry: Optional[Dict[str, Any]] = None
        self.password_visible = False

        self.login_frame: Optional[ttk.Frame] = None
        self.main_frame: Optional[ttk.Frame] = None
        self.tree: Optional[ttk.Treeview] = None
        self.notes_display: Optional[tk.Text] = None
        self.reveal_button: Optional[ttk.Button] = None
        self.edit_button: Optional[ttk.Button] = None
        self.delete_button: Optional[ttk.Button] = None

        self.detail_vars = {
            "service": tk.StringVar(value="-"),
            "username": tk.StringVar(value="-"),
            "password": tk.StringVar(value="-"),
            "created": tk.StringVar(value="-"),
            "updated": tk.StringVar(value="-"),
        }

        self._build_login_frame()

    def _build_login_frame(self) -> None:
        if self.main_frame is not None:
            self.main_frame.destroy()
            self.main_frame = None

        self.username_var.set("")
        self.password_var.set("")
        self.filter_var.set("")
        self.entries.clear()
        self.filtered_entries.clear()
        self.selected_entry = None
        self.master_key = None

        self.login_frame = ttk.Frame(self.root, padding=24)
        self.login_frame.pack(expand=True)

        ttk.Label(self.login_frame, text="Vault login", font=("TkDefaultFont", 14)).pack(pady=(0, 16))

        form = ttk.Frame(self.login_frame)
        form.pack()

        ttk.Label(form, text="Username:").grid(row=0, column=0, sticky="e", padx=(0, 8))
        username_entry = ttk.Entry(form, textvariable=self.username_var, width=30)
        username_entry.grid(row=0, column=1, pady=(0, 8))

        ttk.Label(form, text="Password:").grid(row=1, column=0, sticky="e", padx=(0, 8))
        password_entry = ttk.Entry(form, textvariable=self.password_var, width=30, show="*")
        password_entry.grid(row=1, column=1, pady=(0, 8))

        login_button = ttk.Button(self.login_frame, text="Login", command=self._attempt_login)
        login_button.pack(pady=(8, 0))

        self.root.bind("<Return>", self._handle_return)
        username_entry.focus_set()

    def _handle_return(self, event: tk.Event) -> None:
        widget = self.root.focus_get()
        if isinstance(widget, tk.Entry) or isinstance(widget, ttk.Entry):
            self._attempt_login()

    def _attempt_login(self) -> None:
        username = self.username_var.get().strip()
        password = self.password_var.get()

        if not username or not password:
            messagebox.showerror("Missing credentials", "Enter both username and password.", parent=self.root)
            return

        try:
            vault = _read_vault()
        except RuntimeError as exc:
            messagebox.showerror("Vault error", str(exc), parent=self.root)
            return
        except FileNotFoundError:
            messagebox.showerror("Vault error", f"Vault not found at {VAULT_PATH.resolve()}", parent=self.root)
            return

        try:
            master_key = verify_credentials(vault, username, password)
        except RuntimeError as exc:
            messagebox.showerror("Login failed", str(exc), parent=self.root)
            return

        self.vault = vault
        self.master_key = master_key
        self.password_var.set("")

        if self.login_frame is not None:
            self.login_frame.destroy()
            self.login_frame = None
        self.root.unbind("<Return>")
        self._build_main_frame()
        self._reload_entries()

    def _build_main_frame(self) -> None:
        self.main_frame = ttk.Frame(self.root, padding=12)
        self.main_frame.pack(fill="both", expand=True)

        search_row = ttk.Frame(self.main_frame)
        search_row.pack(fill="x", pady=(0, 8))
        ttk.Label(search_row, text="Search:").pack(side="left")
        search_entry = ttk.Entry(search_row, textvariable=self.filter_var, width=30)
        search_entry.pack(side="left", padx=(8, 0))
        ttk.Button(search_row, text="Clear", command=lambda: self.filter_var.set("")).pack(side="left", padx=(8, 0))

        tree_frame = ttk.Frame(self.main_frame)
        tree_frame.pack(fill="both", expand=True)

        columns = ("service", "username", "updated")
        self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=12)
        self.tree.heading("service", text="Service")
        self.tree.heading("username", text="Username")
        self.tree.heading("updated", text="Updated")
        self.tree.column("service", width=200)
        self.tree.column("username", width=160)
        self.tree.column("updated", width=140)
        self.tree.pack(side="left", fill="both", expand=True)

        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        scrollbar.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.bind("<<TreeviewSelect>>", lambda _: self._on_tree_select())
        self.tree.bind("<Double-1>", lambda _: self._edit_selected_entry())

        detail_frame = ttk.LabelFrame(self.main_frame, text="Entry details")
        detail_frame.pack(fill="x", pady=8)

        ttk.Label(detail_frame, text="Service:").grid(row=0, column=0, sticky="w")
        ttk.Label(detail_frame, textvariable=self.detail_vars["service"]).grid(row=0, column=1, sticky="w")

        ttk.Label(detail_frame, text="Username:").grid(row=1, column=0, sticky="w")
        ttk.Label(detail_frame, textvariable=self.detail_vars["username"]).grid(row=1, column=1, sticky="w")

        ttk.Label(detail_frame, text="Password:").grid(row=2, column=0, sticky="w")
        ttk.Label(detail_frame, textvariable=self.detail_vars["password"]).grid(row=2, column=1, sticky="w")

        self.reveal_button = ttk.Button(detail_frame, text="Reveal", command=self._toggle_password_visibility, state="disabled")
        self.reveal_button.grid(row=2, column=2, padx=(8, 0))

        ttk.Label(detail_frame, text="Created:").grid(row=3, column=0, sticky="w")
        ttk.Label(detail_frame, textvariable=self.detail_vars["created"]).grid(row=3, column=1, sticky="w")

        ttk.Label(detail_frame, text="Updated:").grid(row=4, column=0, sticky="w")
        ttk.Label(detail_frame, textvariable=self.detail_vars["updated"]).grid(row=4, column=1, sticky="w")

        ttk.Label(detail_frame, text="Notes:").grid(row=5, column=0, sticky="nw", pady=(8, 0))
        self.notes_display = tk.Text(detail_frame, width=60, height=4, wrap="word", state="disabled")
        self.notes_display.grid(row=5, column=1, columnspan=2, sticky="ew", pady=(8, 0))

        detail_frame.columnconfigure(1, weight=1)

        button_row = ttk.Frame(self.main_frame)
        button_row.pack(fill="x", pady=(8, 0))

        ttk.Button(button_row, text="Add", command=self._add_entry).pack(side="left")
        self.edit_button = ttk.Button(button_row, text="Edit", command=self._edit_selected_entry, state="disabled")
        self.edit_button.pack(side="left", padx=(8, 0))
        self.delete_button = ttk.Button(button_row, text="Delete", command=self._delete_selected_entry, state="disabled")
        self.delete_button.pack(side="left", padx=(8, 0))
        ttk.Button(button_row, text="Refresh", command=self._reload_entries).pack(side="left", padx=(8, 0))
        ttk.Button(button_row, text="Logout", command=self._build_login_frame).pack(side="right")

    def _reload_entries(self) -> None:
        if self.master_key is None:
            return
        self.vault = _read_vault()
        self.entries = _load_entries(self.vault, self.master_key)
        self._apply_filter()

    def _apply_filter(self) -> None:
        if self.tree is None:
            return
        query = self.filter_var.get().strip().lower()
        if query:
            self.filtered_entries = [item for item in self.entries if query in item["service"].lower()]
        else:
            self.filtered_entries = list(self.entries)

        self.filtered_entries.sort(key=lambda item: item["service"].lower())

        selection_id = self.selected_entry["entry_id"] if self.selected_entry else None

        self.tree.delete(*self.tree.get_children())
        for item in self.filtered_entries:
            self.tree.insert("", "end", iid=item["entry_id"], values=(item["service"], item["username"], item["updated_at"]))

        if selection_id and selection_id in {item["entry_id"] for item in self.filtered_entries}:
            self.tree.selection_set(selection_id)
            self.tree.focus(selection_id)
        else:
            self.tree.selection_remove(self.tree.selection())
            self._clear_details()

    def _on_tree_select(self) -> None:
        if self.tree is None:
            return
        selection = self.tree.selection()
        if not selection:
            self.selected_entry = None
            self._clear_details()
            return
        entry_id = selection[0]
        entry = next((item for item in self.entries if item["entry_id"] == entry_id), None)
        self.selected_entry = entry
        if entry is None:
            self._clear_details()
            return
        self._show_details(entry)

    def _clear_details(self) -> None:
        for value in self.detail_vars.values():
            value.set("-")
        if self.notes_display is not None:
            self.notes_display.configure(state="normal")
            self.notes_display.delete("1.0", "end")
            self.notes_display.insert("1.0", "-")
            self.notes_display.configure(state="disabled")
        self.password_visible = False
        if self.reveal_button is not None:
            self.reveal_button.configure(state="disabled", text="Reveal")
        if self.edit_button is not None:
            self.edit_button.configure(state="disabled")
        if self.delete_button is not None:
            self.delete_button.configure(state="disabled")

    def _show_details(self, entry: Dict[str, Any]) -> None:
        self.detail_vars["service"].set(entry["service"])
        self.detail_vars["username"].set(entry["username"])
        masked = "*" * len(entry["password"]) if entry["password"] else "(empty)"
        self.detail_vars["password"].set(masked)
        self.detail_vars["created"].set(entry["created_at"])
        self.detail_vars["updated"].set(entry["updated_at"])
        if self.notes_display is not None:
            self.notes_display.configure(state="normal")
            self.notes_display.delete("1.0", "end")
            self.notes_display.insert("1.0", entry["notes"] or "-")
            self.notes_display.configure(state="disabled")
        self.password_visible = False
        if self.reveal_button is not None:
            self.reveal_button.configure(state="normal", text="Reveal")
        if self.edit_button is not None:
            self.edit_button.configure(state="normal")
        if self.delete_button is not None:
            self.delete_button.configure(state="normal")

    def _toggle_password_visibility(self) -> None:
        if not self.selected_entry:
            return
        self.password_visible = not self.password_visible
        if self.password_visible:
            self.detail_vars["password"].set(self.selected_entry["password"] or "(empty)")
            if self.reveal_button is not None:
                self.reveal_button.configure(text="Hide")
        else:
            masked = "*" * len(self.selected_entry["password"]) if self.selected_entry["password"] else "(empty)"
            self.detail_vars["password"].set(masked)
            if self.reveal_button is not None:
                self.reveal_button.configure(text="Reveal")

    def _add_entry(self) -> None:
        dialog = EntryDialog(self.root, "Add entry")
        if dialog.result is None:
            return
        if self.master_key is None:
            return

        new_entry = PasswordEntry.new(
            service=dialog.result["service"],
            username=dialog.result["username"],
            password=dialog.result["password"],
            notes=dialog.result["notes"],
        )

        entries = _load_entries(self.vault, self.master_key)
        entries.append(asdict(new_entry))
        _store_entries(self.vault, self.master_key, entries)
        self._reload_entries()
        if self.tree is not None:
            self.tree.selection_set(new_entry.entry_id)
            self.tree.focus(new_entry.entry_id)
            self._on_tree_select()

    def _edit_selected_entry(self) -> None:
        if not self.selected_entry:
            return
        dialog = EntryDialog(self.root, "Edit entry", self.selected_entry)
        if dialog.result is None or self.master_key is None:
            return

        entries = _load_entries(self.vault, self.master_key)
        for idx, item in enumerate(entries):
            if item["entry_id"] == self.selected_entry["entry_id"]:
                updated = dict(item)
                updated["service"] = dialog.result["service"]
                updated["username"] = dialog.result["username"]
                updated["password"] = dialog.result["password"]
                updated["notes"] = dialog.result["notes"]
                updated["updated_at"] = datetime.utcnow().isoformat(timespec="seconds") + "Z"
                entries[idx] = updated
                break
        else:
            messagebox.showerror("Error", "Entry no longer exists.", parent=self.root)
            self._reload_entries()
            return

        _store_entries(self.vault, self.master_key, entries)
        self._reload_entries()
        if self.tree is not None:
            entry_id = self.selected_entry["entry_id"]
            self.tree.selection_set(entry_id)
            self.tree.focus(entry_id)
            self._on_tree_select()

    def _delete_selected_entry(self) -> None:
        if not self.selected_entry or self.master_key is None:
            return
        entry = self.selected_entry
        confirmed = messagebox.askyesno(
            "Confirm deletion",
            f"Delete the entry for {entry['service']} ({entry['username']})?",
            parent=self.root,
        )
        if not confirmed:
            return

        entries = _load_entries(self.vault, self.master_key)
        remaining = [item for item in entries if item["entry_id"] != entry["entry_id"]]
        if len(remaining) == len(entries):
            messagebox.showerror("Error", "Entry no longer exists.", parent=self.root)
            self._reload_entries()
            return

        _store_entries(self.vault, self.master_key, remaining)
        self.selected_entry = None
        self._reload_entries()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    root = tk.Tk()
    app = PasswordManagerGUI(root)
    app.run()


if __name__ == "__main__":
    main()
