#!/usr/bin/env python3
"""PySide6 GUI for the password vault backend."""

from __future__ import annotations

import sys
from dataclasses import asdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from PySide6 import QtCore, QtWidgets
from PySide6.QtCore import Qt, Signal

from passwords_app import (
    VAULT_PATH,
    PasswordEntry,
    _load_entries,
    _read_vault,
    create_vault,
    _store_entries,
    verify_credentials,
)


BUTTON_STYLE = (
    "QPushButton {"
    " border: 1px solid #6a6a6a;"
    " border-radius: 6px;"
    " padding: 6px 16px;"
    " background-color: rgba(255, 255, 255, 25);"
    "}"
    "QPushButton:hover {"
    " border-color: #1e88ff;"
    "}"
    "QPushButton:pressed {"
    " border-color: #1e88ff;"
    " background-color: rgba(30, 136, 255, 60);"
    "}"
)


class EntryDialog(QtWidgets.QDialog):
    """Dialog for creating or editing a vault entry."""

    def __init__(self, parent: QtWidgets.QWidget | None, *, entry: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Edit Entry" if entry else "Add Entry")
        self.setModal(True)

        self._service_edit = QtWidgets.QLineEdit()
        self._username_edit = QtWidgets.QLineEdit()
        self._password_edit = QtWidgets.QLineEdit()
        self._password_edit.setEchoMode(QtWidgets.QLineEdit.Password)
        self._notes_edit = QtWidgets.QTextEdit()
        self._show_password = QtWidgets.QCheckBox("Show password")

        self._show_password.toggled.connect(self._on_toggle_password)

        if entry:
            self._service_edit.setText(entry.get("service", ""))
            self._username_edit.setText(entry.get("username", ""))
            self._password_edit.setText(entry.get("password", ""))
            self._notes_edit.setPlainText(entry.get("notes", ""))

        form = QtWidgets.QFormLayout()
        form.addRow("Service", self._service_edit)
        form.addRow("Username", self._username_edit)
        form.addRow("Password", self._password_edit)
        form.addRow("", self._show_password)
        form.addRow("Notes", self._notes_edit)

        button_box = QtWidgets.QDialogButtonBox(Qt.Horizontal)
        button_box.addButton("Cancel", QtWidgets.QDialogButtonBox.RejectRole)
        button_box.addButton("Save", QtWidgets.QDialogButtonBox.AcceptRole)
        button_box.accepted.connect(self._on_accept)
        button_box.rejected.connect(self.reject)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(button_box)

        self._service_edit.setFocus(Qt.OtherFocusReason)

    def _on_toggle_password(self, checked: bool) -> None:
        mode = QtWidgets.QLineEdit.Normal if checked else QtWidgets.QLineEdit.Password
        self._password_edit.setEchoMode(mode)

    def _on_accept(self) -> None:
        service = self._service_edit.text().strip()
        username = self._username_edit.text().strip()
        password = self._password_edit.text()
        notes = self._notes_edit.toPlainText().strip()

        if not service or not username:
            QtWidgets.QMessageBox.critical(self, "Missing information", "Service and username are required.")
            return

        self._result = {
            "service": service,
            "username": username,
            "password": password,
            "notes": notes,
        }
        self.accept()

    def result_data(self) -> Optional[Dict[str, str]]:
        return getattr(self, "_result", None)


class RegisterDialog(QtWidgets.QDialog):
    def __init__(self, parent: QtWidgets.QWidget | None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Register")
        self.setModal(True)

        self._username_edit = QtWidgets.QLineEdit()
        self._password_edit = QtWidgets.QLineEdit()
        self._password_edit.setEchoMode(QtWidgets.QLineEdit.Password)
        self._confirm_edit = QtWidgets.QLineEdit()
        self._confirm_edit.setEchoMode(QtWidgets.QLineEdit.Password)

        form = QtWidgets.QFormLayout()
        form.addRow("Username", self._username_edit)
        form.addRow("Password", self._password_edit)
        form.addRow("Confirm", self._confirm_edit)

        button_box = QtWidgets.QDialogButtonBox(Qt.Horizontal)
        button_box.addButton("Cancel", QtWidgets.QDialogButtonBox.RejectRole)
        button_box.addButton("Create", QtWidgets.QDialogButtonBox.AcceptRole)
        button_box.accepted.connect(self._on_accept)
        button_box.rejected.connect(self.reject)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(button_box)

        for widget in button_box.buttons():
            widget.setStyleSheet(BUTTON_STYLE)

        self._username_edit.setFocus(Qt.OtherFocusReason)

    def _on_accept(self) -> None:
        username = self._username_edit.text().strip()
        password = self._password_edit.text()
        confirm = self._confirm_edit.text()

        if not username:
            QtWidgets.QMessageBox.warning(self, "Missing username", "Please enter a username.")
            return
        if not password:
            QtWidgets.QMessageBox.warning(self, "Missing password", "Please enter a password.")
            return
        if password != confirm:
            QtWidgets.QMessageBox.warning(self, "Mismatch", "Passwords do not match.")
            return
        if len(password) < 8:
            QtWidgets.QMessageBox.warning(self, "Weak password", "Password must be at least 8 characters.")
            return

        self._result = {"username": username, "password": password}
        self.accept()

    def result_data(self) -> Optional[Dict[str, str]]:
        return getattr(self, "_result", None)


class LoginWidget(QtWidgets.QWidget):
    authenticated = Signal(dict, bytes)

    def __init__(self) -> None:
        super().__init__()
        title = QtWidgets.QLabel("Vault Login")
        title.setAlignment(Qt.AlignHCenter)
        title.setStyleSheet("font-size: 18px; font-weight: bold;")

        self._username_edit = QtWidgets.QLineEdit()
        self._password_edit = QtWidgets.QLineEdit()
        self._password_edit.setEchoMode(QtWidgets.QLineEdit.Password)

        username_label = QtWidgets.QLabel("Username")
        password_label = QtWidgets.QLabel("Password")

        form_layout = QtWidgets.QFormLayout()
        form_layout.addRow(username_label, self._username_edit)
        form_layout.addRow(password_label, self._password_edit)

        login_button = QtWidgets.QPushButton("Login")
        login_button.setStyleSheet(BUTTON_STYLE)
        login_button.clicked.connect(self._attempt_login)

        register_button = QtWidgets.QPushButton("Register")
        register_button.setStyleSheet(BUTTON_STYLE)
        register_button.clicked.connect(self._open_register)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(title)
        layout.addSpacing(12)
        layout.addLayout(form_layout)
        buttons = QtWidgets.QHBoxLayout()
        buttons.addStretch()
        buttons.addWidget(login_button)
        buttons.addWidget(register_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        layout.addStretch()

        self._password_edit.returnPressed.connect(self._attempt_login)
        self._username_edit.returnPressed.connect(self._attempt_login)

    def _attempt_login(self) -> None:
        username = self._username_edit.text().strip()
        password = self._password_edit.text()

        if not username or not password:
            QtWidgets.QMessageBox.warning(self, "Missing credentials", "Please enter both username and password.")
            return

        try:
            vault = _read_vault()
        except RuntimeError as exc:
            QtWidgets.QMessageBox.critical(self, "Vault error", str(exc))
            return
        except FileNotFoundError:
            QtWidgets.QMessageBox.critical(
                self, "Vault error", f"Vault not found. Expected at {VAULT_PATH.resolve()}"
            )
            return

        try:
            master_key = verify_credentials(vault, username, password)
        except RuntimeError as exc:
            QtWidgets.QMessageBox.critical(self, "Login failed", str(exc))
            return

        self._password_edit.clear()
        self._username_edit.clear()
        self.authenticated.emit(vault, master_key)

    def _open_register(self) -> None:
        if VAULT_PATH.exists():
            QtWidgets.QMessageBox.warning(
                self,
                "Vault exists",
                "A vault already exists on this device. Log in or remove the existing vault before registering.",
            )
            return

        dialog = RegisterDialog(self)
        if dialog.exec() != QtWidgets.QDialog.Accepted:
            return
        data = dialog.result_data()
        if not data:
            return

        try:
            create_vault(data["username"], data["password"], force=False)
        except RuntimeError as exc:
            QtWidgets.QMessageBox.critical(self, "Registration failed", str(exc))
            return

        QtWidgets.QMessageBox.information(self, "Success", "Account created. You can now log in.")
        self._username_edit.setText(data["username"])
        self._password_edit.clear()


class DetailWidget(QtWidgets.QGroupBox):
    def __init__(self) -> None:
        super().__init__("Entry Details")
        self._labels: Dict[str, QtWidgets.QLabel] = {}

        grid = QtWidgets.QGridLayout(self)
        fields = [
            ("Service", "service"),
            ("Username", "username"),
            ("Password", "password"),
            ("Created", "created_at"),
            ("Updated", "updated_at"),
        ]

        for row, (title, key) in enumerate(fields):
            label = QtWidgets.QLabel(title + ":")
            value = QtWidgets.QLabel("-")
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            grid.addWidget(label, row, 0)
            grid.addWidget(value, row, 1)
            self._labels[key] = value

        notes_label = QtWidgets.QLabel("Notes:")
        grid.addWidget(notes_label, len(fields), 0, Qt.AlignTop)
        self._notes = QtWidgets.QPlainTextEdit()
        self._notes.setReadOnly(True)
        self._notes.setMaximumHeight(90)
        grid.addWidget(self._notes, len(fields), 1)

        self._reveal_button = QtWidgets.QPushButton("Reveal")
        grid.addWidget(self._reveal_button, 2, 2)
        self._reveal_button.setEnabled(False)
        self._reveal_button.setStyleSheet(BUTTON_STYLE)

    def set_reveal_handler(self, handler) -> None:
        self._reveal_button.clicked.connect(handler)

    def update_entry(self, entry: Optional[Dict[str, Any]], *, show_password: bool = False) -> None:
        if not entry:
            for label in self._labels.values():
                label.setText("-")
            self._notes.setPlainText("-")
            self._reveal_button.setEnabled(False)
            self._reveal_button.setText("Reveal")
            return

        self._labels["service"].setText(entry.get("service", ""))
        self._labels["username"].setText(entry.get("username", ""))
        password = entry.get("password", "")
        display = password or "(empty)"
        if not show_password and password:
            display = "*" * len(password)
        self._labels["password"].setText(display)
        self._labels["created_at"].setText(entry.get("created_at", ""))
        self._labels["updated_at"].setText(entry.get("updated_at", ""))
        self._notes.setPlainText(entry.get("notes") or "-")
        self._reveal_button.setEnabled(True)
        self._reveal_button.setText("Hide" if show_password else "Reveal")

    def set_password_text(self, *, revealed: bool) -> None:
        current = self._labels.get("password")
        if not current:
            return
        text = current.text()
        if revealed:
            self._reveal_button.setText("Hide")
        else:
            if text not in ("-", "(empty)") and set(text) == {"*"}:
                return
            self._reveal_button.setText("Reveal")


class MainWidget(QtWidgets.QWidget):
    request_logout = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.vault: Dict[str, Any] = {}
        self.master_key: Optional[bytes] = None
        self.entries: List[Dict[str, Any]] = []
        self.filtered_entries: List[Dict[str, Any]] = []
        self.current_entry: Optional[Dict[str, Any]] = None
        self.password_revealed = False

        main_layout = QtWidgets.QVBoxLayout(self)

        search_layout = QtWidgets.QHBoxLayout()
        search_layout.addWidget(QtWidgets.QLabel("Search:"))
        self._search_edit = QtWidgets.QLineEdit()
        search_layout.addWidget(self._search_edit, stretch=1)
        clear_button = QtWidgets.QPushButton("Clear")
        clear_button.setStyleSheet(BUTTON_STYLE)
        clear_button.clicked.connect(self._search_edit.clear)
        search_layout.addWidget(clear_button)
        main_layout.addLayout(search_layout)

        self._tree = QtWidgets.QTreeWidget()
        self._tree.setColumnCount(3)
        self._tree.setHeaderLabels(["Service", "Username", "Updated"])
        self._tree.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self._tree.itemSelectionChanged.connect(self._on_selection_changed)
        self._tree.itemDoubleClicked.connect(lambda *_: self._edit_entry())
        main_layout.addWidget(self._tree, stretch=1)

        self._detail = DetailWidget()
        main_layout.addWidget(self._detail)

        button_row = QtWidgets.QHBoxLayout()
        self._add_button = QtWidgets.QPushButton("Add")
        self._edit_button = QtWidgets.QPushButton("Edit")
        self._delete_button = QtWidgets.QPushButton("Delete")
        refresh_button = QtWidgets.QPushButton("Refresh")
        logout_button = QtWidgets.QPushButton("Logout")

        for button in (
            self._add_button,
            self._edit_button,
            self._delete_button,
            refresh_button,
            logout_button,
        ):
            button.setStyleSheet(BUTTON_STYLE)

        self._edit_button.setEnabled(False)
        self._delete_button.setEnabled(False)

        button_row.addWidget(self._add_button)
        button_row.addWidget(self._edit_button)
        button_row.addWidget(self._delete_button)
        button_row.addWidget(refresh_button)
        button_row.addStretch()
        button_row.addWidget(logout_button)
        main_layout.addLayout(button_row)

        self._add_button.clicked.connect(self._add_entry)
        self._edit_button.clicked.connect(self._edit_entry)
        self._delete_button.clicked.connect(self._delete_entry)
        refresh_button.clicked.connect(self.reload_entries)
        logout_button.clicked.connect(self.request_logout.emit)
        self._detail.set_reveal_handler(self._toggle_password)
        self._search_edit.textChanged.connect(lambda _=None: self._apply_filter())

    def configure(self, *, vault: Dict[str, Any], master_key: bytes) -> None:
        self.vault = vault
        self.master_key = master_key
        self.reload_entries()

    def reload_entries(self) -> None:
        if self.master_key is None:
            return
        try:
            self.vault = _read_vault()
        except RuntimeError as exc:
            QtWidgets.QMessageBox.critical(self, "Vault error", str(exc))
            return
        self.entries = _load_entries(self.vault, self.master_key)
        self._apply_filter()

    def _apply_filter(self) -> None:
        query = self._search_edit.text().strip().lower()
        if query:
            self.filtered_entries = [e for e in self.entries if query in e.get("service", "").lower()]
        else:
            self.filtered_entries = list(self.entries)

        self.filtered_entries.sort(key=lambda entry: entry.get("service", "").lower())

        self._tree.clear()
        for entry in self.filtered_entries:
            item = QtWidgets.QTreeWidgetItem(
                [entry.get("service", ""), entry.get("username", ""), entry.get("updated_at", "")]
            )
            item.setData(0, Qt.UserRole, entry["entry_id"])
            self._tree.addTopLevelItem(item)

        self._tree.expandAll()
        self.password_revealed = False
        self.current_entry = None
        self._detail.update_entry(None)
        self._edit_button.setEnabled(False)
        self._delete_button.setEnabled(False)

    def _find_entry(self, entry_id: str) -> Optional[Dict[str, Any]]:
        return next((item for item in self.entries if item["entry_id"] == entry_id), None)

    def _on_selection_changed(self) -> None:
        items = self._tree.selectedItems()
        if not items:
            self.current_entry = None
            self._detail.update_entry(None)
            self._edit_button.setEnabled(False)
            self._delete_button.setEnabled(False)
            return
        entry_id = items[0].data(0, Qt.UserRole)
        entry = self._find_entry(entry_id)
        self.current_entry = entry
        self.password_revealed = False
        self._detail.update_entry(entry, show_password=False)
        self._edit_button.setEnabled(entry is not None)
        self._delete_button.setEnabled(entry is not None)

    def _toggle_password(self) -> None:
        if not self.current_entry:
            return
        self.password_revealed = not self.password_revealed
        self._detail.update_entry(self.current_entry, show_password=self.password_revealed)

    def _add_entry(self) -> None:
        if self.master_key is None:
            return
        dialog = EntryDialog(self)
        if dialog.exec() != QtWidgets.QDialog.Accepted:
            return
        data = dialog.result_data()
        if data is None:
            return

        new_entry = PasswordEntry.new(
            service=data["service"],
            username=data["username"],
            password=data["password"],
            notes=data["notes"],
        )

        entries = _load_entries(self.vault, self.master_key)
        entries.append(asdict(new_entry))
        _store_entries(self.vault, self.master_key, entries)
        self.reload_entries()
        self._select_entry(new_entry.entry_id)

    def _edit_entry(self) -> None:
        if not self.current_entry or self.master_key is None:
            return
        dialog = EntryDialog(self, entry=self.current_entry)
        if dialog.exec() != QtWidgets.QDialog.Accepted:
            return
        data = dialog.result_data()
        if not data:
            return

        entries = _load_entries(self.vault, self.master_key)
        for idx, item in enumerate(entries):
            if item["entry_id"] == self.current_entry["entry_id"]:
                updated = dict(item)
                updated.update(data)
                updated["updated_at"] = datetime.utcnow().isoformat(timespec="seconds") + "Z"
                entries[idx] = updated
                break
        else:
            QtWidgets.QMessageBox.warning(self, "Entry missing", "Entry no longer exists in the vault.")
            self.reload_entries()
            return

        _store_entries(self.vault, self.master_key, entries)
        current_id = self.current_entry["entry_id"]
        self.reload_entries()
        self._select_entry(current_id)

    def _delete_entry(self) -> None:
        if not self.current_entry or self.master_key is None:
            return
        entry = self.current_entry
        confirm = QtWidgets.QMessageBox.question(
            self,
            "Delete entry",
            f"Delete the entry for {entry['service']} ({entry['username']})?",
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
        )
        if confirm != QtWidgets.QMessageBox.Yes:
            return

        entries = _load_entries(self.vault, self.master_key)
        remaining = [item for item in entries if item["entry_id"] != entry["entry_id"]]
        if len(remaining) == len(entries):
            QtWidgets.QMessageBox.warning(self, "Entry missing", "Entry no longer exists in the vault.")
            self.reload_entries()
            return

        _store_entries(self.vault, self.master_key, remaining)
        self.current_entry = None
        self.reload_entries()

    def _select_entry(self, entry_id: str) -> None:
        for index in range(self._tree.topLevelItemCount()):
            item = self._tree.topLevelItem(index)
            if item.data(0, Qt.UserRole) == entry_id:
                self._tree.setCurrentItem(item)
                return


class PasswordManagerWindow(QtWidgets.QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Password Manager")
        self.resize(900, 600)

        self._stack = QtWidgets.QStackedWidget()
        self._stack.setStyleSheet(
            "background-color: #000000;"
            "\nselection-background-color: #1e88ff;"
            "\nselection-color: #ffffff;"
            "\nQTreeWidget::item:selected { background-color: #1e88ff; color: #ffffff; }"
        )
        self.setCentralWidget(self._stack)

        self._login = LoginWidget()
        self._main = MainWidget()

        self._stack.addWidget(self._login)
        self._stack.addWidget(self._main)

        self._login.authenticated.connect(self._on_authenticated)
        self._main.request_logout.connect(self._show_login)

    def _on_authenticated(self, vault: Dict[str, Any], master_key: bytes) -> None:
        self._main.configure(vault=vault, master_key=master_key)
        self._stack.setCurrentWidget(self._main)

    def _show_login(self) -> None:
        self._stack.setCurrentWidget(self._login)


def main() -> int:
    app = QtWidgets.QApplication(sys.argv)
    window = PasswordManagerWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
