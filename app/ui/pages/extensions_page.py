"""Extensions GUI page: local catalog, signed/pinned ZIP install, permissions, declarative UI, rollback & logs."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QCloseEvent
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.core.redaction import SecretRedactor
from app.core.secret_store import SecretStore
from app.paths import user_data_dir
from app.ui import icons, theme
from app.ui.components.cards import Badge, Divider, EmptyState, FlowLayout, SectionHeader
from app.ui.components.management_layout import (
    compact_management_button, ManagementPanel, ManagementTabs, SelectionSummary, management_guide_button, collection_with_toolbar, management_split, management_toolbar, selection_inspector,
)
from app.ui.components.context_menu import MenuActionSpec
from app.ui.components.modal_shell import ModalFooter, PasswordLineEdit, ZipDropZone, make_field_label
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import (
    extension_manifest_description,
    extension_tool_description,
    i18n,
    tr,
)
from app.ui.pages.base import PageScaffold
from app.ui.widgets import repolish
from backend.extensions.manager import ExtensionManager
from backend.extensions.packaging import PackagePreviewResult, file_sha256, inspect_extension_zip
from backend.extensions.store import ExtensionStore
from backend.oauth_store import OAuthStore, canonical_oauth_urls, default_store_path


class InstallZipDialog(SilentDialog):
    """Drag-and-drop / file-picker extension ZIP dialog with structure, signature, SHA-256, and owner checks."""

    def __init__(
        self,
        *,
        manager: ExtensionManager | None = None,
        expected_ext_id: str | None = None,
        mode: str = "install",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._manager = manager
        self._expected_ext_id = (expected_ext_id or "").strip()
        self._mode = mode
        self._preview: PackagePreviewResult | None = None
        self._preview_sha256: str = ""
        self._preview_path: str = ""

        self.setWindowTitle(tr("extensions.dlg.zip_title"))
        self.setMinimumWidth(540)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        self.drop_zone = ZipDropZone(self)
        self.drop_zone.file_selected.connect(self._on_file_picked)
        root.addWidget(self.drop_zone)

        # Hidden path input preserved for caller/test compatibility
        self.path_edit = QLineEdit(self)
        self.path_edit.setObjectName("ModalInput")
        self.path_edit.hide()

        # Preview area — strictly hidden until a real ZIP file is inspected (no fake metadata)
        self.preview_panel = QWidget(self)
        self.preview_panel.setVisible(False)
        pv = QVBoxLayout(self.preview_panel)
        pv.setContentsMargins(0, 2, 0, 0)
        pv.setSpacing(10)

        pv.addWidget(Divider(self.preview_panel))

        # Extension identity row
        id_row = QHBoxLayout()
        id_row.setContentsMargins(0, 0, 0, 0)
        id_row.setSpacing(10)

        self.ext_icon_lbl = QLabel(self.preview_panel)
        self.ext_icon_lbl.setObjectName("ModalIconTile")
        self.ext_icon_lbl.setFixedSize(36, 36)
        self.ext_icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.ext_icon_lbl.setPixmap(icons.vector_icon("extensions", theme.TEXT_STRONG, 18).pixmap(18, 18))

        id_col = QVBoxLayout()
        id_col.setContentsMargins(0, 0, 0, 0)
        id_col.setSpacing(2)
        self.ext_name_lbl = QLabel("", self.preview_panel)
        self.ext_name_lbl.setObjectName("ModalItemTitle")
        self.ext_name_lbl.setWordWrap(True)
        self.ext_meta_lbl = QLabel("", self.preview_panel)
        self.ext_meta_lbl.setObjectName("ModalMutedNote")
        self.ext_meta_lbl.setWordWrap(True)
        id_col.addWidget(self.ext_name_lbl)
        id_col.addWidget(self.ext_meta_lbl)

        id_row.addWidget(self.ext_icon_lbl, 0, Qt.AlignmentFlag.AlignTop)
        id_row.addLayout(id_col, 1)
        pv.addLayout(id_row)

        self.ext_desc_lbl = QLabel("", self.preview_panel)
        self.ext_desc_lbl.setObjectName("ModalMutedNote")
        self.ext_desc_lbl.setWordWrap(True)
        self.ext_desc_lbl.hide()
        pv.addWidget(self.ext_desc_lbl)

        # Structure & trust verification rows
        struct_row = QHBoxLayout()
        struct_row.setContentsMargins(0, 0, 0, 0)
        struct_row.setSpacing(8)
        self.struct_icon_lbl = QLabel(self.preview_panel)
        self.struct_icon_lbl.setFixedSize(16, 16)
        self.struct_text_lbl = QLabel("", self.preview_panel)
        self.struct_text_lbl.setWordWrap(True)
        struct_row.addWidget(self.struct_icon_lbl, 0, Qt.AlignmentFlag.AlignTop)
        struct_row.addWidget(self.struct_text_lbl, 1)
        pv.addLayout(struct_row)

        trust_row = QHBoxLayout()
        trust_row.setContentsMargins(0, 0, 0, 0)
        trust_row.setSpacing(8)
        self.trust_icon_lbl = QLabel(self.preview_panel)
        self.trust_icon_lbl.setFixedSize(16, 16)
        self.trust_text_lbl = QLabel("", self.preview_panel)
        self.trust_text_lbl.setWordWrap(True)
        trust_row.addWidget(self.trust_icon_lbl, 0, Qt.AlignmentFlag.AlignTop)
        trust_row.addWidget(self.trust_text_lbl, 1)
        pv.addLayout(trust_row)

        # Computed SHA-256 card with Copy button
        self.sha_card = QFrame(self.preview_panel)
        self.sha_card.setObjectName("ModalInfoCard")
        sha_card_lay = QHBoxLayout(self.sha_card)
        sha_card_lay.setContentsMargins(12, 8, 8, 8)
        sha_card_lay.setSpacing(8)

        sha_left = QVBoxLayout()
        sha_left.setContentsMargins(0, 0, 0, 0)
        sha_left.setSpacing(2)
        sha_title = QLabel(tr("extensions.dlg.sha_label"), self.sha_card)
        sha_title.setObjectName("ModalFieldLabel")
        self.computed_sha_label = QLabel("", self.sha_card)
        self.computed_sha_label.setObjectName("ModalMonoCode")
        self.computed_sha_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        sha_left.addWidget(sha_title)
        sha_left.addWidget(self.computed_sha_label)

        self.copy_sha_btn = QPushButton(tr("common.copy"), self.sha_card)
        self.copy_sha_btn.setObjectName("ModalGhostBtn")
        self.copy_sha_btn.setAutoDefault(False)
        self.copy_sha_btn.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 14))
        self.copy_sha_btn.clicked.connect(self._copy_sha)
        sha_card_lay.addLayout(sha_left, 1)
        sha_card_lay.addWidget(self.copy_sha_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        pv.addWidget(self.sha_card)

        # Independent expected SHA-256 pin input (never auto-filled from computed digest)
        self.pin_container = QWidget(self.preview_panel)
        pin_lay = QVBoxLayout(self.pin_container)
        pin_lay.setContentsMargins(0, 0, 0, 0)
        pin_lay.setSpacing(4)
        self.pin_label = make_field_label(tr("extensions.dlg.expected_sha_label"), self.pin_container)
        self.sha_edit = QLineEdit(self.pin_container)
        self.sha_edit.setObjectName("ModalInput")
        self.sha_edit.setPlaceholderText(tr("extensions.dlg.expected_sha_placeholder"))
        self.sha_edit.textChanged.connect(self._update_install_state)
        self.pin_status_lbl = QLabel("", self.pin_container)
        self.pin_status_lbl.setWordWrap(True)
        pin_lay.addWidget(self.pin_label)
        pin_lay.addWidget(self.sha_edit)
        pin_lay.addWidget(self.pin_status_lbl)
        pv.addWidget(self.pin_container)

        # Required permissions badges
        self.perms_section = QWidget(self.preview_panel)
        perms_lay = QVBoxLayout(self.perms_section)
        perms_lay.setContentsMargins(0, 0, 0, 0)
        perms_lay.setSpacing(4)
        perms_hdr = make_field_label(tr("extensions.dlg.perms_required"), self.perms_section)
        self.perms_flow_host = QWidget(self.perms_section)
        self.perms_flow = FlowLayout(self.perms_flow_host, margin=0, spacing=6)
        perms_lay.addWidget(perms_hdr)
        perms_lay.addWidget(self.perms_flow_host)
        pv.addWidget(self.perms_section)

        # Owner trust confirmation
        self.confirm_chk = QCheckBox(tr("extensions.dlg.confirm_source"), self.preview_panel)
        self.confirm_chk.setObjectName("ModalCheck")
        self.confirm_chk.toggled.connect(self._update_install_state)
        pv.addWidget(self.confirm_chk)

        root.addWidget(self.preview_panel)

        # Footer
        primary_label = tr("extensions.dlg.btn_update" if mode == "update" else "extensions.dlg.btn_install")
        self.footer = ModalFooter(
            cancel_text=tr("extensions.dlg.cancel"),
            primary_text=primary_label,
            parent=self,
        )
        self.cancel_btn = self.footer.cancel_btn
        self.install_btn = self.footer.primary_btn
        self.install_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self.reject)
        self.install_btn.clicked.connect(self._on_accept)
        root.addWidget(self.footer)

    def _on_file_picked(self, path_str: str) -> None:
        self.load_zip_file(Path(path_str))

    def load_zip_file(self, zip_path: Path) -> None:
        """Inspect the selected ZIP archive safely in memory and render preview state."""
        clean_path = Path(zip_path)
        self.path_edit.setText(str(clean_path))
        self.confirm_chk.setChecked(False)
        self.sha_edit.clear()

        if self._manager is not None:
            preview = self._manager.inspect_zip(clean_path)
        else:
            preview = inspect_extension_zip(clean_path, trusted_keys={})

        # Update-mode ID guard (cannot overwrite a different extension ID)
        if (
            self._mode == "update"
            and self._expected_ext_id
            and preview.structure_valid
            and preview.manifest is not None
            and preview.manifest.id != self._expected_ext_id
        ):
            preview = PackagePreviewResult(
                zip_path=preview.zip_path,
                package_sha256=preview.package_sha256,
                structure_valid=False,
                structure_error=tr(
                    "extensions.dlg.update_id_mismatch",
                    got=preview.manifest.id,
                    expected=self._expected_ext_id,
                ),
                manifest=preview.manifest,
                signature_status=preview.signature_status,
                signature_error=preview.signature_error,
                verified_by=preview.verified_by,
                requires_sha_pin=preview.requires_sha_pin,
                file_count=preview.file_count,
                total_bytes=preview.total_bytes,
            )

        self._preview = preview
        self._preview_sha256 = preview.package_sha256
        self._preview_path = str(clean_path)

        self._render_preview(preview)
        self.preview_panel.setVisible(True)
        self._update_install_state()
        self.adjustSize()

    def _render_preview(self, preview: PackagePreviewResult) -> None:
        manifest = preview.manifest
        if manifest is not None:
            self.ext_name_lbl.setText(manifest.name or manifest.id)
            meta_line = tr("extensions.dlg.version_tools", version=manifest.version, count=len(manifest.tools))
            meta_line += f" · {manifest.category}"
            if manifest.publisher:
                meta_line += f" · {tr('reference.publisher_unverified', publisher=manifest.publisher)}"
            self.ext_meta_lbl.setText(meta_line)
            desc = (manifest.description or "").strip()
            if preview.manifest_official_claimed:
                warn = tr("extensions.dlg.official_claimed_warn")
                desc = f"{warn}\n{desc}" if desc else warn
            self.ext_desc_lbl.setText(desc)
            self.ext_desc_lbl.setVisible(bool(desc))
            self._populate_permissions(manifest.permissions)
            self.perms_section.setVisible(True)
        else:
            self.ext_name_lbl.setText(preview.zip_path.name or "—")
            self.ext_meta_lbl.setText("")
            self.ext_desc_lbl.hide()
            self._populate_permissions(())
            self.perms_section.setVisible(False)

        if preview.structure_valid:
            self.struct_icon_lbl.setPixmap(
                icons.vector_icon("check_circle", theme.OK, 15).pixmap(15, 15)
            )
            self.struct_text_lbl.setObjectName("ModalStatusOk")
            self.struct_text_lbl.setText(tr("extensions.dlg.structure_ok"))
        else:
            self.struct_icon_lbl.setPixmap(
                icons.vector_icon("warning", theme.ERR, 15).pixmap(15, 15)
            )
            self.struct_text_lbl.setObjectName("ModalStatusErr")
            self.struct_text_lbl.setText(
                tr("extensions.dlg.structure_err", reason=preview.structure_error)
            )

        if not preview.structure_valid:
            self.trust_icon_lbl.setPixmap(
                icons.vector_icon("shield_alert", theme.ERR, 15).pixmap(15, 15)
            )
            self.trust_text_lbl.setObjectName("ModalStatusErr")
            self.trust_text_lbl.setText(preview.signature_error or preview.structure_error)
        elif preview.signature_status == "trusted":
            key_id = preview.verified_by.split(":", 1)[1] if ":" in preview.verified_by else preview.verified_by
            self.trust_icon_lbl.setPixmap(
                icons.vector_icon("shield_check", theme.OK, 15).pixmap(15, 15)
            )
            self.trust_text_lbl.setObjectName("ModalStatusOk")
            self.trust_text_lbl.setText(tr("extensions.dlg.trust_signed", key_id=key_id))
        elif preview.signature_status == "invalid":
            self.trust_icon_lbl.setPixmap(
                icons.vector_icon("shield_alert", theme.ERR, 15).pixmap(15, 15)
            )
            self.trust_text_lbl.setObjectName("ModalStatusErr")
            self.trust_text_lbl.setText(
                tr("extensions.dlg.trust_invalid", reason=preview.signature_error)
            )
        else:
            self.trust_icon_lbl.setPixmap(
                icons.vector_icon("shield_alert", theme.WARN, 15).pixmap(15, 15)
            )
            self.trust_text_lbl.setObjectName("ModalStatusWarn")
            self.trust_text_lbl.setText(tr("extensions.dlg.trust_required"))

        if preview.package_sha256:
            short = f"{preview.package_sha256[:16]}…{preview.package_sha256[-8:]}"
            self.computed_sha_label.setText(short)
            self.computed_sha_label.setToolTip(preview.package_sha256)
            self.sha_card.setVisible(True)
        else:
            self.computed_sha_label.setText("")
            self.sha_card.setVisible(False)

        self.pin_container.setVisible(preview.structure_valid and preview.signature_status != "invalid")
        if preview.signature_status == "trusted":
            self.sha_edit.setPlaceholderText(tr("extensions.dlg.expected_sha_optional"))
        else:
            self.sha_edit.setPlaceholderText(tr("extensions.dlg.expected_sha_placeholder"))

        self.confirm_chk.setEnabled(preview.can_install)
        repolish(self.struct_text_lbl)
        repolish(self.trust_text_lbl)

    def _populate_permissions(self, perms: tuple[str, ...]) -> None:
        while self.perms_flow.count():
            item = self.perms_flow.takeAt(0)
            w = item.widget() if item is not None else None
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        if not perms:
            none_lbl = QLabel(tr("extensions.dlg.perms_none"), self.perms_flow_host)
            none_lbl.setObjectName("ModalMutedNote")
            self.perms_flow.addWidget(none_lbl)
            return
        for perm in perms:
            self.perms_flow.addWidget(Badge(perm, variant="neutral", parent=self.perms_flow_host))

    def _copy_sha(self) -> None:
        if not self._preview_sha256:
            return
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self._preview_sha256)

    def _update_install_state(self) -> None:
        preview = self._preview
        if preview is None or not preview.can_install:
            self.pin_status_lbl.setText("")
            self.install_btn.setEnabled(False)
            return

        entered = self.sha_edit.text().strip().lower()
        pin_ok = True
        if preview.requires_sha_pin:
            if not entered:
                self.pin_status_lbl.setObjectName("ModalMutedNote")
                self.pin_status_lbl.setText(tr("extensions.dlg.sha_required_unsigned"))
                pin_ok = False
            elif entered != preview.package_sha256:
                self.pin_status_lbl.setObjectName("ModalStatusErr")
                self.pin_status_lbl.setText(tr("extensions.dlg.sha_mismatch"))
                pin_ok = False
            else:
                self.pin_status_lbl.setObjectName("ModalStatusOk")
                self.pin_status_lbl.setText(tr("extensions.dlg.sha_match"))
        else:
            if entered and entered != preview.package_sha256:
                self.pin_status_lbl.setObjectName("ModalStatusErr")
                self.pin_status_lbl.setText(tr("extensions.dlg.sha_mismatch"))
                pin_ok = False
            elif entered:
                self.pin_status_lbl.setObjectName("ModalStatusOk")
                self.pin_status_lbl.setText(tr("extensions.dlg.sha_match"))
            else:
                self.pin_status_lbl.setText("")

        repolish(self.pin_status_lbl)
        self.install_btn.setEnabled(pin_ok and self.confirm_chk.isChecked())

    def effective_expected_sha256(self) -> str:
        """Return entered SHA-256 pin or the preview-verified package SHA-256 to prevent ZIP swap."""
        entered = self.sha_edit.text().strip().lower()
        return entered or self._preview_sha256

    def _on_accept(self) -> None:
        if self._preview is None or not self._preview.can_install:
            return
        path = Path(self.path_edit.text().strip())
        try:
            current_sha = file_sha256(path) if path.is_file() else ""
        except OSError:
            current_sha = ""
        if not current_sha or current_sha != self._preview_sha256:
            SilentMessageBox.warning(
                self,
                self.windowTitle(),
                tr("extensions.dlg.zip_swapped"),
            )
            self.load_zip_file(path)
            return
        self.accept()


def _short_client_id(client_id: str) -> str:
    if len(client_id) <= 10:
        return client_id
    return f"{client_id[:4]}…{client_id[-4:]}"


def load_oauth_clients_for_extension_dialog(
    store_path: Path,
    oauth_url: str,
) -> tuple[list[dict[str, str]], str]:
    """Load approved OAuth clients read-only for the given issuer/resource URL.

    Never exposes client_secret or tokens. Fails closed with an error string when
    an existing OAuth database cannot be queried or inspected safely.
    """
    url = (oauth_url or "").strip()
    if not url:
        try:
            url = OAuthStore.latest_persistent_resource_url(store_path)
        except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
            if store_path.exists():
                return [], type(exc).__name__
            return [], ""
    if not url:
        if not store_path.exists():
            return [], ""
        return [], "OAuth URL unavailable"

    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return [], "Invalid OAuth URL"

    issuer, resource_url = canonical_oauth_urls(url)
    try:
        store = OAuthStore(store_path, issuer, resource_url, read_only=True)
        status = store.storage_status()
        if status.get("corrupt"):
            return [], str(status.get("error") or "OAuth store corrupt")
        if not status.get("exists"):
            return [], ""
        raw_clients = store.list_clients()
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        return [], f"{type(exc).__name__}: {exc}"

    approved: list[dict[str, str]] = []
    name_counts: dict[str, int] = {}
    for entry in raw_clients:
        cid = str(entry.get("client_id") or "").strip()
        if not cid or not entry.get("approved_at"):
            continue
        base_name = str(entry.get("client_name") or "").strip() or cid
        key = base_name.lower()
        name_counts[key] = name_counts.get(key, 0) + 1
        approved.append({"client_id": cid, "client_name": base_name})

    result: list[dict[str, str]] = []
    for item in approved:
        cid = item["client_id"]
        cname = item["client_name"]
        short_id = _short_client_id(cid)
        if name_counts.get(cname.lower(), 0) > 1 and cname != cid:
            display = f"{cname} ({short_id})"
        else:
            display = cname
        result.append({
            "client_id": cid,
            "client_name": cname,
            "display_name": display,
            "short_id": short_id,
        })
    result.sort(key=lambda row: (row["display_name"].lower(), row["client_id"]))
    return result, ""


class ExtensionPermissionsDialog(SilentDialog):
    """Compact owner dialog for choosing which approved OAuth clients can access an extension."""

    def __init__(
        self,
        info: dict[str, Any],
        *,
        oauth_clients: list[dict[str, Any]] | None = None,
        clients_error: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._info = dict(info)
        self._clients_error = (clients_error or "").strip()
        self.setWindowTitle(f"{tr('extensions.dlg.perms_title')} — {info['name']}")
        fm = self.fontMetrics()
        self.setMinimumWidth(460)

        saved_clients = [str(c).strip() for c in (info.get("allowed_clients") or []) if str(c).strip()]
        self._selected_clients: set[str] = set(saved_clients)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        if self._clients_error:
            err_banner = QLabel(tr("extensions.dlg.clients_load_error", reason=self._clients_error))
            err_banner.setObjectName("ExtErrorBanner")
            err_banner.setWordWrap(True)
            root.addWidget(err_banner)

        clients_hdr_row = QHBoxLayout()
        clients_hdr_row.setContentsMargins(0, 0, 0, 0)
        clients_hdr = QLabel(tr("extensions.dlg.allowed_clients"))
        clients_hdr.setObjectName("ExtSectionTitle")
        self.clients_counter = QLabel()
        self.clients_counter.setObjectName("ExtCounter")
        clients_hdr_row.addWidget(clients_hdr)
        clients_hdr_row.addStretch(1)
        clients_hdr_row.addWidget(self.clients_counter)
        root.addLayout(clients_hdr_row)

        self.client_search = QLineEdit()
        self.client_search.setObjectName("ExtSearchInput")
        self.client_search.setPlaceholderText(tr("extensions.dlg.search_clients"))
        self.client_search.setClearButtonEnabled(True)
        self.client_search.textChanged.connect(self._filter_clients)
        root.addWidget(self.client_search)

        pills_row = QHBoxLayout()
        pills_row.setContentsMargins(0, 0, 0, 0)
        pills_row.setSpacing(8)
        self.select_all_btn = QPushButton(tr("extensions.dlg.select_all"))
        self.select_all_btn.setObjectName("ExtPillBtn")
        self.select_all_btn.setAutoDefault(False)
        self.select_all_btn.clicked.connect(self._select_all_visible_clients)
        self.clear_selection_btn = QPushButton(tr("extensions.dlg.clear_selection"))
        self.clear_selection_btn.setObjectName("ExtPillBtn")
        self.clear_selection_btn.setAutoDefault(False)
        self.clear_selection_btn.clicked.connect(self._clear_all_clients)
        pills_row.addWidget(self.select_all_btn)
        pills_row.addWidget(self.clear_selection_btn)
        pills_row.addStretch(1)
        root.addLayout(pills_row)

        self._client_rows: list[tuple[str, str, QCheckBox]] = []
        self.clients_scroll = QScrollArea()
        self.clients_scroll.setObjectName("ExtListBox")
        self.clients_scroll.setWidgetResizable(True)
        self.clients_scroll.setFrameShape(QFrame.Shape.NoFrame)
        list_max_h = max(160, fm.height() * 8 + 24)
        self.clients_scroll.setMaximumHeight(list_max_h)

        clients_viewport = QWidget()
        clients_viewport.setObjectName("ExtListViewport")
        clients_list_lay = QVBoxLayout(clients_viewport)
        clients_list_lay.setContentsMargins(10, 8, 10, 8)
        clients_list_lay.setSpacing(4)

        known_entries: list[dict[str, str]] = [
            {
                "client_id": str(c.get("client_id") or "").strip(),
                "display_name": str(c.get("display_name") or c.get("client_name") or c.get("client_id") or "").strip(),
            }
            for c in (oauth_clients or [])
            if str(c.get("client_id") or "").strip()
        ]
        known_ids = {c["client_id"] for c in known_entries}
        for orphan_id in sorted(self._selected_clients - known_ids):
            known_entries.append({
                "client_id": orphan_id,
                "display_name": f"{_short_client_id(orphan_id)} ({tr('extensions.dlg.client_unknown_suffix')})",
            })

        for entry in known_entries:
            cid = entry["client_id"]
            dname = entry["display_name"]
            chk = QCheckBox(dname)
            chk.setObjectName("ExtCheckItem")
            chk.setToolTip(f"{dname}\nID: {cid}")
            chk.setChecked(cid in self._selected_clients)
            chk.toggled.connect(lambda checked, client_id=cid: self._on_client_toggled(client_id, checked))
            clients_list_lay.addWidget(chk)
            self._client_rows.append((cid, f"{dname} {cid}".lower(), chk))

        self._clients_empty_label = QLabel(tr("extensions.dlg.clients_empty"))
        self._clients_empty_label.setObjectName("ExtModeDesc")
        self._clients_empty_label.setWordWrap(True)
        clients_list_lay.addWidget(self._clients_empty_label)
        clients_list_lay.addStretch(1)
        self.clients_scroll.setWidget(clients_viewport)
        client_row_h = max(26, fm.height() + 10)
        if 1 <= len(self._client_rows) <= 6:
            self.clients_scroll.setMinimumHeight(min(list_max_h, len(self._client_rows) * client_row_h + 18))
        else:
            self.clients_scroll.setMinimumHeight(max(84, fm.height() * 3 + 20))
        root.addWidget(self.clients_scroll, 1)

        footer = ModalFooter(
            cancel_text=tr("extensions.dlg.cancel"),
            primary_text=tr("extensions.dlg.save"),
            parent=self,
        )
        self.cancel_btn = footer.cancel_btn
        self.save_btn = footer.primary_btn
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn.clicked.connect(self.accept)
        self.save_btn.setEnabled(not bool(self._clients_error))
        root.addWidget(footer)

        if self._clients_error:
            self.select_all_btn.setEnabled(False)
            self.clear_selection_btn.setEnabled(False)

        self._filter_clients(self.client_search.text())
        self._update_client_counter()
        theme.apply_to_widget(self)

    def _on_client_toggled(self, client_id: str, checked: bool) -> None:
        if checked:
            self._selected_clients.add(client_id)
        else:
            self._selected_clients.discard(client_id)
        self._update_client_counter()

    def _filter_clients(self, query: str) -> None:
        q = (query or "").strip().lower()
        visible_count = 0
        for _cid, haystack, chk in self._client_rows:
            matches = (not q) or (q in haystack)
            chk.setVisible(matches)
            if matches:
                visible_count += 1
        if visible_count == 0:
            self._clients_empty_label.setText(
                tr("extensions.dlg.clients_no_match" if self._client_rows and q else "extensions.dlg.clients_empty")
            )
            self._clients_empty_label.setVisible(True)
        else:
            self._clients_empty_label.setVisible(False)
        if not self._clients_error:
            self.select_all_btn.setEnabled(visible_count > 0)
            self.clear_selection_btn.setEnabled(bool(self._selected_clients) or bool(self._client_rows))

    def _select_all_visible_clients(self) -> None:
        for cid, _haystack, chk in self._client_rows:
            if chk.isVisible():
                self._selected_clients.add(cid)
                chk.blockSignals(True)
                chk.setChecked(True)
                chk.blockSignals(False)
        self._update_client_counter()

    def _clear_all_clients(self) -> None:
        self._selected_clients.clear()
        for _cid, _haystack, chk in self._client_rows:
            chk.blockSignals(True)
            chk.setChecked(False)
            chk.blockSignals(False)
        self._update_client_counter()

    def _update_client_counter(self) -> None:
        self.clients_counter.setText(tr("extensions.dlg.selected_count", count=len(self._selected_clients)))

    def allowed_clients(self) -> tuple[str, ...]:
        ordered: list[str] = []
        seen: set[str] = set()
        for cid, _haystack, _chk in self._client_rows:
            if cid in self._selected_clients and cid not in seen:
                ordered.append(cid)
                seen.add(cid)
        for cid in sorted(self._selected_clients - seen):
            ordered.append(cid)
        return tuple(ordered)


ExtensionClientAccessDialog = ExtensionPermissionsDialog


class ExtensionSecretsDialog(SilentDialog):
    """Owner-local dialog for writing or clearing declared extension secrets in SecretStore."""

    def __init__(
        self,
        info: dict[str, Any],
        *,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._info = dict(info)
        self._secret_keys = [str(k).strip() for k in (info.get("secret_keys") or []) if str(k).strip()]
        self._configured = {
            str(k).strip() for k in (info.get("configured_secret_keys") or []) if str(k).strip()
        }
        self.setWindowTitle(f"{tr('extensions.dlg.secrets_title')} — {info['name']}")
        self.setMinimumWidth(520)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        desc = QLabel(tr("extensions.dlg.secrets_desc"), self)
        desc.setObjectName("ModalMutedNote")
        desc.setWordWrap(True)
        root.addWidget(desc)

        self._inputs: dict[str, PasswordLineEdit] = {}
        self._clears: dict[str, QCheckBox] = {}
        for key in self._secret_keys:
            card = QFrame(self)
            card.setObjectName("ModalInfoCard")
            lay = QVBoxLayout(card)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(6)

            hdr = QHBoxLayout()
            hdr.setContentsMargins(0, 0, 0, 0)
            hdr.setSpacing(8)
            key_lbl = make_field_label(key, card)
            is_set = key in self._configured
            status_badge = Badge(
                tr("extensions.dlg.secret_set" if is_set else "extensions.dlg.secret_unset"),
                variant="ok" if is_set else "neutral",
                parent=card,
            )
            hdr.addWidget(key_lbl, 1)
            hdr.addWidget(status_badge, 0)
            lay.addLayout(hdr)

            pwd = PasswordLineEdit(tr("extensions.dlg.secret_placeholder"), parent=card)
            lay.addWidget(pwd)
            self._inputs[key] = pwd

            if is_set:
                clr = QCheckBox(tr("extensions.dlg.secret_clear"), card)
                clr.setObjectName("ModalCheck")
                clr.toggled.connect(lambda checked, edit=pwd: edit.setEnabled(not checked))
                lay.addWidget(clr)
                self._clears[key] = clr

            root.addWidget(card)

        self.footer = ModalFooter(
            cancel_text=tr("extensions.dlg.cancel"),
            primary_text=tr("extensions.dlg.save"),
            parent=self,
        )
        self.cancel_btn = self.footer.cancel_btn
        self.save_btn = self.footer.primary_btn
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn.clicked.connect(self.accept)
        root.addWidget(self.footer)
        theme.apply_to_widget(self)

    def secret_updates(self) -> dict[str, str]:
        """Return only keys where the owner entered a new non-empty value."""
        updates: dict[str, str] = {}
        for key, edit in self._inputs.items():
            clear_chk = self._clears.get(key)
            if clear_chk is not None and clear_chk.isChecked():
                continue
            val = edit.text()
            if val:
                updates[key] = val
        return updates

    def secret_clears(self) -> tuple[str, ...]:
        """Return declared keys explicitly marked for removal."""
        return tuple(key for key, chk in self._clears.items() if chk.isChecked())


def _localize_owner_choice(choice: str) -> str:
    if choice == "isolated":
        return tr("extensions.owner_setting.choice.isolated")
    if choice == "existing":
        return tr("extensions.owner_setting.choice.existing")
    return choice


class ExtensionOwnerSettingsDialog(SilentDialog):
    """Owner-local dialog for selecting declared choice settings (e.g. OpenCode profile_mode)."""

    def __init__(
        self,
        info: dict[str, Any],
        *,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._info = dict(info)
        self._settings = [dict(s) for s in (info.get("owner_settings") or []) if isinstance(s, dict)]
        self.setWindowTitle(f"{tr('extensions.dlg.owner_settings_title')} — {info['name']}")
        self.setMinimumWidth(540)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(10)

        desc = QLabel(tr("extensions.dlg.owner_settings_desc"), self)
        desc.setObjectName("ModalMutedNote")
        desc.setWordWrap(True)
        root.addWidget(desc)

        self._combos: dict[str, SafeComboBox] = {}
        for spec in self._settings:
            key = str(spec.get("key") or "").strip()
            if not key:
                continue
            card = QFrame(self)
            card.setObjectName("ModalInfoCard")
            lay = QVBoxLayout(card)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(6)

            title = str(spec.get("title") or key).strip()
            lay.addWidget(make_field_label(title, card))

            spec_desc = str(spec.get("description") or "").strip()
            if spec_desc:
                note = QLabel(spec_desc, card)
                note.setObjectName("ModalMutedNote")
                note.setWordWrap(True)
                lay.addWidget(note)

            combo = SafeComboBox(card)
            combo.setObjectName("ModalCombo")
            choices = [str(c) for c in (spec.get("choices") or []) if str(c).strip()]
            for ch in choices:
                combo.addItem(_localize_owner_choice(ch), ch)
            current = str(spec.get("current_value") or spec.get("default") or "")
            idx = combo.findData(current)
            combo.setCurrentIndex(max(idx, 0))
            lay.addWidget(combo)
            self._combos[key] = combo
            root.addWidget(card)

        self.footer = ModalFooter(
            cancel_text=tr("extensions.dlg.cancel"),
            primary_text=tr("extensions.dlg.save"),
            parent=self,
        )
        self.cancel_btn = self.footer.cancel_btn
        self.save_btn = self.footer.primary_btn
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn.clicked.connect(self.accept)
        root.addWidget(self.footer)
        theme.apply_to_widget(self)

    def selected_settings(self) -> dict[str, str]:
        return {
            key: str(combo.currentData() or "")
            for key, combo in self._combos.items()
            if str(combo.currentData() or "")
        }


class ExtensionsPage(PageScaffold):
    """Local Extensions catalog, verified package installation, permissions, UI, rollback & logs."""

    toast_requested = pyqtSignal(str)
    status_message = pyqtSignal(str, str)
    secrets_changed = pyqtSignal()

    def __init__(
        self,
        *,
        extensions_dir: Path | None = None,
        catalog_dir: Path | None = None,
        secret_store: SecretStore | None = None,
        redactor: SecretRedactor | None = None,
        oauth_store_path_fn: Callable[[], Path] | None = None,
        oauth_url_provider: Callable[[], str] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(scroll=False, parent=parent)
        self.content.setSpacing(10)
        self._base_dir = extensions_dir or (user_data_dir() / "extensions")
        self._oauth_store_path_fn = oauth_store_path_fn or default_store_path
        self._oauth_url_provider = oauth_url_provider
        self._redactor = redactor or SecretRedactor()
        self._store = ExtensionStore(
            self._base_dir,
            secret_store=secret_store or SecretStore(self._base_dir.parent / "secrets"),
        )
        self.manager = ExtensionManager(self._store, catalog_dir=catalog_dir, redactor=self._redactor)

        self._installed_cache: list[dict[str, Any]] = []
        self._catalog_cache: list[dict[str, Any]] = []
        self._selected_id: str | None = None
        self._tool_switches: dict[str, ToggleSwitch] = {}
        self._capability_switches: dict[str, ToggleSwitch] = {}

        self.set_header(tr("extensions.title"), tr("extensions.lead"))

        self.guide_btn = management_guide_button("extensions", self)
        self.header_actions.addWidget(self.guide_btn)

        self.search_input = QLineEdit()
        self.search_input.setObjectName("UiInput")
        self.search_input.setPlaceholderText(tr("extensions.search"))
        self.search_input.textChanged.connect(self.refresh_all)

        self.install_zip_btn = QPushButton(tr("extensions.btn.install_zip"))
        self.install_zip_btn.setObjectName("Accent")
        self.install_zip_btn.clicked.connect(self.install_zip_interactive)
        self.refresh_btn = QPushButton(tr("extensions.btn.refresh"))
        self.refresh_btn.setObjectName("Ghost")
        self.refresh_btn.clicked.connect(self.refresh_all)
        compact_management_button(self.install_zip_btn, primary=True)
        self.header_actions.addWidget(self.install_zip_btn)
        self.collection_toolbar = management_toolbar(
            self.search_input, (self.refresh_btn,), compact=True, reference=True, show_filter_button=False,
        )

        self.collection_tabs = ManagementTabs()
        self.collection_tabs.setObjectName("ReferenceCollectionTabs")
        self.detail_tabs = ManagementTabs()

        top_widget = ManagementPanel()
        top_widget.setObjectName("ReferenceToolbar")
        top_widget.body.setContentsMargins(0, 0, 0, 0)
        top_lay = top_widget.body

        self._installed_hdr = SectionHeader(tr("extensions.installed.title"))
        top_lay.addWidget(self._installed_hdr)
        self.installed_table = DataTable([
            tr("extensions.col.id"),
            tr("extensions.col.name"),
            tr("extensions.col.version"),
            tr("extensions.col.status"),
            tr("extensions.col.trust"),
            tr("extensions.col.perms"),
            "",
        ])
        self.installed_table.setMinimumHeight(88)
        self.installed_table.itemSelectionChanged.connect(self._on_installed_selected)
        self.installed_table.set_row_menu_provider(self._build_installed_row_menu)
        top_lay.addWidget(self.installed_table, 1)

        self.empty_state = EmptyState("extensions", tr("extensions.empty.title"), tr("extensions.empty.desc"))
        self.empty_state.setMinimumHeight(112)
        top_lay.addWidget(self.empty_state)

        self._catalog_hdr = SectionHeader(tr("extensions.catalog.title"))
        self.collection_tabs.add_section(top_widget, "extensions.installed.title", self._installed_hdr)
        catalog_panel = ManagementPanel()
        catalog_panel.body.addWidget(self._catalog_hdr)
        self.catalog_table = DataTable([
            tr("extensions.col.id"),
            tr("extensions.col.name"),
            tr("extensions.col.version"),
            tr("extensions.col.perms"),
            tr("extensions.col.desc"),
            "",
        ])
        self.catalog_table.setMinimumHeight(88)
        self.catalog_table.set_row_menu_provider(self._build_catalog_row_menu)
        catalog_panel.body.addWidget(self.catalog_table, 1)
        self.collection_tabs.add_section(catalog_panel, "extensions.catalog.title", self._catalog_hdr)

        ui_panel = ManagementPanel()
        ui_col = ui_panel.body
        self._ui_hdr = SectionHeader(tr("extensions.details.ui"))
        ui_col.addWidget(self._ui_hdr)
        self.ui_preview = QPlainTextEdit()
        self.ui_preview.setObjectName("ConsoleLog")
        self.ui_preview.setReadOnly(True)
        self.ui_preview.setMinimumHeight(64)
        ui_col.addWidget(self.ui_preview, 1)

        logs_panel = ManagementPanel()
        logs_col = logs_panel.body
        self._logs_hdr = SectionHeader(tr("extensions.details.logs"))
        logs_col.addWidget(self._logs_hdr)
        self.logs_view = QPlainTextEdit()
        self.logs_view.setObjectName("ConsoleLog")
        self.logs_view.setReadOnly(True)
        self.logs_view.setMinimumHeight(64)
        logs_col.addWidget(self.logs_view, 1)

        self.reference_tools = QWidget()
        ext_tools_lay = QVBoxLayout(self.reference_tools)
        ext_tools_lay.setContentsMargins(0, 0, 0, 0)
        ext_tools_lay.setSpacing(10)

        ext_tool_heading = QHBoxLayout()
        ext_tool_heading.setSpacing(6)
        self.ext_tool_list_title = QLabel(tr("extensions.tools.list_title"))
        self.ext_tool_list_title.setObjectName("SectionTitle")
        self.ext_tool_policy_info = QLabel()
        self.ext_tool_policy_info.setFixedSize(16, 16)
        self.ext_tool_policy_info.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.ext_tool_policy_info.setCursor(Qt.CursorShape.WhatsThisCursor)
        self.ext_tool_policy_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        self.ext_tool_count = QLabel()
        self.ext_tool_count.setObjectName("Hint")
        ext_tool_heading.addWidget(self.ext_tool_list_title)
        ext_tool_heading.addWidget(self.ext_tool_policy_info)
        ext_tool_heading.addStretch(1)
        ext_tool_heading.addWidget(self.ext_tool_count)
        ext_tools_lay.addLayout(ext_tool_heading)

        ext_controls_row = QHBoxLayout()
        ext_controls_row.setContentsMargins(0, 0, 0, 0)
        ext_controls_row.setSpacing(6)
        self.ext_tool_search = QLineEdit()
        self.ext_tool_search.setObjectName("UiInput")
        self.ext_tool_search.setFixedHeight(34)
        self.ext_tool_search.setClearButtonEnabled(True)
        self.ext_tool_search.setPlaceholderText(tr("extensions.tools.search"))
        self.ext_tool_search_icon = self.ext_tool_search.addAction(
            icons.vector_icon("search", theme.TEXT_MUTED, 15),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        self.ext_tool_search.textChanged.connect(lambda _txt: self._render_extension_tools())
        self.ext_enable_all_tools_btn = QPushButton(tr("tools.btn.enable_all"))
        self.ext_enable_all_tools_btn.setObjectName("ExtPillBtn")
        self.ext_enable_all_tools_btn.clicked.connect(lambda: self._set_all_extension_tools_enabled(True))
        self.ext_disable_all_tools_btn = QPushButton(tr("tools.btn.disable_all"))
        self.ext_disable_all_tools_btn.setObjectName("ExtPillBtn")
        self.ext_disable_all_tools_btn.clicked.connect(lambda: self._set_all_extension_tools_enabled(False))
        ext_controls_row.addWidget(self.ext_tool_search, 1)
        ext_controls_row.addWidget(self.ext_enable_all_tools_btn)
        ext_controls_row.addWidget(self.ext_disable_all_tools_btn)
        ext_tools_lay.addLayout(ext_controls_row)

        self.ext_tool_scroll = QScrollArea()
        self.ext_tool_scroll.setWidgetResizable(True)
        self.ext_tool_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.ext_tool_scroll.setObjectName("ReferenceOverview")
        self.ext_tool_host = QWidget()
        self.ext_tool_rows = QVBoxLayout(self.ext_tool_host)
        self.ext_tool_rows.setContentsMargins(0, 0, 0, 0)
        self.ext_tool_rows.setSpacing(0)
        self.ext_tool_scroll.setWidget(self.ext_tool_host)
        ext_tools_lay.addWidget(self.ext_tool_scroll, 1)

        self.reference_permissions = QWidget()
        self.reference_permissions.setObjectName("ReferenceOverview")
        cap_lay = QVBoxLayout(self.reference_permissions)
        cap_lay.setContentsMargins(0, 4, 0, 0)
        cap_lay.setSpacing(10)

        cap_heading = QHBoxLayout()
        cap_heading.setSpacing(6)
        self.ext_cap_title = QLabel(tr("extensions.cap.title"))
        self.ext_cap_title.setObjectName("SectionTitle")
        self.ext_cap_info = QLabel()
        self.ext_cap_info.setFixedSize(16, 16)
        self.ext_cap_info.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.ext_cap_info.setCursor(Qt.CursorShape.WhatsThisCursor)
        self.ext_cap_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        self.ext_cap_info.setToolTip(tr("extensions.cap.info"))
        self.ext_cap_count = QLabel()
        self.ext_cap_count.setObjectName("Hint")
        cap_heading.addWidget(self.ext_cap_title)
        cap_heading.addWidget(self.ext_cap_info)
        cap_heading.addStretch(1)
        cap_heading.addWidget(self.ext_cap_count)
        cap_lay.addLayout(cap_heading)

        self.ext_cap_scroll = QScrollArea()
        self.ext_cap_scroll.setWidgetResizable(True)
        self.ext_cap_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.ext_cap_scroll.setObjectName("ReferenceOverview")
        self.ext_cap_host = QWidget()
        self.ext_cap_rows = QVBoxLayout(self.ext_cap_host)
        self.ext_cap_rows.setContentsMargins(0, 0, 0, 0)
        self.ext_cap_rows.setSpacing(0)
        self.ext_cap_scroll.setWidget(self.ext_cap_host)
        cap_lay.addWidget(self.ext_cap_scroll, 1)

        self.detail_tabs.add_section(self.reference_tools, "reference.tab.tools")
        self.detail_tabs.add_section(self.reference_permissions, "management.reference.permissions")
        self.detail_tabs.add_section(ui_panel, "extensions.details.ui", self._ui_hdr)
        self.detail_tabs.add_section(logs_panel, "extensions.details.logs", self._logs_hdr)
        self.selection_summary = SelectionSummary(self.installed_table, 1, (2, 3, 4, 5), (1, 3, 6), icon="extensions")
        self.selection_summary.set_reference_fields(self._reference_extension_fields)
        self.selection_summary.set_overview_extra("management.reference.extension", "reference.extension.short_desc", "reference.extension.short_note", None)
        self.catalog_summary = SelectionSummary(self.catalog_table, 1, (2, 3, 4), (1, 2, 5), icon="extensions")
        host = selection_inspector(self.selection_summary, self.detail_tabs, overview_index=0, actions=("perms", "toggle"))
        layout = host.layout()
        if isinstance(layout, QVBoxLayout):
            layout.insertWidget(1, self.catalog_summary)
        self.catalog_summary.hide()
        self.collection_tabs.currentChanged.connect(self._sync_collection_inspector)
        self.content.addWidget(management_split(collection_with_toolbar(self.collection_toolbar, self.collection_tabs), host), 1)
        self.refresh_all()
        i18n.language_changed.connect(self._on_global_language_changed)

    def _on_global_language_changed(self, *_args: object) -> None:
        if self.window() is self:
            self.retranslate()

    def closeEvent(self, event: QCloseEvent | None) -> None:  # noqa: N802
        self.shutdown()
        super().closeEvent(event)

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()
        self.ext_tool_search_icon.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 15))
        self.ext_tool_policy_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        self.ext_cap_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        for sw in self.ext_tool_host.findChildren(ToggleSwitch):
            sw.apply_theme()
        for sw in self.ext_cap_host.findChildren(ToggleSwitch):
            sw.apply_theme()
        rule = theme.mono_font_css_rule(-2)
        for view in (self.ui_preview, self.logs_view):
            view.setStyleSheet(rule)

    def refresh_all(self) -> None:
        query = self.search_input.text().strip()
        self._installed_cache = self.manager.list_extensions(query=query)
        self._catalog_cache = self.manager.list_catalog(query=query)

        has_inst = bool(self._installed_cache)
        self.installed_table.setVisible(has_inst)
        self.empty_state.setVisible(not has_inst)

        self.installed_table.setRowCount(len(self._installed_cache))
        for row, item in enumerate(self._installed_cache):
            st = item["runtime"]["state"]
            key_revoked = bool(item.get("signing_key_revoked"))
            trust_err = str(item.get("trust_store_error") or "").strip()
            if trust_err:
                status_cell = tr("extensions.status.trust_store_error")
            elif key_revoked:
                status_cell = tr("extensions.status.key_revoked")
            else:
                status_cell = tr(f"extensions.status.{st}")
            trust_cell = item["verified_by"] or item["source"]
            if trust_err:
                trust_cell = f"{trust_cell} [{tr('extensions.status.trust_store_error')}]"
            elif key_revoked:
                trust_cell = f"{trust_cell} [{tr('extensions.status.key_revoked')}]"
            cells = [
                item["id"],
                item["name"],
                item["version"],
                status_cell,
                trust_cell,
                ", ".join(item["granted_permissions"]) or "—",
            ]
            for col, text in enumerate(cells):
                cell = QTableWidgetItem(text)
                if trust_err and col in (3, 4):
                    cell.setToolTip(trust_err)
                if col == 3:
                    is_err = bool(trust_err) or key_revoked or st == "crashed"
                    color = theme.ERR if is_err else (theme.OK if st == "running" else theme.IDLE)
                    cell.setData(Qt.ItemDataRole.UserRole, color)
                    cell.setData(
                        Qt.ItemDataRole.UserRole + 42,
                        "err" if is_err else ("ok" if st == "running" else "idle"),
                    )
                self.installed_table.setItem(row, col, cell)
            self.installed_table.set_row_actions_cell(row, 6, tooltip=tr("common.actions"))
        self.installed_table.resizeColumnsToContents()

        self.catalog_table.setRowCount(len(self._catalog_cache))
        for row, cat in enumerate(self._catalog_cache):
            tag = " [installed]" if cat["installed"] else ""
            cells = [
                cat["id"],
                cat["name"] + tag,
                cat["version"],
                ", ".join(cat["permissions"]) or "—",
                extension_manifest_description(str(cat.get("id") or ""), cat),
            ]
            for col, text in enumerate(cells):
                self.catalog_table.setItem(row, col, QTableWidgetItem(text))
            self.catalog_table.set_row_actions_cell(row, 5, tooltip=tr("common.actions"))
        self.catalog_table.resizeColumnsToContents()
        self._refresh_details()

    def _reference_extension_fields(self, row: int) -> list[tuple[str, str]]:
        item = self._installed_at(row)
        if item is None:
            return []
        pub_raw = str(item.get("publisher") or "—")
        pub_text = (
            pub_raw
            if (item.get("publisher_verified") or pub_raw == "—")
            else tr("reference.publisher_unverified", publisher=pub_raw)
        )
        trust_parts = [str(item.get("verification_method") or item.get("verified_by") or "—")]
        if item.get("signer_key_id"):
            trust_parts.append(f"key:{item['signer_key_id']}")
        elif item.get("verified_by"):
            trust_parts.append(str(item["verified_by"]))
        trust_err = str(item.get("trust_store_error") or "").strip()
        if trust_err:
            trust_parts.append(tr("extensions.status.trust_store_error"))
        elif item.get("signing_key_revoked"):
            trust_parts.append(tr("extensions.status.key_revoked"))
        sha = str(item.get("package_sha256") or "")
        short_sha = f"{sha[:12]}…{sha[-6:]}" if len(sha) > 20 else (sha or "—")
        if trust_err:
            status_text = tr("extensions.status.trust_store_error")
        elif item.get("signing_key_revoked"):
            status_text = tr("extensions.status.key_revoked")
        else:
            status_text = tr(f"extensions.status.{item['runtime']['state']}")
        fields = [
            (tr("reference.version"), str(item.get("version") or "—")),
            (tr("reference.category"), str(item.get("category") or "general")),
            (tr("reference.publisher"), pub_text),
            (tr("reference.source"), str(item.get("source") or "—")),
            (tr("reference.trust"), " · ".join(dict.fromkeys(trust_parts))),
            ("SHA-256", short_sha),
            (tr("reference.status"), status_text),
            (tr("reference.execution"), tr("reference.process_isolation")),
        ]
        if trust_err:
            fields.append((tr("extensions.reference.trust_error"), trust_err))
        return fields

    def _installed_at(self, row: int) -> dict[str, Any] | None:
        if 0 <= row < len(self._installed_cache):
            return self._installed_cache[row]
        return None

    def _catalog_at(self, row: int) -> dict[str, Any] | None:
        if 0 <= row < len(self._catalog_cache):
            return self._catalog_cache[row]
        return None

    def _selected_installed(self) -> dict[str, Any] | None:
        item = self._installed_at(self.installed_table.currentRow())
        if item is not None:
            return item
        if self._selected_id:
            return next((x for x in self._installed_cache if x["id"] == self._selected_id), None)
        return None

    def _copy_ext_id(self, ext_id: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(ext_id)
        self.toast_requested.emit(tr("common.copied_id", item_id=ext_id))

    def _build_installed_row_menu(self, row: int) -> list[MenuActionSpec]:
        item = self._installed_at(row)
        if not item:
            return []
        ext_id = str(item["id"])
        enabled = bool(item.get("enabled"))
        actions = [
            MenuActionSpec(
                key="toggle",
                label=tr("extensions.btn.disable") if enabled else tr("extensions.btn.enable"),
                callback=lambda i=item: self._toggle_extension(i),
                icon_name="power",
            ),
            MenuActionSpec(
                key="perms",
                label=tr("extensions.btn.perms"),
                callback=lambda i=item: self._edit_permissions_extension(i),
                icon_name="shield",
            ),
        ]
        if item.get("secret_keys"):
            actions.append(
                MenuActionSpec(
                    key="secrets",
                    label=tr("extensions.btn.secrets"),
                    callback=lambda i=item: self._edit_secrets_extension(i),
                    icon_name="key",
                )
            )
        if item.get("owner_settings"):
            actions.append(
                MenuActionSpec(
                    key="owner_settings",
                    label=tr("extensions.btn.owner_settings"),
                    callback=lambda i=item: self._edit_owner_settings_extension(i),
                    icon_name="settings",
                )
            )
        actions.extend([
            MenuActionSpec(
                key="update",
                label=tr("extensions.btn.update"),
                callback=lambda i=item: self._update_zip_extension(i),
                icon_name="refresh",
            ),
            MenuActionSpec(
                key="rollback",
                label=tr("extensions.btn.rollback"),
                callback=lambda i=item: self._rollback_extension(
                    str(i["id"]),
                    expected_stamp=str(i.get("registry_stamp") or "") or None,
                ),
                icon_name="refresh",
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("common.copy_id"),
                callback=lambda eid=ext_id: self._copy_ext_id(eid),
                icon_name="copy",
                separator_before=True,
            ),
            MenuActionSpec(
                key="uninstall",
                label=tr("extensions.btn.uninstall"),
                callback=lambda i=item: self._uninstall_extension(i),
                icon_name="trash",
                danger=True,
                separator_before=True,
            ),
        ])
        return actions

    def _build_catalog_row_menu(self, row: int) -> list[MenuActionSpec]:
        cat = self._catalog_at(row)
        if not cat:
            return []
        ext_id = str(cat["id"])
        return [
            MenuActionSpec(
                key="install",
                label=tr("extensions.btn.install_official"),
                callback=lambda eid=ext_id: self._install_catalog_id(eid),
                icon_name="import",
                enabled=not bool(cat.get("installed")),
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("common.copy_id"),
                callback=lambda eid=ext_id: self._copy_ext_id(eid),
                icon_name="copy",
            ),
        ]

    def _sync_collection_inspector(self, index: int) -> None:
        self.selection_summary.setVisible(index == 0)
        self.catalog_summary.setVisible(index == 1)
        self.detail_tabs.setVisible(index == 0)

    def _on_installed_selected(self) -> None:
        item = self._selected_installed()
        self._selected_id = item["id"] if item else None
        self._refresh_details()

    def _update_ext_tool_policy_info(self, item: dict[str, Any] | None) -> None:
        inactive = item is not None and not bool(item.get("enabled"))
        tip = tr("extensions.tools.policy_note_inactive" if inactive else "extensions.tools.policy_note")
        self.ext_tool_policy_info.setToolTip(tip)
        self.ext_tool_policy_info.setAccessibleDescription(tip)
        self.ext_tool_list_title.setToolTip(tip)

    def _update_ext_tool_counters(
        self,
        item: dict[str, Any] | None,
        matched_count: int | None = None,
    ) -> None:
        tools = list(item.get("tools") or ()) if item is not None else []
        disabled = set(item.get("disabled_tools") or ()) if item is not None else set()
        total = len(tools)
        enabled_count = sum(1 for t in tools if str(t.get("name") or "") not in disabled)
        has_filter = bool(self.ext_tool_search.text().strip())
        shown = matched_count if matched_count is not None else total
        if has_filter:
            self.ext_tool_count.setText(
                tr("tools.counter.filtered_enabled", shown=shown, enabled=enabled_count, total=total)
            )
        else:
            self.ext_tool_count.setText(tr("tools.counter.enabled", enabled=enabled_count, total=total))
        has_tools = item is not None and total > 0
        self.ext_enable_all_tools_btn.setEnabled(has_tools and enabled_count < total)
        self.ext_disable_all_tools_btn.setEnabled(has_tools and enabled_count > 0)

    def _render_extension_tools(self, item: dict[str, Any] | None = None) -> None:
        if item is None:
            item = self._selected_installed()
        self._tool_switches.clear()
        while self.ext_tool_rows.count():
            it = self.ext_tool_rows.takeAt(0)
            widget = it.widget() if it is not None else None
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()

        self._update_ext_tool_policy_info(item)
        tools = list(item.get("tools") or ()) if item is not None else []
        disabled = set(item.get("disabled_tools") or ()) if item is not None else set()
        ext_id = str(item.get("id") or "") if item is not None else ""
        resolved_descs = {
            str(t.get("name") or "").strip(): extension_tool_description(ext_id, t)
            for t in tools
        }
        query = self.ext_tool_search.text().strip().casefold()
        matched = [
            t
            for t in tools
            if query in str(t.get("name") or "").casefold()
            or (query and query in resolved_descs.get(str(t.get("name") or "").strip(), "").casefold())
        ]
        self._update_ext_tool_counters(item, len(matched))
        if item is None or not tools:
            msg = QLabel(tr("extensions.tools.empty"))
            msg.setObjectName("Hint")
            msg.setWordWrap(True)
            self.ext_tool_rows.addWidget(msg)
            self.ext_tool_rows.addStretch(1)
            return
        if not matched:
            msg = QLabel(tr("extensions.tools.no_match", query=self.ext_tool_search.text().strip()))
            msg.setObjectName("Hint")
            msg.setWordWrap(True)
            self.ext_tool_rows.addWidget(msg)
            self.ext_tool_rows.addStretch(1)
            return

        inactive = not bool(item.get("enabled"))
        for tool in matched:
            tname = str(tool.get("name") or "").strip()
            if not tname:
                continue
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            row.setMinimumHeight(40)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 5, 0, 5)
            layout.setSpacing(10)

            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(2)
            name_lbl = QLabel(tname)
            name_lbl.setTextFormat(Qt.TextFormat.PlainText)
            name_lbl.setObjectName("ReferenceToolName")
            name_lbl.setWordWrap(True)
            text_col.addWidget(name_lbl)
            clean_desc = resolved_descs.get(tname, "")
            if clean_desc:
                desc_lbl = QLabel(clean_desc)
                desc_lbl.setTextFormat(Qt.TextFormat.PlainText)
                desc_lbl.setObjectName("ExtToolDesc")
                desc_lbl.setWordWrap(True)
                text_col.addWidget(desc_lbl)

            globally_enabled = tname not in disabled
            switch = ToggleSwitch()
            switch.blockSignals(True)
            switch.setChecked(globally_enabled)
            switch.blockSignals(False)
            switch.setProperty("extensionId", ext_id)
            switch.setProperty("extensionToolName", tname)
            tip = tr(
                "extensions.tools.toggle_tip_inactive" if inactive else "extensions.tools.toggle_tip",
                tool=tname,
            )
            switch.setToolTip(tip)
            switch.setAccessibleName(tip)
            switch.toggled.connect(
                lambda checked, eid=ext_id, tn=tname, w=switch: self._on_extension_tool_toggled(
                    eid, tn, checked, w
                )
            )
            self._tool_switches[tname] = switch
            layout.addLayout(text_col, 1)
            layout.addWidget(switch, 0, Qt.AlignmentFlag.AlignVCenter)
            self.ext_tool_rows.addWidget(row)
        self.ext_tool_rows.addStretch(1)

    def _sync_cached_extension_record(self, updated: dict[str, Any]) -> None:
        ext_id = updated.get("id")
        for idx, entry in enumerate(self._installed_cache):
            if entry.get("id") == ext_id:
                self._installed_cache[idx] = updated
                break

    def _on_extension_tool_toggled(
        self,
        ext_id: str,
        tool_name: str,
        enabled: bool,
        switch: ToggleSwitch,
    ) -> None:
        item = self._selected_installed()
        expected_stamp = str((item or {}).get("registry_stamp") or "") or None
        try:
            updated = self.manager.set_tool_enabled(
                ext_id, tool_name, enabled, expected_stamp=expected_stamp
            )
        except Exception as exc:  # noqa: BLE001
            actual_item: dict[str, Any] | None = None
            try:
                actual_item = self.manager.info(ext_id)
                self._sync_cached_extension_record(actual_item)
            except Exception:  # noqa: BLE001
                actual_item = self._selected_installed()
            actual_disabled = set((actual_item or {}).get("disabled_tools") or ())
            switch.blockSignals(True)
            switch.setChecked(tool_name not in actual_disabled)
            switch.blockSignals(False)
            self._update_ext_tool_counters(actual_item, len(self._tool_switches))
            detail = self._redactor.redact_text(str(exc)) or type(exc).__name__
            self.status_message.emit(
                tr("extensions.tools.save_error", tool=tool_name, reason=detail),
                "error",
            )
            return

        self._sync_cached_extension_record(updated)
        actual_disabled = set(updated.get("disabled_tools") or ())
        actual_state = tool_name not in actual_disabled
        if switch.isChecked() != actual_state:
            switch.blockSignals(True)
            switch.setChecked(actual_state)
            switch.blockSignals(False)
        self._update_ext_tool_counters(updated, len(self._tool_switches))
        self._render_extension_permissions(updated)

    def _set_all_extension_tools_enabled(self, enabled: bool) -> None:
        item = self._selected_installed()
        if not item:
            return
        ext_id = str(item.get("id") or "")
        ext_name = str(item.get("name") or ext_id)
        expected_stamp = str(item.get("registry_stamp") or "") or None
        try:
            updated = self.manager.set_all_tools_enabled(
                ext_id, enabled, expected_stamp=expected_stamp
            )
        except Exception as exc:  # noqa: BLE001
            actual_item: dict[str, Any] | None = None
            try:
                actual_item = self.manager.info(ext_id)
                self._sync_cached_extension_record(actual_item)
            except Exception:  # noqa: BLE001
                actual_item = item
            actual_disabled = set((actual_item or {}).get("disabled_tools") or ())
            for tname, sw in self._tool_switches.items():
                sw.blockSignals(True)
                sw.setChecked(tname not in actual_disabled)
                sw.blockSignals(False)
            self._update_ext_tool_counters(actual_item, len(self._tool_switches))
            detail = self._redactor.redact_text(str(exc)) or type(exc).__name__
            self.status_message.emit(
                tr("extensions.tools.bulk_error", name=ext_name, reason=detail),
                "error",
            )
            return

        self._sync_cached_extension_record(updated)
        actual_disabled = set(updated.get("disabled_tools") or ())
        for tname, sw in self._tool_switches.items():
            actual_state = tname not in actual_disabled
            if sw.isChecked() != actual_state:
                sw.blockSignals(True)
                sw.setChecked(actual_state)
                sw.blockSignals(False)
        self._update_ext_tool_counters(updated, len(self._tool_switches))
        self._render_extension_permissions(updated)

    def _on_extension_capability_toggled(
        self,
        ext_id: str,
        perm: str,
        enabled: bool,
        switch: ToggleSwitch,
    ) -> None:
        item = self._selected_installed()
        current_perms = list((item or {}).get("granted_permissions") or ())
        requested = [str(p) for p in ((item or {}).get("requested_permissions") or ()) if str(p).strip()]
        perm_set = set(current_perms)
        if enabled:
            perm_set.add(perm)
        else:
            perm_set.discard(perm)
        ordered = [p for p in requested if p in perm_set]
        expected_stamp = str((item or {}).get("registry_stamp") or "") or None
        try:
            updated = self.manager.set_capabilities(
                ext_id, ordered, expected_stamp=expected_stamp
            )
        except Exception as exc:  # noqa: BLE001
            actual_item: dict[str, Any] | None = None
            try:
                actual_item = self.manager.info(ext_id)
                self._sync_cached_extension_record(actual_item)
            except Exception:  # noqa: BLE001
                actual_item = item
            actual_granted = set((actual_item or {}).get("granted_permissions") or ())
            switch.blockSignals(True)
            switch.setChecked(perm in actual_granted)
            switch.blockSignals(False)
            self._update_ext_cap_counter(actual_item)
            detail = self._redactor.redact_text(str(exc)) or type(exc).__name__
            self.status_message.emit(tr("extensions.cap.save_error", perm=perm, reason=detail), "error")
            return

        self._sync_cached_extension_record(updated)
        actual_granted = set(updated.get("granted_permissions") or ())
        actual_state = perm in actual_granted
        if switch.isChecked() != actual_state:
            switch.blockSignals(True)
            switch.setChecked(actual_state)
            switch.blockSignals(False)
        self._update_ext_cap_counter(updated)
        for row in range(self.installed_table.rowCount()):
            row_item = self._installed_at(row)
            if row_item and row_item.get("id") == ext_id:
                cell = self.installed_table.item(row, 5)
                if cell is not None:
                    cell.setText(", ".join(updated.get("granted_permissions") or ()) or "—")
                break

    def _update_ext_cap_counter(self, item: dict[str, Any] | None) -> None:
        requested = [str(p) for p in (item.get("requested_permissions") or ()) if str(p).strip()] if item else []
        granted = set(item.get("granted_permissions") or ()) if item else set()
        if not requested:
            self.ext_cap_count.setText("")
            return
        count = sum(1 for p in requested if p in granted)
        self.ext_cap_count.setText(tr("extensions.cap.counter", granted=count, total=len(requested)))

    def _render_extension_permissions(self, item: dict[str, Any] | None) -> None:
        self._capability_switches.clear()
        while self.ext_cap_rows.count():
            it = self.ext_cap_rows.takeAt(0)
            widget = it.widget() if it is not None else None
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()

        self._update_ext_cap_counter(item)
        requested = [str(p) for p in (item.get("requested_permissions") or ()) if str(p).strip()] if item else []
        granted = set(item.get("granted_permissions") or ()) if item else set()
        if item is None or not requested:
            msg = QLabel(tr("extensions.cap.none"))
            msg.setObjectName("Hint")
            msg.setWordWrap(True)
            self.ext_cap_rows.addWidget(msg)
            self.ext_cap_rows.addStretch(1)
            return

        ext_id = str(item.get("id") or "")
        for perm in requested:
            row = QWidget()
            row.setObjectName("ReferenceKV")
            row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            row.setMinimumHeight(40)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 5, 0, 5)
            layout.setSpacing(10)

            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(2)
            name_lbl = QLabel(perm)
            name_lbl.setTextFormat(Qt.TextFormat.PlainText)
            name_lbl.setObjectName("ReferenceToolName")
            text_col.addWidget(name_lbl)
            desc = tr(f"extensions.cap.{perm}")
            if desc and not desc.startswith("extensions.cap."):
                desc_lbl = QLabel(desc)
                desc_lbl.setTextFormat(Qt.TextFormat.PlainText)
                desc_lbl.setObjectName("ExtToolDesc")
                desc_lbl.setWordWrap(True)
                text_col.addWidget(desc_lbl)

            sw = ToggleSwitch()
            sw.blockSignals(True)
            sw.setChecked(perm in granted)
            sw.blockSignals(False)
            sw.setAccessibleName(perm)
            sw.toggled.connect(
                lambda checked, eid=ext_id, p=perm, w=sw: self._on_extension_capability_toggled(
                    eid, p, checked, w
                )
            )
            self._capability_switches[perm] = sw
            layout.addLayout(text_col, 1)
            layout.addWidget(sw, 0, Qt.AlignmentFlag.AlignVCenter)
            self.ext_cap_rows.addWidget(row)
        self.ext_cap_rows.addStretch(1)

    def _refresh_details(self) -> None:
        item = self._selected_installed()
        self._render_extension_tools(item)
        self._render_extension_permissions(item)
        if not item:
            self.ui_preview.setPlainText("—")
            self.logs_view.setPlainText("")
            return
        ext_id = item["id"]
        try:
            ui = self.manager.get_ui(ext_id)
            self.ui_preview.setPlainText(json.dumps(ui, indent=2, ensure_ascii=False))
        except Exception as exc:  # noqa: BLE001
            self.ui_preview.setPlainText(str(exc))
        lines = self.manager.get_logs(ext_id, tail=100)
        self.logs_view.setPlainText("\n".join(lines))

    def install_zip_interactive(self) -> None:
        dlg = InstallZipDialog(manager=self.manager, parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            res = self.manager.install_zip(
                Path(dlg.path_edit.text().strip()),
                expected_sha256=dlg.effective_expected_sha256(),
                owner_confirmed=dlg.confirm_chk.isChecked(),
                enable_after_install=False,
            )
            self._selected_id = res["id"]
            self.toast_requested.emit(tr("extensions.toast.installed", name=res["name"]))
            self.refresh_all()
            self._edit_permissions_extension(res)
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def _install_catalog_id(self, ext_id: str) -> None:
        try:
            res = self.manager.install_official(ext_id, enable_after_install=False)
            self._selected_id = res["id"]
            self.toast_requested.emit(tr("extensions.toast.installed", name=res["name"]))
            self.refresh_all()
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def _toggle_extension(self, item: dict[str, Any]) -> None:
        expected_stamp = str(item.get("registry_stamp") or "") or None
        try:
            if item["enabled"]:
                self.manager.disable(item["id"], expected_stamp=expected_stamp)
            else:
                self.manager.enable(item["id"], expected_stamp=expected_stamp)
            self.refresh_all()
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def toggle_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._toggle_extension(item)

    def _edit_permissions_extension(self, item: dict[str, Any]) -> None:
        expected_stamp = str(item.get("registry_stamp") or "") or self.manager.store.registry_stamp()
        oauth_url = self._oauth_url_provider() if self._oauth_url_provider is not None else ""
        clients, clients_err = load_oauth_clients_for_extension_dialog(
            self._oauth_store_path_fn(), oauth_url
        )
        dlg = ExtensionPermissionsDialog(
            item,
            oauth_clients=clients,
            clients_error=clients_err,
            parent=self,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        if clients_err:
            SilentMessageBox.warning(
                self,
                tr("extensions.dlg.perms_title"),
                tr("extensions.dlg.clients_load_error", reason=clients_err),
            )
            return
        try:
            self.manager.set_client_access(
                item["id"],
                dlg.allowed_clients(),
                expected_stamp=expected_stamp,
            )
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            SilentMessageBox.warning(self, tr("extensions.dlg.perms_title"), str(exc))
            return
        self.toast_requested.emit(tr("extensions.toast.saved"))
        self.refresh_all()

    def edit_permissions_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._edit_permissions_extension(item)

    def _edit_secrets_extension(self, item: dict[str, Any]) -> None:
        if not item.get("secret_keys"):
            return
        dlg = ExtensionSecretsDialog(item, parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        updates = dlg.secret_updates()
        clears = dlg.secret_clears()
        if not updates and not clears:
            return
        try:
            for key in clears:
                self.manager.delete_secret(item["id"], key)
            for key, value in updates.items():
                self.manager.set_secret(item["id"], key, value)
            self.secrets_changed.emit()
            self.toast_requested.emit(tr("extensions.toast.secrets_saved", name=item["name"]))
            self.refresh_all()
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def edit_secrets_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._edit_secrets_extension(item)

    def _edit_owner_settings_extension(self, item: dict[str, Any]) -> None:
        if not item.get("owner_settings"):
            return
        dlg = ExtensionOwnerSettingsDialog(item, parent=self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        selected = dlg.selected_settings()
        if not selected:
            return
        try:
            for key, value in selected.items():
                self.manager.set_owner_setting(item["id"], key, value)
            self.toast_requested.emit(tr("extensions.toast.owner_settings_saved", name=item["name"]))
            self.refresh_all()
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def edit_owner_settings_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._edit_owner_settings_extension(item)

    def _update_zip_extension(self, item: dict[str, Any]) -> None:
        expected_stamp = str(item.get("registry_stamp") or "") or self.manager.store.registry_stamp()
        dlg = InstallZipDialog(
            manager=self.manager,
            expected_ext_id=str(item["id"]),
            mode="update",
            parent=self,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            res = self.manager.update_zip(
                item["id"],
                Path(dlg.path_edit.text().strip()),
                expected_sha256=dlg.effective_expected_sha256(),
                owner_confirmed=dlg.confirm_chk.isChecked(),
                expected_stamp=expected_stamp,
            )
            self.toast_requested.emit(tr("extensions.toast.updated", name=res["name"]))
            self.refresh_all()
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def update_selected_zip(self) -> None:
        item = self._selected_installed()
        if item:
            self._update_zip_extension(item)

    def _rollback_extension(
        self, ext_id: str, *, expected_stamp: str | None = None
    ) -> None:
        try:
            res = self.manager.rollback(ext_id, expected_stamp=expected_stamp)
            self.toast_requested.emit(tr("extensions.toast.rolled_back", name=res["name"]))
            self.refresh_all()
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def rollback_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._rollback_extension(
                item["id"],
                expected_stamp=str(item.get("registry_stamp") or "") or None,
            )

    def _uninstall_extension(self, item: dict[str, Any]) -> None:
        expected_stamp = str(item.get("registry_stamp") or "") or None
        try:
            self.manager.uninstall(item["id"], keep_data=True, expected_stamp=expected_stamp)
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))
            return
        if self._selected_id == item["id"]:
            self._selected_id = None
        self.toast_requested.emit(tr("extensions.toast.removed", name=item["name"]))
        self.refresh_all()

    def uninstall_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._uninstall_extension(item)

    def shutdown(self) -> None:
        try:
            i18n.language_changed.disconnect(self._on_global_language_changed)
        except (TypeError, RuntimeError):
            pass
        self.manager.shutdown_all()

    def retranslate(self) -> None:
        self.set_header(tr("extensions.title"), tr("extensions.lead"))
        self.guide_btn.setText(tr("management.guide.open"))
        self.search_input.setPlaceholderText(tr("extensions.search"))
        self.install_zip_btn.setText(tr("extensions.btn.install_zip"))
        self.refresh_btn.setText(tr("extensions.btn.refresh"))
        self.ext_tool_list_title.setText(tr("extensions.tools.list_title"))
        self.ext_tool_search.setPlaceholderText(tr("extensions.tools.search"))
        self.ext_enable_all_tools_btn.setText(tr("tools.btn.enable_all"))
        self.ext_disable_all_tools_btn.setText(tr("tools.btn.disable_all"))
        self.ext_cap_title.setText(tr("extensions.cap.title"))
        self.ext_cap_info.setToolTip(tr("extensions.cap.info"))
        self._installed_hdr.set_texts(tr("extensions.installed.title"))
        self._catalog_hdr.set_texts(tr("extensions.catalog.title"))
        self._ui_hdr.set_texts(tr("extensions.details.ui"))
        self._logs_hdr.set_texts(tr("extensions.details.logs"))
        self.empty_state.set_content(tr("extensions.empty.title"), tr("extensions.empty.desc"))
        self.installed_table.setHorizontalHeaderLabels([
            tr("extensions.col.id"),
            tr("extensions.col.name"),
            tr("extensions.col.version"),
            tr("extensions.col.status"),
            tr("extensions.col.trust"),
            tr("extensions.col.perms"),
            "",
        ])
        self.catalog_table.setHorizontalHeaderLabels([
            tr("extensions.col.id"),
            tr("extensions.col.name"),
            tr("extensions.col.version"),
            tr("extensions.col.perms"),
            tr("extensions.col.desc"),
            "",
        ])
        self.collection_tabs.retranslate()
        self.detail_tabs.retranslate()
        self.refresh_all()
