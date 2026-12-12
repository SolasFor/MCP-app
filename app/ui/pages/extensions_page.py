"""Extensions GUI page: local catalog, signed/pinned ZIP install, permissions, declarative UI, rollback & logs."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QCloseEvent, QHideEvent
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
from app.ui.components.modal_shell import (
    ModalFooter,
    PasswordLineEdit,
    StructuredInfoDialog,
    WrappedCheckBox,
    ZipDropZone,
    make_field_label,
)
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.table import DataTable
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import (
    LANG_EN,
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

_ELEVATED_EXT_PERMS = frozenset({
    "docker_control",
    "docker_resources",
    "browser_interact",
    "git_write",
})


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
        self.setMinimumWidth(min(540, self.content_bounds().width()))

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

        # Inspect untrusted metadata as plain text; keep consent and actions pinned.
        for label in (self.ext_name_lbl, self.ext_meta_lbl, self.ext_desc_lbl, self.struct_text_lbl, self.trust_text_lbl):
            label.setTextFormat(Qt.TextFormat.PlainText)
        self.preview_scroll = self.scroll_body(self.preview_panel)
        self.preview_panel.hide()
        self.preview_scroll.hide()
        root.addWidget(self.preview_scroll, 1)
        self.confirm_chk = WrappedCheckBox(tr("extensions.dlg.confirm_source"), self)
        self.confirm_chk.setObjectName("ModalCheck")
        self.confirm_chk.toggled.connect(self._update_install_state)
        self.confirm_chk.hide()
        root.addWidget(self.confirm_chk)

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
        self.footer.prefer_cancel()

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
        self.preview_panel.show()
        self.preview_scroll.show()
        self.preview_scroll.verticalScrollBar().setValue(0)
        self.confirm_chk.show()
        self._update_install_state()
        self.resize(self.width(), min(670, self.content_bounds().height()))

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
        fields = QVBoxLayout()
        fields.setSpacing(10)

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

            fields.addWidget(card)

        root.addWidget(self.scroll_body(fields), 1)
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
    """Owner-local dialog for configuring declared typed settings (choice, boolean, integer, string, list)."""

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
        fields = QVBoxLayout()
        fields.setSpacing(10)

        self._combos: dict[str, SafeComboBox] = {}
        self._toggles: dict[str, ToggleSwitch] = {}
        self._spins: dict[str, SafeSpinBox] = {}
        self._edits: dict[str, QLineEdit] = {}
        self._list_edits: dict[str, QPlainTextEdit] = {}
        for spec in self._settings:
            key = str(spec.get("key") or "").strip()
            if not key:
                continue
            stype = str(spec.get("type") or "choice").strip()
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

            cur_val = spec.get("current_value", spec.get("default"))
            if stype == "boolean":
                sw = ToggleSwitch(card)
                sw.setChecked(bool(cur_val))
                lay.addWidget(sw, 0, Qt.AlignmentFlag.AlignLeft)
                self._toggles[key] = sw
            elif stype == "integer":
                spin = SafeSpinBox(card)
                spin.setObjectName("ModalSpin")
                lo = spec.get("min_value")
                hi = spec.get("max_value")
                spin.setRange(int(lo) if lo is not None else -1_000_000, int(hi) if hi is not None else 1_000_000)
                spin.setValue(int(cur_val or 0))
                lay.addWidget(spin)
                self._spins[key] = spin
            elif stype == "string":
                le = QLineEdit(str(cur_val or ""), card)
                le.setObjectName("ModalInput")
                if spec.get("max_length"):
                    le.setMaxLength(int(spec["max_length"]))
                lay.addWidget(le)
                self._edits[key] = le
            elif stype == "string_list":
                hint = QLabel(tr("extensions.owner_settings.list_hint"), card)
                hint.setObjectName("ModalMutedNote")
                lay.addWidget(hint)
                te = QPlainTextEdit(card)
                te.setObjectName("ModalInput")
                te.setFixedHeight(82)
                te.setPlainText("\n".join(str(x) for x in (cur_val or []) if str(x).strip()))
                lay.addWidget(te)
                self._list_edits[key] = te
            else:
                combo = SafeComboBox(card)
                combo.setObjectName("ModalCombo")
                choices = [str(c) for c in (spec.get("choices") or []) if str(c).strip()]
                for ch in choices:
                    combo.addItem(_localize_owner_choice(ch), ch)
                current = str(cur_val or spec.get("default") or "")
                idx = combo.findData(current)
                combo.setCurrentIndex(max(idx, 0))
                lay.addWidget(combo)
                self._combos[key] = combo
            fields.addWidget(card)

        root.addWidget(self.scroll_body(fields), 1)
        self.footer = ModalFooter(
            cancel_text=tr("extensions.dlg.cancel"),
            primary_text=tr("extensions.dlg.save"),
            parent=self,
        )
        self.cancel_btn = self.footer.cancel_btn
        self.save_btn = footer_primary = self.footer.primary_btn
        _ = footer_primary
        self.cancel_btn.clicked.connect(self.reject)
        self.save_btn.clicked.connect(self.accept)
        root.addWidget(self.footer)
        theme.apply_to_widget(self)

    def selected_settings(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, combo in self._combos.items():
            val = str(combo.currentData() or "")
            if val:
                out[key] = val
        for key, sw in self._toggles.items():
            out[key] = sw.isChecked()
        for key, spin in self._spins.items():
            out[key] = int(spin.value())
        for key, le in self._edits.items():
            out[key] = le.text()
        for key, te in self._list_edits.items():
            out[key] = [line.strip() for line in te.toPlainText().splitlines() if line.strip()]
        return out


class _AsyncCancelToken:
    """Lightweight cooperative cancellation token for background ExtensionsPage tasks."""

    __slots__ = ("_event",)

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def is_cancelled(self) -> bool:
        return self._event.is_set()


class ExtensionsPage(PageScaffold):
    """Local Extensions catalog, verified package installation, permissions, UI, rollback & logs."""

    toast_requested = pyqtSignal(str)
    status_message = pyqtSignal(str, str)
    secrets_changed = pyqtSignal()
    extensions_changed = pyqtSignal()
    open_extension_page_requested = pyqtSignal(str)
    pin_page_requested = pyqtSignal(str, bool)
    extension_uninstalled = pyqtSignal(str)

    _async_list_ready = pyqtSignal(int, str, object, object)
    _async_status_ready = pyqtSignal(int, str, object)
    _async_logs_ready = pyqtSignal(int, str, object)
    _async_toggle_phase = pyqtSignal(int, str, str)
    _async_toggle_finished = pyqtSignal(int, str, bool, object, str)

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

        # Owner-local presentation only. Commands still go through the manager and its checks.
        self._installed_snapshot: list[dict[str, Any]] = []
        self._catalog_snapshot: list[dict[str, Any]] = []
        self._installed_cache: list[dict[str, Any]] = []
        self._catalog_cache: list[dict[str, Any]] = []
        self._selected_id: str | None = None
        self.__tool_switches: dict[str, ToggleSwitch] = {}
        self.__capability_switches: dict[str, ToggleSwitch] = {}
        self._pinned_nav_ids: set[str] = set()

        # Bounded background executor, generation counters, and cancellation tokens
        self._executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="mcp-ext-ui")
        self._jobs_lock = threading.Lock()
        self._pending_jobs = 0
        self._shutting_down = False
        self._has_loaded_once = False
        self._list_loading = False
        self._list_gen = 0
        self._detail_gen = 0
        self._toggle_gen = 0
        self._page_cancel = _AsyncCancelToken()
        self._list_cancel = _AsyncCancelToken()
        self._detail_cancel = _AsyncCancelToken()
        self._inflight_toggles: dict[str, str] = {}
        self._tools_dirty = True
        self._perms_dirty = True
        self._status_dirty = True
        self._logs_dirty = True
        self._rendered_tools_sig: tuple[Any, ...] | None = None
        self._rendered_perms_sig: tuple[Any, ...] | None = None
        self._rendered_status_ext_id: str | None = None
        self._rendered_logs_ext_id: str | None = None

        self._async_list_ready.connect(self._on_async_list_ready)
        self._async_status_ready.connect(self._on_async_status_ready)
        self._async_logs_ready.connect(self._on_async_logs_ready)
        self._async_toggle_phase.connect(self._on_async_toggle_phase)
        self._async_toggle_finished.connect(self._on_async_toggle_finished)

        self.set_header(tr("extensions.title"), tr("extensions.lead"))

        self.guide_btn = management_guide_button("extensions", self)
        self.header_actions.addWidget(self.guide_btn)

        self.search_input = QLineEdit()
        self.search_input.setObjectName("UiInput")
        self.search_input.setPlaceholderText(tr("extensions.search"))
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(90)
        self._search_timer.timeout.connect(self._apply_snapshot_filter)
        self.search_input.textChanged.connect(lambda _text: self._search_timer.start())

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
        catalog_panel.setProperty("flatPanel", True)
        catalog_panel.body.setContentsMargins(0, 4, 0, 0)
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
        self.catalog_empty = EmptyState("extensions")
        catalog_panel.body.addWidget(self.catalog_empty)
        self.collection_tabs.add_section(catalog_panel, "extensions.catalog.title", self._catalog_hdr)

        ui_panel = ManagementPanel()
        ui_panel.setProperty("flatPanel", True)
        ui_panel.body.setContentsMargins(0, 4, 0, 0)
        ui_col = ui_panel.body
        self._ui_hdr = SectionHeader(tr("extensions.details.ui"))
        ui_col.addWidget(self._ui_hdr)

        self._ui_actions_bar = QHBoxLayout()
        self._ui_actions_bar.setContentsMargins(0, 0, 0, 0)
        self._ui_actions_bar.setSpacing(8)
        self.ui_sdk_badge = Badge("", variant="neutral", parent=self)
        self.ui_sdk_badge.hide()
        self.ext_readiness_badge = Badge("", variant="neutral", parent=self)
        self.ext_readiness_badge.hide()
        self.open_ext_page_btn = QPushButton(tr("extensions.btn.open_page"))
        self.open_ext_page_btn.setObjectName("Accent")
        compact_management_button(self.open_ext_page_btn, primary=True)
        self.open_ext_page_btn.clicked.connect(self._open_selected_extension_page)
        self.open_ext_page_btn.hide()
        self.pin_ext_page_btn = QPushButton(tr("ext.nav.pin"))
        self.pin_ext_page_btn.setObjectName("Ghost")
        compact_management_button(self.pin_ext_page_btn)
        self.pin_ext_page_btn.clicked.connect(self._toggle_selected_extension_pin)
        self.pin_ext_page_btn.hide()
        self.open_ext_settings_btn = QPushButton(tr("extensions.status.open_settings"))
        self.open_ext_settings_btn.setObjectName("Ghost")
        compact_management_button(self.open_ext_settings_btn)
        self.open_ext_settings_btn.clicked.connect(self._open_selected_extension_settings)
        self.open_ext_settings_btn.hide()
        self._ui_actions_bar.addWidget(self.ui_sdk_badge)
        self._ui_actions_bar.addWidget(self.ext_readiness_badge)
        self._ui_actions_bar.addStretch(1)
        self._ui_actions_bar.addWidget(self.open_ext_page_btn)
        self._ui_actions_bar.addWidget(self.pin_ext_page_btn)
        self._ui_actions_bar.addWidget(self.open_ext_settings_btn)
        ui_col.addLayout(self._ui_actions_bar)

        self._status_scroll = QScrollArea()
        self._status_scroll.setWidgetResizable(True)
        self._status_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._status_scroll.setObjectName("ReferenceOverview")
        self._status_host = QWidget()
        self._status_col = QVBoxLayout(self._status_host)
        self._status_col.setContentsMargins(0, 2, 0, 4)
        self._status_col.setSpacing(10)

        self.ext_status_callout = QFrame()
        self.ext_status_callout.setObjectName("ExtStatusCallout")
        callout_lay = QHBoxLayout(self.ext_status_callout)
        callout_lay.setContentsMargins(12, 10, 12, 10)
        callout_lay.setSpacing(10)
        self.ext_status_callout_lbl = QLabel("")
        self.ext_status_callout_lbl.setWordWrap(True)
        self.ext_status_callout_lbl.setObjectName("FieldLabel")
        self.ext_status_action_btn = QPushButton("")
        self.ext_status_action_btn.setObjectName("Ghost")
        compact_management_button(self.ext_status_action_btn)
        self.ext_status_action_btn.hide()
        callout_lay.addWidget(self.ext_status_callout_lbl, 1)
        callout_lay.addWidget(self.ext_status_action_btn)
        self.ext_status_callout.hide()
        self._status_col.addWidget(self.ext_status_callout)

        self.ext_status_kv_box = QFrame()
        self.ext_status_kv_box.setObjectName("InspectorGroupCard")
        self.ext_status_kv_lay = QVBoxLayout(self.ext_status_kv_box)
        self.ext_status_kv_lay.setContentsMargins(12, 10, 12, 10)
        self.ext_status_kv_lay.setSpacing(6)
        self.ext_status_kv_box.hide()
        self._status_col.addWidget(self.ext_status_kv_box)

        self.ext_status_deps_box = QFrame()
        self.ext_status_deps_box.setObjectName("InspectorGroupCard")
        self.ext_status_deps_lay = QVBoxLayout(self.ext_status_deps_box)
        self.ext_status_deps_lay.setContentsMargins(12, 10, 12, 10)
        self.ext_status_deps_lay.setSpacing(6)
        self.ext_status_deps_box.hide()
        self._status_col.addWidget(self.ext_status_deps_box)

        self.ext_status_contribs_box = QFrame()
        self.ext_status_contribs_box.setObjectName("InspectorGroupCard")
        self.ext_status_contribs_lay = QVBoxLayout(self.ext_status_contribs_box)
        self.ext_status_contribs_lay.setContentsMargins(12, 10, 12, 10)
        self.ext_status_contribs_lay.setSpacing(6)
        self.ext_status_contribs_box.hide()
        self._status_col.addWidget(self.ext_status_contribs_box)

        self.ext_status_providers_box = QFrame()
        self.ext_status_providers_box.setObjectName("InspectorGroupCard")
        self.ext_status_providers_lay = QVBoxLayout(self.ext_status_providers_box)
        self.ext_status_providers_lay.setContentsMargins(12, 10, 12, 10)
        self.ext_status_providers_lay.setSpacing(6)
        self.ext_status_providers_box.hide()
        self._status_col.addWidget(self.ext_status_providers_box)

        self.widget_optin_row = QWidget()
        widget_row_lay = QHBoxLayout(self.widget_optin_row)
        widget_row_lay.setContentsMargins(0, 2, 0, 2)
        widget_row_lay.setSpacing(10)
        widget_txt = QVBoxLayout()
        widget_txt.setContentsMargins(0, 0, 0, 0)
        widget_txt.setSpacing(1)
        self._widget_toggle_title = QLabel(tr("extensions.ui.widget_toggle"))
        self._widget_toggle_title.setObjectName("FieldLabel")
        self._widget_toggle_note = QLabel(tr("extensions.ui.widget_toggle_note"))
        self._widget_toggle_note.setObjectName("Caption")
        self._widget_toggle_note.setWordWrap(True)
        widget_txt.addWidget(self._widget_toggle_title)
        widget_txt.addWidget(self._widget_toggle_note)
        self.widget_optin_switch = ToggleSwitch()
        self.widget_optin_switch.toggled.connect(self._on_dashboard_widget_toggled)
        widget_row_lay.addLayout(widget_txt, 1)
        widget_row_lay.addWidget(self.widget_optin_switch, 0, Qt.AlignmentFlag.AlignVCenter)
        self.widget_optin_row.hide()
        self._status_col.addWidget(self.widget_optin_row)

        self.ui_preview = QPlainTextEdit()
        self.ui_preview.setObjectName("ConsoleLog")
        self.ui_preview.setReadOnly(True)
        self.ui_preview.hide()
        self._status_col.addStretch(1)

        self._ui_tab_pane = ui_panel
        self._status_scroll.setWidget(self._status_host)
        ui_col.addWidget(self._status_scroll, 1)

        logs_panel = ManagementPanel()
        self._logs_tab_pane = logs_panel
        logs_panel.setProperty("flatPanel", True)
        logs_panel.body.setContentsMargins(0, 4, 0, 0)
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
        self.catalog_summary.set_reference_fields(self._reference_catalog_fields)
        host = selection_inspector(self.selection_summary, self.detail_tabs, overview_index=0, actions=("perms", "toggle"))
        self.selection_summary.selection_changed.connect(
            lambda _sel: self._sync_collection_inspector(self.collection_tabs.currentIndex())
        )
        # Keep the identity and actions visible while long permission lists scroll.
        self.catalog_overview = QScrollArea()
        self.catalog_overview.setObjectName("ReferenceOverview")
        self.catalog_overview.setWidgetResizable(True)
        self.catalog_overview.setFrameShape(QFrame.Shape.NoFrame)
        self.catalog_overview.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.catalog_summary.field_layout.setContentsMargins(0, 0, 8, 0)
        self.catalog_summary.field_layout.addStretch(1)
        self.catalog_overview.setWidget(self.catalog_summary.field_panel)
        self.catalog_table.itemSelectionChanged.connect(lambda: self.catalog_overview.verticalScrollBar().setValue(0))
        layout = host.layout()
        if isinstance(layout, QVBoxLayout):
            layout.insertWidget(1, self.catalog_summary)
            layout.insertWidget(2, self.catalog_overview, 1)
        self.catalog_summary.hide()
        self.collection_tabs.currentChanged.connect(self._sync_collection_inspector)
        self.detail_tabs.currentChanged.connect(self._on_detail_tab_changed)
        self._sync_collection_inspector(self.collection_tabs.currentIndex())
        self.content.addWidget(management_split(collection_with_toolbar(self.collection_toolbar, self.collection_tabs), host), 1)
        self.refresh_all()
        i18n.language_changed.connect(self._on_global_language_changed)

    @property
    def _tool_switches(self) -> dict[str, ToggleSwitch]:
        if self._tools_dirty and not self._shutting_down:
            self._ensure_tools_rendered(self._selected_installed())
        return self.__tool_switches

    @property
    def _capability_switches(self) -> dict[str, ToggleSwitch]:
        if self._perms_dirty and not self._shutting_down:
            self._ensure_permissions_rendered(self._selected_installed())
        return self.__capability_switches

    def has_pending_async_work(self) -> bool:
        with self._jobs_lock:
            return self._pending_jobs > 0 or bool(self._inflight_toggles)

    def is_extension_busy(self, ext_id: str) -> bool:
        return (ext_id or "").strip() in self._inflight_toggles

    def wait_for_pending_async(self, timeout_s: float = 10.0) -> bool:
        """Pump Qt events until bounded background tasks finish (for deterministic tests)."""
        app = QApplication.instance()
        deadline = time.perf_counter() + max(0.05, float(timeout_s))
        while time.perf_counter() < deadline:
            if app is not None:
                app.processEvents()
            if not self.has_pending_async_work():
                if app is not None:
                    app.processEvents()
                return True
            time.sleep(0.005)
        if app is not None:
            app.processEvents()
        return not self.has_pending_async_work()

    def _submit_bg_job(self, fn: Callable[[], None]) -> bool:
        if self._shutting_down or self._page_cancel.is_cancelled:
            return False
        with self._jobs_lock:
            self._pending_jobs += 1

        def _runner() -> None:
            try:
                if not self._shutting_down and not self._page_cancel.is_cancelled:
                    fn()
            finally:
                with self._jobs_lock:
                    self._pending_jobs = max(0, self._pending_jobs - 1)

        try:
            self._executor.submit(_runner)
            return True
        except RuntimeError:
            with self._jobs_lock:
                self._pending_jobs = max(0, self._pending_jobs - 1)
            return False

    def on_page_activated(self) -> None:
        """Non-blocking entry path when navigating to Extensions: show cached/loading state & refresh async."""
        if self._shutting_down:
            return
        if "refresh_all" in self.__dict__:
            self.refresh_all()
            return
        if self._installed_cache:
            self.installed_table.setVisible(True)
            self.empty_state.setVisible(False)
        elif not self._has_loaded_once:
            self._list_loading = True
            self.installed_table.setVisible(False)
            self.empty_state.set_content(tr("extensions.loading.list"), "")
            self.empty_state.setVisible(True)
        self.request_refresh_async()

    def request_refresh_async(self) -> None:
        """Fetch updated installed and catalog metadata off the GUI thread."""
        if self._shutting_down:
            return
        self._list_cancel.cancel()
        token = _AsyncCancelToken()
        self._list_cancel = token
        self._list_gen += 1
        gen = self._list_gen

        def _job() -> None:
            if token.is_cancelled or self._shutting_down:
                return
            installed = self.manager.list_extensions()
            if token.is_cancelled or self._shutting_down:
                return
            catalog = self.manager.list_catalog()
            if token.is_cancelled or self._shutting_down:
                return
            self._async_list_ready.emit(gen, "", installed, catalog)

        self._submit_bg_job(_job)

    def _on_async_list_ready(
        self,
        gen: int,
        query: str,
        installed_obj: object,
        catalog_obj: object,
    ) -> None:
        if self._shutting_down or gen != self._list_gen:
            return
        if query:  # Never accept partial search results as the canonical display snapshot.
            return
        self._list_loading = False
        self._has_loaded_once = True
        self._installed_snapshot = list(installed_obj) if isinstance(installed_obj, list) else []
        self._catalog_snapshot = list(catalog_obj) if isinstance(catalog_obj, list) else []
        self._apply_snapshot_filter(refresh_details=True)

    def hideEvent(self, event: QHideEvent | None) -> None:  # noqa: N802
        self._detail_cancel.cancel()
        if event is not None:
            super().hideEvent(event)

    def _on_global_language_changed(self, *_args: object) -> None:
        if self.window() is self:
            self.retranslate()

    def closeEvent(self, event: QCloseEvent | None) -> None:  # noqa: N802
        self.shutdown()
        super().closeEvent(event)

    def apply_theme(self) -> None:
        self.empty_state.apply_theme()
        self.catalog_empty.apply_theme()
        self.ext_tool_search_icon.setIcon(icons.vector_icon("search", theme.TEXT_MUTED, 15))
        self.ext_tool_policy_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        self.ext_cap_info.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        for sw in self.ext_tool_host.findChildren(ToggleSwitch):
            sw.apply_theme()
        for sw in self.ext_cap_host.findChildren(ToggleSwitch):
            sw.apply_theme()
        for sw in self._status_host.findChildren(ToggleSwitch):
            sw.apply_theme()
        self.widget_optin_switch.apply_theme()
        rule = theme.mono_font_css_rule(-2)
        for view in (self.ui_preview, self.logs_view):
            view.setStyleSheet(rule)

    def _compute_installed_row_cells(self, item: dict[str, Any]) -> tuple[list[str], str, str, str]:
        """Return (cells_6, status_color, status_tone, trust_err) incorporating any in-flight toggle."""
        ext_id = str(item.get("id") or "")
        inflight = self._inflight_toggles.get(ext_id, "")
        st = str((item.get("runtime") or {}).get("state") or "stopped")
        key_revoked = bool(item.get("signing_key_revoked"))
        trust_err = str(item.get("trust_store_error") or "").strip()
        if inflight:
            status_cell = tr(f"extensions.status.{inflight}")
            tone = "info" if inflight in ("enabling", "starting") else "warn"
            color = theme.REFERENCE_BLUE if tone == "info" else theme.WARN
        elif trust_err:
            status_cell = tr("extensions.status.trust_store_error")
            tone = "err"
            color = theme.ERR
        elif key_revoked:
            status_cell = tr("extensions.status.key_revoked")
            tone = "err"
            color = theme.ERR
        else:
            status_cell = tr(f"extensions.status.{st}")
            is_err = st == "crashed"
            tone = "err" if is_err else ("ok" if st == "running" else "idle")
            color = theme.ERR if is_err else (theme.OK if st == "running" else theme.IDLE)

        trust_cell = str(item.get("verified_by") or item.get("source") or "")
        if trust_err:
            trust_cell = f"{trust_cell} [{tr('extensions.status.trust_store_error')}]"
        elif key_revoked:
            trust_cell = f"{trust_cell} [{tr('extensions.status.key_revoked')}]"
        cells = [
            ext_id,
            str(item.get("name") or ext_id),
            str(item.get("version") or ""),
            status_cell,
            trust_cell,
            ", ".join(item.get("granted_permissions") or ()) or "—",
        ]
        return cells, color, tone, trust_err

    def _update_single_installed_row_in_place(self, row: int, item: dict[str, Any]) -> None:
        cells, color, tone, trust_err = self._compute_installed_row_cells(item)
        for col, text in enumerate(cells):
            existing = self.installed_table.item(row, col)
            if existing is None:
                cell = QTableWidgetItem(text)
                if trust_err and col in (3, 4):
                    cell.setToolTip(trust_err)
                if col == 3:
                    cell.setData(Qt.ItemDataRole.UserRole, color)
                    cell.setData(Qt.ItemDataRole.UserRole + 42, tone)
                self.installed_table.setItem(row, col, cell)
            else:
                if existing.text() != text:
                    existing.setText(text)
                tip = trust_err if (trust_err and col in (3, 4)) else ""
                if existing.toolTip() != tip:
                    existing.setToolTip(tip)
                if col == 3:
                    if existing.data(Qt.ItemDataRole.UserRole) != color:
                        existing.setData(Qt.ItemDataRole.UserRole, color)
                    if existing.data(Qt.ItemDataRole.UserRole + 42) != tone:
                        existing.setData(Qt.ItemDataRole.UserRole + 42, tone)
        if self.installed_table.cellWidget(row, 6) is None:
            self.installed_table.set_row_actions_cell(row, 6, tooltip=tr("common.actions"))

    def _apply_snapshot_filter(self, *, refresh_details: bool = False) -> None:
        self._search_timer.stop()
        query = self.search_input.text().strip().casefold()

        def matches(item: dict[str, Any], fields: tuple[str, ...]) -> bool:
            return not query or any(query in str(item.get(key) or "").casefold() for key in fields)

        old_selection = self._selected_id
        self._installed_cache = [r for r in self._installed_snapshot if matches(r, ("id", "name"))]
        self._catalog_cache = [
            r for r in self._catalog_snapshot if matches(r, ("id", "name", "description", "category", "publisher"))
            or (query and query in extension_manifest_description(str(r.get("id") or ""), r).casefold())
        ]
        self._apply_tables_from_cache()
        if refresh_details or old_selection != self._selected_id:
            self._refresh_details()

    def _apply_tables_from_cache(self) -> None:
        has_inst = bool(self._installed_cache)
        filtering = bool(self.search_input.text().strip())
        if not has_inst and not self._list_loading:
            if filtering and self._installed_snapshot:
                self.empty_state.set_content(tr("management.filtered_empty"), "")
            else:
                self.empty_state.set_content(tr("extensions.empty.title"), tr("extensions.empty.desc"))
        self.catalog_empty.set_content(
            tr("management.filtered_empty" if filtering and self._catalog_snapshot else "extensions.catalog.empty"), ""
        )
        self.catalog_empty.setVisible(not self._catalog_cache)
        self.catalog_table.setVisible(bool(self._catalog_cache))
        self.installed_table.setVisible(has_inst)
        self.empty_state.setVisible(not has_inst)

        prev_selected_id = self._selected_id
        if not prev_selected_id and self.installed_table.currentRow() >= 0:
            cur_id_item = self.installed_table.item(self.installed_table.currentRow(), 0)
            if cur_id_item is not None:
                prev_selected_id = cur_id_item.text()
        inst_vscroll = self.installed_table.verticalScrollBar().value()

        existing_inst_ids = [
            (self.installed_table.item(r, 0).text() if self.installed_table.item(r, 0) is not None else "")
            for r in range(self.installed_table.rowCount())
        ]
        new_inst_ids = [str(item.get("id") or "") for item in self._installed_cache]
        inst_structure_changed = existing_inst_ids != new_inst_ids

        self.installed_table.blockSignals(True)
        try:
            if inst_structure_changed:
                self.installed_table.setRowCount(len(self._installed_cache))
            for row, item in enumerate(self._installed_cache):
                self._update_single_installed_row_in_place(row, item)
                if inst_structure_changed:
                    self.installed_table.set_row_actions_cell(row, 6, tooltip=tr("common.actions"))
            if prev_selected_id and prev_selected_id in new_inst_ids:
                target_row = new_inst_ids.index(prev_selected_id)
                if self.installed_table.currentRow() != target_row:
                    self.installed_table.selectRow(target_row)
                self._selected_id = prev_selected_id
            elif prev_selected_id or self.installed_table.currentRow() >= len(new_inst_ids):
                self.installed_table.setCurrentCell(-1, -1)
                self.installed_table.clearSelection()
                self._selected_id = None
        finally:
            self.installed_table.blockSignals(False)

        if inst_structure_changed and not self.installed_table.property("referenceCompact"):
            self.installed_table.resizeColumnsToContents()
        self.installed_table.verticalScrollBar().setValue(inst_vscroll)
        self.selection_summary._schedule_refresh()

        cat_vscroll = self.catalog_table.verticalScrollBar().value()
        existing_cat_ids = [
            (self.catalog_table.item(r, 0).text() if self.catalog_table.item(r, 0) is not None else "")
            for r in range(self.catalog_table.rowCount())
        ]
        current_cat_row = self.catalog_table.currentRow()
        cat_id = existing_cat_ids[current_cat_row] if 0 <= current_cat_row < len(existing_cat_ids) else None
        new_cat_ids = [str(cat.get("id") or "") for cat in self._catalog_cache]
        cat_structure_changed = existing_cat_ids != new_cat_ids

        self.catalog_table.blockSignals(True)
        try:
            if cat_structure_changed:
                self.catalog_table.setRowCount(len(self._catalog_cache))
            for row, cat in enumerate(self._catalog_cache):
                tag = f" {tr('extensions.catalog.installed_badge')}" if cat["installed"] else ""
                def_perms = list(cat.get("default_permissions") or cat["permissions"] or ())
                all_perms = list(cat.get("permissions") or ())
                extra_count = max(0, len([p for p in all_perms if p not in def_perms]))
                perm_text = ", ".join(def_perms) or "—"
                if extra_count:
                    perm_text = f"{perm_text} (+{extra_count})"
                cells = [
                    str(cat["id"]),
                    str(cat["name"]) + tag,
                    str(cat["version"]),
                    perm_text,
                    extension_manifest_description(str(cat.get("id") or ""), cat),
                ]
                for col, text in enumerate(cells):
                    existing = self.catalog_table.item(row, col)
                    if existing is None:
                        self.catalog_table.setItem(row, col, QTableWidgetItem(text))
                    elif existing.text() != text:
                        existing.setText(text)
                if cat_structure_changed or self.catalog_table.cellWidget(row, 5) is None:
                    self.catalog_table.set_row_actions_cell(row, 5, tooltip=tr("common.actions"))
            if cat_structure_changed and cat_id:
                if cat_id in new_cat_ids:
                    self.catalog_table.selectRow(new_cat_ids.index(cat_id))
                else:
                    self.catalog_table.setCurrentCell(-1, -1)
                    self.catalog_table.clearSelection()
        finally:
            self.catalog_table.blockSignals(False)

        if cat_structure_changed and not self.catalog_table.property("referenceCompact"):
            self.catalog_table.resizeColumnsToContents()
        self.catalog_table.verticalScrollBar().setValue(cat_vscroll)
        self.catalog_summary._schedule_refresh()

    def refresh_all(self) -> None:
        self._list_cancel.cancel()
        self._list_gen += 1
        self._list_loading = False
        self._has_loaded_once = True
        self._installed_snapshot = self.manager.list_extensions()
        self._catalog_snapshot = self.manager.list_catalog()
        self._apply_snapshot_filter(refresh_details=True)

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
        raw_source = str(item.get("source") or "—")
        src_key = f"extensions.source.{raw_source}"
        src_label = tr(src_key)
        if src_label == src_key:
            src_label = raw_source
        method = str(item.get("verification_method") or item.get("verified_by") or "—")
        if method in ("sha256_pin", "pinned_sha256"):
            method = "SHA-256"
        elif method == "ed25519":
            method = "Ed25519"
        trust_parts = [method]
        trust_err = str(item.get("trust_store_error") or "").strip()
        if trust_err:
            trust_parts.append(tr("extensions.status.trust_store_error"))
        elif item.get("signing_key_revoked"):
            trust_parts.append(tr("extensions.status.key_revoked"))
        inflight = self._inflight_toggles.get(str(item.get("id") or ""), "")
        if inflight:
            status_text = tr(f"extensions.status.{inflight}")
        elif trust_err:
            status_text = tr("extensions.status.trust_store_error")
        elif item.get("signing_key_revoked"):
            status_text = tr("extensions.status.key_revoked")
        else:
            status_text = tr(f"extensions.status.{item['runtime']['state']}")
        fields = [
            (tr("reference.version"), str(item.get("version") or "—")),
            (tr("reference.publisher"), pub_text),
            (tr("reference.source"), src_label),
            (tr("reference.trust"), " · ".join(dict.fromkeys(trust_parts))),
            (tr("reference.status"), status_text),
            (tr("reference.execution"), tr("reference.process_isolation")),
        ]
        cat = str(item.get("category") or "").strip()
        if cat and cat != "general":
            fields.insert(1, (tr("reference.category"), cat))
        if trust_err:
            fields.append((tr("extensions.reference.trust_error"), trust_err))
        return fields

    def _reference_catalog_fields(self, row: int) -> list[tuple[str, str]]:
        cat = self._catalog_at(row)
        if cat is None:
            return []
        all_perms = [str(p) for p in (cat.get("permissions") or ()) if str(p).strip()]
        def_perms = [str(p) for p in (cat.get("default_permissions") or all_perms) if str(p).strip()]
        opt_in_elevated = [p for p in all_perms if p not in def_perms]
        fields: list[tuple[str, str]] = [
            (tr("reference.version"), f"{cat.get('version') or '—'} (SDK {cat.get('api_version') or '1.0'})"),
            (tr("reference.publisher"), str(cat.get("publisher") or "—")),
            (tr("extensions.status.tools_count"), str(len(cat.get("tools") or ()))),
            (
                tr("extensions.catalog.tier_groups"),
                tr("extensions.catalog.recommended_perms", perms=", ".join(def_perms) or "—"),
            ),
        ]
        cat_name = str(cat.get("category") or "").strip()
        if cat_name and cat_name != "general":
            fields.insert(1, (tr("reference.category"), cat_name))
        if opt_in_elevated:
            fields.append(
                (
                    tr("extensions.cap.elevated_badge"),
                    tr("extensions.catalog.priv_warn", perms=", ".join(opt_in_elevated)),
                )
            )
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
        actions: list[MenuActionSpec] = []
        ui_pages = list(item.get("ui_pages") or [])
        if enabled and ui_pages and not item.get("signing_key_revoked") and not item.get("trust_store_error"):
            navigable_pages = [p for p in ui_pages if p.get("show_in_navigation", True)]
            first_page = navigable_pages[0] if navigable_pages else ui_pages[0]
            first_pid = str(first_page.get("id") or "")
            if first_pid:
                nav_id = f"ext:{ext_id}:{first_pid}"
                actions.append(
                    MenuActionSpec(
                        key="open_page",
                        label=tr("extensions.btn.open_page"),
                        callback=lambda nid=nav_id: self.open_extension_page_requested.emit(nid),
                        icon_name="extensions",
                    )
                )
                if navigable_pages and bool(first_page.get("pinnable", True)):
                    is_pinned = nav_id in self._pinned_nav_ids
                    actions.append(
                        MenuActionSpec(
                            key="pin_page",
                            label=tr("ext.nav.unpin" if is_pinned else "ext.nav.pin"),
                            callback=lambda nid=nav_id, p=(not is_pinned): self.pin_page_requested.emit(nid, p),
                            icon_name="pin_off" if is_pinned else "pin",
                        )
                    )
        inflight = self._inflight_toggles.get(ext_id, "")
        busy = bool(inflight)
        if inflight:
            toggle_label = tr(
                "extensions.btn.enabling"
                if inflight in ("enabling", "starting")
                else "extensions.btn.disabling"
            )
        else:
            toggle_label = tr("extensions.btn.disable") if enabled else tr("extensions.btn.enable")
        actions.extend([
            MenuActionSpec(
                key="toggle",
                label=toggle_label,
                callback=lambda i=item: self._toggle_extension(i),
                icon_name="power",
                enabled=not busy,
            ),
            MenuActionSpec(
                key="perms",
                label=tr("extensions.btn.perms"),
                callback=lambda i=item: self._edit_permissions_extension(i),
                icon_name="shield",
                enabled=not busy,
            ),
        ])
        if item.get("secret_keys"):
            actions.append(
                MenuActionSpec(
                    key="secrets",
                    label=tr("extensions.btn.secrets"),
                    callback=lambda i=item: self._edit_secrets_extension(i),
                    icon_name="key",
                    enabled=not busy,
                )
            )
        if item.get("owner_settings"):
            actions.append(
                MenuActionSpec(
                    key="owner_settings",
                    label=tr("extensions.btn.owner_settings"),
                    callback=lambda i=item: self._edit_owner_settings_extension(i),
                    icon_name="settings",
                    enabled=not busy,
                )
            )
        actions.extend([
            MenuActionSpec(
                key="update",
                label=tr("extensions.btn.update"),
                callback=lambda i=item: self._update_zip_extension(i),
                icon_name="refresh",
                enabled=not busy,
            ),
            MenuActionSpec(
                key="rollback",
                label=tr("extensions.btn.rollback"),
                callback=lambda i=item: self._rollback_extension(
                    str(i["id"]),
                    expected_stamp=str(i.get("registry_stamp") or "") or None,
                ),
                icon_name="refresh",
                enabled=not busy,
            ),
            MenuActionSpec(
                key="diagnostics",
                label=tr("extensions.menu.diagnostics"),
                callback=lambda i=item: self._show_extension_diagnostics(i),
                icon_name="info",
                separator_before=True,
            ),
            MenuActionSpec(
                key="copy_id",
                label=tr("common.copy_id"),
                callback=lambda eid=ext_id: self._copy_ext_id(eid),
                icon_name="copy",
            ),
            MenuActionSpec(
                key="uninstall",
                label=tr("extensions.btn.uninstall"),
                callback=lambda i=item: self._uninstall_extension(i),
                icon_name="trash",
                danger=True,
                separator_before=True,
                enabled=not busy,
            ),
        ])
        return actions

    def _show_extension_diagnostics(self, item: dict[str, Any]) -> None:
        ext_id = str(item.get("id") or "")
        raw_json = self.ui_preview.toPlainText().strip()
        if not raw_json or raw_json == "—":
            try:
                ui = self.manager.get_ui(ext_id)
                raw_json = json.dumps(ui, indent=2, ensure_ascii=False)
            except Exception as exc:  # noqa: BLE001
                raw_json = str(exc)
        method = str(item.get("verification_method") or item.get("verified_by") or "—")
        if method in ("sha256_pin", "pinned_sha256"):
            method = "SHA-256"
        elif method == "ed25519":
            method = "Ed25519"
        rows = (
            ("Extension ID", ext_id, True),
            (tr("reference.version"), f"{item.get('version') or '—'} (SDK {item.get('api_version') or '1.0'})", False),
            (tr("reference.category"), str(item.get("category") or "general"), False),
            (tr("reference.source"), str(item.get("source") or "—"), False),
            (tr("reference.trust"), method, False),
        )
        cards_list: list[tuple[str, str, bool]] = []
        if item.get("package_sha256"):
            cards_list.append(("Package SHA-256", str(item["package_sha256"]), True))
        if item.get("signer_key_id"):
            cards_list.append(("Signer Key ID", str(item["signer_key_id"]), True))
        if item.get("install_dir"):
            cards_list.append(("Install Dir", str(item["install_dir"]), True))
        card_rows = tuple(cards_list)
        report = self._redactor.redact_text(
            json.dumps(
                {
                    "id": ext_id,
                    "version": item.get("version"),
                    "api_version": item.get("api_version"),
                    "source": item.get("source"),
                    "verification_method": item.get("verification_method"),
                    "signer_key_id": item.get("signer_key_id"),
                    "package_sha256": item.get("package_sha256"),
                    "runtime": item.get("runtime"),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        dlg = StructuredInfoDialog(
            title=tr("extensions.menu.diagnostics"),
            header_title=str(item.get("name") or ext_id),
            header_subtitle=f"{ext_id} · SDK {item.get('api_version') or '1.0'}",
            icon_name="extensions",
            badge_text=str(item.get("version") or ""),
            rows=rows,
            card_rows=card_rows,
            callout_text=str(item.get("trust_store_error") or ""),
            callout_variant="err",
            details_title=tr("extensions.status.raw_json"),
            details_text=raw_json,
            copy_report_text=report,
            primary_text=tr("modal.ok"),
            parent=self,
        )
        dlg.exec()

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
        self.catalog_overview.setVisible(index == 1)
        show_details = index == 0 and self.selection_summary.has_selection()
        self.detail_tabs.setVisible(show_details)
        host = self.selection_summary.parentWidget()
        if host is not None:
            spacer = host.findChild(QWidget, "ReferenceEmptySpacer")
            if spacer is not None:
                spacer.setVisible(index == 0 and not show_details)

    def _on_installed_selected(self) -> None:
        item = self._selected_installed()
        new_id = item["id"] if item else None
        if new_id != self._selected_id:
            self._detail_cancel.cancel()
            self._detail_gen += 1
        self._selected_id = new_id
        self._refresh_details()

    def _has_extension_logs_fast(self, ext_id: str) -> bool:
        if not ext_id:
            return False
        try:
            lp = self._store.log_path(ext_id)
            return lp.is_file() and lp.stat().st_size > 0
        except (OSError, ValueError):
            return False

    def _tools_signature(self, item: dict[str, Any] | None) -> tuple[Any, ...]:
        if item is None:
            return ("__none__", tr("extensions.title"))
        tools = tuple(
            (str(t.get("name") or ""), str(t.get("description") or ""))
            for t in (item.get("tools") or ())
        )
        disabled = tuple(sorted(str(x) for x in (item.get("disabled_tools") or ())))
        return (
            str(item.get("id") or ""),
            bool(item.get("enabled")),
            tools,
            disabled,
            self.ext_tool_search.text().strip().casefold(),
            tr("extensions.title"),
        )

    def _perms_signature(self, item: dict[str, Any] | None) -> tuple[Any, ...]:
        if item is None:
            return ("__none__", tr("extensions.title"))
        req = tuple(str(p) for p in (item.get("requested_permissions") or ()) if str(p).strip())
        granted = tuple(sorted(str(p) for p in (item.get("granted_permissions") or ())))
        return (
            str(item.get("id") or ""),
            req,
            granted,
            tr("extensions.title"),
        )

    def _ensure_tools_rendered(self, item: dict[str, Any] | None = None) -> None:
        if item is None:
            item = self._selected_installed()
        sig = self._tools_signature(item)
        if not self._tools_dirty and sig == self._rendered_tools_sig:
            return
        self._render_extension_tools(item)

    def _ensure_permissions_rendered(self, item: dict[str, Any] | None = None) -> None:
        if item is None:
            item = self._selected_installed()
        sig = self._perms_signature(item)
        if not self._perms_dirty and sig == self._rendered_perms_sig:
            return
        self._render_extension_permissions(item)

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
        self._tools_dirty = False
        self._rendered_tools_sig = self._tools_signature(item)
        self.__tool_switches.clear()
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
            self.__tool_switches[tname] = switch
            layout.addLayout(text_col, 1)
            layout.addWidget(switch, 0, Qt.AlignmentFlag.AlignVCenter)
            self.ext_tool_rows.addWidget(row)
        self.ext_tool_rows.addStretch(1)

    def _sync_cached_extension_record(self, updated: dict[str, Any]) -> None:
        ext_id = updated.get("id")
        # A full read that began before this confirmed mutation must not overwrite it.
        self._list_cancel.cancel()
        self._list_gen += 1
        for rows in (self._installed_snapshot, self._installed_cache):
            for idx, entry in enumerate(rows):
                if entry.get("id") == ext_id:
                    rows[idx] = updated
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
        self._rendered_tools_sig = self._tools_signature(updated)
        self._update_ext_tool_counters(updated, len(self.__tool_switches))
        self._perms_dirty = True
        if self.detail_tabs.currentWidget() is self.reference_permissions:
            self._ensure_permissions_rendered(updated)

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
        self._rendered_tools_sig = self._tools_signature(updated)
        self._update_ext_tool_counters(updated, len(self.__tool_switches))
        self._perms_dirty = True
        if self.detail_tabs.currentWidget() is self.reference_permissions:
            self._ensure_permissions_rendered(updated)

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
        self.extensions_changed.emit()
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
        self._perms_dirty = False
        self._rendered_perms_sig = self._perms_signature(item)
        self.__capability_switches.clear()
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
            name_row = QHBoxLayout()
            name_row.setContentsMargins(0, 0, 0, 0)
            name_row.setSpacing(6)
            name_lbl = QLabel(perm)
            name_lbl.setTextFormat(Qt.TextFormat.PlainText)
            name_lbl.setObjectName("ReferenceToolName")
            name_row.addWidget(name_lbl)
            if perm in _ELEVATED_EXT_PERMS:
                name_row.addWidget(Badge(tr("extensions.cap.elevated_badge"), variant="warn"))
            name_row.addStretch(1)
            text_col.addLayout(name_row)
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
            self.__capability_switches[perm] = sw
            layout.addLayout(text_col, 1)
            layout.addWidget(sw, 0, Qt.AlignmentFlag.AlignVCenter)
            self.ext_cap_rows.addWidget(row)
        self.ext_cap_rows.addStretch(1)

    def _open_selected_extension_page(self) -> None:
        item = self._selected_installed()
        if not item:
            return
        ui_pages = list(item.get("ui_pages") or [])
        if item.get("enabled") and ui_pages:
            first_pid = str(ui_pages[0].get("id") or "")
            if first_pid:
                self.open_extension_page_requested.emit(f"ext:{item['id']}:{first_pid}")

    def _open_selected_extension_settings(self) -> None:
        item = self._selected_installed()
        if item and item.get("owner_settings"):
            self._edit_owner_settings_extension(item)

    @staticmethod
    def _clear_layout(lay: QVBoxLayout) -> None:
        while lay.count():
            it = lay.takeAt(0)
            w = it.widget() if it is not None else None
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    @staticmethod
    def _localized_entry_title(entry: dict[str, Any]) -> str:
        key = "title_en" if i18n.language == LANG_EN else "title_ru"
        return str(entry.get(key) or entry.get("title") or entry.get("id") or entry.get("contract") or "")

    def _on_contribution_toggled(
        self,
        ext_id: str,
        contrib_id: str,
        enabled: bool,
        sw: ToggleSwitch,
    ) -> None:
        item = self._selected_installed()
        expected_stamp = str((item or {}).get("registry_stamp") or "") or None
        try:
            updated = self.manager.set_contribution_enabled(
                ext_id, contrib_id, enabled, expected_stamp=expected_stamp
            )
            self._sync_cached_extension_record(updated)
            self.extensions_changed.emit()
        except Exception as exc:  # noqa: BLE001
            sw.blockSignals(True)
            sw.setChecked(not enabled)
            sw.blockSignals(False)
            self.status_message.emit(str(exc), "error")

    def _on_provider_toggled(
        self,
        ext_id: str,
        contract: str,
        approved: bool,
        sw: ToggleSwitch,
    ) -> None:
        item = self._selected_installed()
        expected_stamp = str((item or {}).get("registry_stamp") or "") or None
        try:
            updated = self.manager.set_service_provider_approved(
                ext_id, contract, approved, expected_stamp=expected_stamp
            )
            self._sync_cached_extension_record(updated)
            self.extensions_changed.emit()
            self._refresh_details()
        except Exception as exc:  # noqa: BLE001
            sw.blockSignals(True)
            sw.setChecked(not approved)
            sw.blockSignals(False)
            self.status_message.emit(str(exc), "error")

    def _render_status_static_header(self, item: dict[str, Any] | None) -> None:
        if not item:
            self.open_ext_page_btn.hide()
            self.pin_ext_page_btn.hide()
            self.open_ext_settings_btn.hide()
            self.ui_sdk_badge.hide()
            self.ext_readiness_badge.hide()
            self.ext_status_callout.hide()
            self.ext_status_kv_box.hide()
            self.ext_status_deps_box.hide()
            self.ext_status_contribs_box.hide()
            self.ext_status_providers_box.hide()
            self.widget_optin_row.hide()
            return

        ext_id = str(item["id"])
        api_ver = str(item.get("api_version") or "1.0")
        ui_pages = list(item.get("ui_pages") or [])
        self.ui_sdk_badge.setText(tr("extensions.badge.sdk", version=api_ver))
        self.ui_sdk_badge.show()

        busy = ext_id in self._inflight_toggles
        can_open = bool(
            not busy
            and item.get("enabled")
            and ui_pages
            and not item.get("signing_key_revoked")
            and not item.get("trust_store_error")
        )
        self.open_ext_page_btn.setVisible(bool(ui_pages))
        self.open_ext_page_btn.setEnabled(can_open)
        nav_pages = [p for p in ui_pages if p.get("show_in_navigation", True) and p.get("pinnable", True)]
        if nav_pages:
            primary_nav_id = f"ext:{ext_id}:{nav_pages[0].get('id')}"
            is_pinned = primary_nav_id in self._pinned_nav_ids
            self.pin_ext_page_btn.setText(tr("ext.nav.unpin" if is_pinned else "ext.nav.pin"))
            self.pin_ext_page_btn.setVisible(True)
            self.pin_ext_page_btn.setEnabled((can_open or is_pinned) and not busy)
        else:
            self.pin_ext_page_btn.hide()
        self.open_ext_settings_btn.setVisible(bool(item.get("owner_settings")))
        self.open_ext_settings_btn.setEnabled(not busy)

        has_widget = item.get("dashboard_widget") is not None
        self.widget_optin_row.setVisible(has_widget)
        if has_widget:
            self.widget_optin_switch.blockSignals(True)
            self.widget_optin_switch.setChecked(bool(item.get("dashboard_widget_enabled")))
            self.widget_optin_switch.blockSignals(False)
            self.widget_optin_switch.setEnabled(
                bool(not busy and item.get("enabled") and not item.get("signing_key_revoked") and not item.get("trust_store_error"))
            )

    def _populate_status_panel_from_payload(self, item: dict[str, Any], st: dict[str, Any]) -> None:
        for lay in (
            self.ext_status_kv_lay,
            self.ext_status_deps_lay,
            self.ext_status_contribs_lay,
            self.ext_status_providers_lay,
        ):
            self._clear_layout(lay)

        ext_id = str(item["id"])
        inflight = self._inflight_toggles.get(ext_id, "")
        if inflight:
            self.ext_readiness_badge.setText(tr(f"extensions.status.{inflight}"))
            self.ext_readiness_badge.set_variant("neutral")
            self.ext_readiness_badge.show()
        else:
            readiness = str(st.get("readiness") or ("disabled" if not item.get("enabled") else "degraded"))
            variant_map = {
                "ready": "ok",
                "degraded": "warn",
                "missing_dependency": "warn",
                "blocked": "err",
                "disabled": "neutral",
            }
            badge_key = f"extensions.status.{readiness}"
            badge_txt = tr(badge_key)
            if badge_txt == badge_key:
                badge_txt = readiness
            self.ext_readiness_badge.setText(badge_txt)
            self.ext_readiness_badge.set_variant(variant_map.get(readiness, "neutral"))
            self.ext_readiness_badge.show()

        callout = st.get("callout") if isinstance(st.get("callout"), dict) else None
        callout_txt = ""
        if callout and str(callout.get("text") or "").strip():
            callout_txt = str(callout.get("text") or "").strip()
        elif st.get("probe_error"):
            callout_txt = str(st["probe_error"])
        elif item.get("trust_store_error"):
            callout_txt = str(item["trust_store_error"])
        elif item.get("signing_key_revoked"):
            callout_txt = tr("extensions.status.key_revoked")
        if callout_txt:
            self.ext_status_callout_lbl.setText(callout_txt)
            action = st.get("action") if isinstance(st.get("action"), dict) else None
            try:
                self.ext_status_action_btn.clicked.disconnect()
            except (TypeError, RuntimeError):
                pass
            if action and str(action.get("label") or "").strip():
                self.ext_status_action_btn.setText(str(action["label"]))
                kind = str(action.get("kind") or "")
                if kind == "open_settings":
                    self.ext_status_action_btn.clicked.connect(self._open_selected_extension_settings)
                elif kind == "open_permissions":
                    self.ext_status_action_btn.clicked.connect(
                        lambda _c=False, i=item: self._edit_permissions_extension(i)
                    )
                else:
                    self.ext_status_action_btn.clicked.connect(self._open_selected_extension_page)
                self.ext_status_action_btn.show()
            else:
                self.ext_status_action_btn.hide()
            self.ext_status_callout.show()
        else:
            self.ext_status_callout.hide()

        tools_total = len(item.get("tools") or ())
        disabled_tools = set(item.get("disabled_tools") or ())
        tools_enabled = sum(1 for t in (item.get("tools") or ()) if t.get("name") not in disabled_tools)
        perms_req = len(item.get("requested_permissions") or ())
        perms_granted = len(item.get("granted_permissions") or ())
        kv_rows: list[tuple[str, str]] = [
            (tr("extensions.status.summary"), str(st.get("summary") or extension_manifest_description(ext_id, item) or "—")),
        ]
        if str(st.get("mode") or "").strip():
            kv_rows.append((tr("extensions.status.mode"), str(st["mode"])))
        kv_rows.append((tr("extensions.status.tools_count"), f"{tools_enabled}/{tools_total}"))
        kv_rows.append((tr("extensions.status.perms_count"), f"{perms_granted}/{perms_req}"))
        for k_txt, v_txt in kv_rows:
            row_w = QWidget()
            row_l = QHBoxLayout(row_w)
            row_l.setContentsMargins(0, 1, 0, 1)
            row_l.setSpacing(8)
            kl = QLabel(k_txt)
            kl.setObjectName("Caption")
            vl = QLabel(v_txt)
            vl.setObjectName("FieldLabel")
            vl.setWordWrap(True)
            vl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row_l.addWidget(kl)
            row_l.addWidget(vl, 1)
            self.ext_status_kv_lay.addWidget(row_w)
        self.ext_status_kv_box.show()

        deps = [d for d in (st.get("dependencies") or ()) if isinstance(d, dict)]
        if deps:
            hdr = QLabel(tr("extensions.status.deps"))
            hdr.setObjectName("InspectorSectionHeading")
            self.ext_status_deps_lay.addWidget(hdr)
            for dep in deps:
                dep_row = QFrame()
                dep_row.setObjectName("ExtStatusDepRow")
                dl = QHBoxLayout(dep_row)
                dl.setContentsMargins(8, 6, 8, 6)
                dl.setSpacing(8)
                d_txt = QVBoxLayout()
                d_txt.setContentsMargins(0, 0, 0, 0)
                d_txt.setSpacing(1)
                dn = QLabel(str(dep.get("name") or ""))
                dn.setObjectName("FieldLabel")
                d_txt.addWidget(dn)
                if str(dep.get("detail") or "").strip():
                    dd = QLabel(str(dep["detail"]))
                    dd.setObjectName("Caption")
                    dd.setWordWrap(True)
                    d_txt.addWidget(dd)
                dep_st = str(dep.get("status") or "missing").lower()
                b_var = "ok" if dep_st == "ok" else ("warn" if dep_st in ("degraded", "missing") else "err")
                b_lbl = tr(f"extensions.status.dep_{dep_st}" if dep_st in ("ok", "missing", "degraded") else "extensions.status.dep_missing")
                dl.addLayout(d_txt, 1)
                dl.addWidget(Badge(b_lbl, variant=b_var), 0, Qt.AlignmentFlag.AlignVCenter)
                self.ext_status_deps_lay.addWidget(dep_row)
            self.ext_status_deps_box.show()
        else:
            self.ext_status_deps_box.hide()

        contribs = [c for c in (st.get("contributions") or ()) if isinstance(c, dict)]
        if contribs:
            chdr = QLabel(tr("extensions.status.integrations"))
            chdr.setObjectName("InspectorSectionHeading")
            self.ext_status_contribs_lay.addWidget(chdr)
            for c in contribs:
                cid = str(c.get("id") or "")
                crow = QWidget()
                cl = QHBoxLayout(crow)
                cl.setContentsMargins(0, 2, 0, 2)
                cl.setSpacing(8)
                ct = QVBoxLayout()
                ct.setContentsMargins(0, 0, 0, 0)
                ct.setSpacing(1)
                lbl = QLabel(f"{self._localized_entry_title(c)} · {c.get('target') or c.get('type')}")
                lbl.setObjectName("FieldLabel")
                lbl.setWordWrap(True)
                ct.addWidget(lbl)
                missing_c = c.get("missing_permissions") or []
                if missing_c:
                    ml = QLabel(tr("extensions.status.provider_missing_perms", perms=", ".join(missing_c)))
                    ml.setObjectName("Caption")
                    ml.setWordWrap(True)
                    ct.addWidget(ml)
                sw = ToggleSwitch()
                sw.blockSignals(True)
                sw.setChecked(bool(c.get("enabled")))
                sw.blockSignals(False)
                sw.setEnabled(bool(c.get("has_permissions")) and not item.get("signing_key_revoked") and not item.get("trust_store_error"))
                sw.toggled.connect(
                    lambda checked, eid=ext_id, cid_arg=cid, w=sw: self._on_contribution_toggled(eid, cid_arg, checked, w)
                )
                cl.addLayout(ct, 1)
                cl.addWidget(sw, 0, Qt.AlignmentFlag.AlignVCenter)
                self.ext_status_contribs_lay.addWidget(crow)
            self.ext_status_contribs_box.show()
        else:
            self.ext_status_contribs_box.hide()

        providers = [sp for sp in (st.get("service_providers") or ()) if isinstance(sp, dict)]
        if providers:
            phdr = QLabel(tr("extensions.status.providers"))
            phdr.setObjectName("InspectorSectionHeading")
            self.ext_status_providers_lay.addWidget(phdr)
            pnote = QLabel(tr("extensions.status.providers_note"))
            pnote.setObjectName("Caption")
            pnote.setWordWrap(True)
            self.ext_status_providers_lay.addWidget(pnote)
            for sp in providers:
                contract = str(sp.get("contract") or "")
                prow = QWidget()
                pl = QHBoxLayout(prow)
                pl.setContentsMargins(0, 2, 0, 2)
                pl.setSpacing(8)
                pt = QVBoxLayout()
                pt.setContentsMargins(0, 0, 0, 0)
                pt.setSpacing(1)
                lbl = QLabel(f"{self._localized_entry_title(sp)} ({contract})")
                lbl.setObjectName("FieldLabel")
                lbl.setWordWrap(True)
                pt.addWidget(lbl)
                missing_p = sp.get("missing_permissions") or []
                if missing_p:
                    ml = QLabel(tr("extensions.status.provider_missing_perms", perms=", ".join(missing_p)))
                    ml.setObjectName("Caption")
                    ml.setWordWrap(True)
                    pt.addWidget(ml)
                sw = ToggleSwitch()
                sw.blockSignals(True)
                sw.setChecked(bool(sp.get("approved")))
                sw.blockSignals(False)
                sw.setEnabled(bool(sp.get("has_permissions")) and not item.get("signing_key_revoked") and not item.get("trust_store_error"))
                sw.toggled.connect(
                    lambda checked, eid=ext_id, c_arg=contract, w=sw: self._on_provider_toggled(eid, c_arg, checked, w)
                )
                pl.addLayout(pt, 1)
                if sp.get("active"):
                    pl.addWidget(Badge(tr("extensions.status.provider_active"), variant="ok"), 0, Qt.AlignmentFlag.AlignVCenter)
                pl.addWidget(sw, 0, Qt.AlignmentFlag.AlignVCenter)
                self.ext_status_providers_lay.addWidget(prow)
            self.ext_status_providers_box.show()
        else:
            self.ext_status_providers_box.hide()

    def _request_extension_status_async(self, item: dict[str, Any] | None) -> None:
        self._render_status_static_header(item)
        if not item:
            for lay in (
                self.ext_status_kv_lay,
                self.ext_status_deps_lay,
                self.ext_status_contribs_lay,
                self.ext_status_providers_lay,
            ):
                self._clear_layout(lay)
            self.ui_preview.setPlainText("—")
            self._status_dirty = False
            return

        ext_id = str(item["id"])
        self._status_dirty = False
        self._rendered_status_ext_id = ext_id
        # Show immediate cached/static summary while probing worker off the GUI thread
        placeholder_st = {
            "readiness": "disabled" if not item.get("enabled") else "ready",
            "summary": extension_manifest_description(ext_id, item) or "—",
            "mode": "",
            "dependencies": [],
            "contributions": [],
            "service_providers": [],
        }
        self._populate_status_panel_from_payload(item, placeholder_st)
        if item.get("enabled") and ext_id not in self._inflight_toggles:
            self.ext_readiness_badge.setText(tr("extensions.loading.status"))
            self.ext_readiness_badge.set_variant("neutral")
            self.ext_readiness_badge.show()

        gen = self._detail_gen
        token = self._detail_cancel
        locale = i18n.language
        theme_mode = theme.manager().resolved

        def _job() -> None:
            if token.is_cancelled or self._shutting_down:
                return
            try:
                st = self.manager.describe_extension_status(
                    ext_id,
                    locale=locale,
                    theme_mode=theme_mode,
                )
            except Exception as exc:  # noqa: BLE001
                st = {
                    "readiness": "degraded" if item.get("enabled") else "disabled",
                    "summary": str(exc),
                    "mode": "",
                    "dependencies": [],
                    "contributions": [],
                    "service_providers": [],
                    "callout": {"level": "warn", "text": str(exc)},
                    "probe_error": str(exc),
                }
            if token.is_cancelled or self._shutting_down:
                return
            self._async_status_ready.emit(gen, ext_id, st)

        self._submit_bg_job(_job)

    def _on_async_status_ready(self, gen: int, ext_id: str, st_obj: object) -> None:
        if self._shutting_down or gen != self._detail_gen:
            return
        item = self._selected_installed()
        if not item or str(item.get("id") or "") != ext_id:
            return
        if not isinstance(st_obj, dict):
            return
        self._render_status_static_header(item)
        self._populate_status_panel_from_payload(item, st_obj)

    def _request_extension_logs_async(self, item: dict[str, Any] | None) -> None:
        if not item:
            self.logs_view.setPlainText("")
            self._logs_dirty = False
            return
        ext_id = str(item["id"])
        self._logs_dirty = False
        if self._rendered_logs_ext_id != ext_id:
            self.logs_view.setPlainText(tr("extensions.loading.logs"))
        self._rendered_logs_ext_id = ext_id
        gen = self._detail_gen
        token = self._detail_cancel

        def _job() -> None:
            if token.is_cancelled or self._shutting_down:
                return
            try:
                lines = self.manager.get_logs(ext_id, tail=100)
            except Exception as exc:  # noqa: BLE001
                lines = [str(exc)]
            if token.is_cancelled or self._shutting_down:
                return
            self._async_logs_ready.emit(gen, ext_id, lines)

        self._submit_bg_job(_job)

    def _on_async_logs_ready(self, gen: int, ext_id: str, lines_obj: object) -> None:
        if self._shutting_down or gen != self._detail_gen:
            return
        item = self._selected_installed()
        if not item or str(item.get("id") or "") != ext_id:
            return
        lines = [str(x) for x in lines_obj] if isinstance(lines_obj, list) else []
        self.logs_view.setPlainText("\n".join(lines))
        self.detail_tabs.set_section_available(self._logs_tab_pane, bool(lines))

    def _render_extension_status_panel(self, item: dict[str, Any] | None) -> None:
        self._request_extension_status_async(item)

    def select_extension(self, ext_id: str) -> None:
        clean = (ext_id or "").strip()
        if not clean:
            return
        self.collection_tabs.setCurrentIndex(0)
        for row, item in enumerate(self._installed_cache):
            if str(item.get("id") or "") == clean:
                self.installed_table.selectRow(row)
                break

    def _on_dashboard_widget_toggled(self, enabled: bool) -> None:
        item = self._selected_installed()
        if not item or item.get("dashboard_widget") is None:
            return
        ext_id = str(item["id"])
        expected_stamp = str(item.get("registry_stamp") or "") or None
        try:
            updated = self.manager.set_dashboard_widget_enabled(
                ext_id, enabled, expected_stamp=expected_stamp
            )
            self._sync_cached_extension_record(updated)
            self.toast_requested.emit(
                tr("extensions.ui.widget_enabled" if enabled else "extensions.ui.widget_disabled")
            )
            self.extensions_changed.emit()
        except Exception as exc:  # noqa: BLE001
            self.widget_optin_switch.blockSignals(True)
            self.widget_optin_switch.setChecked(bool(item.get("dashboard_widget_enabled")))
            self.widget_optin_switch.blockSignals(False)
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def _on_detail_tab_changed(self, _index: int = -1) -> None:
        if self._shutting_down:
            return
        item = self._selected_installed()
        current = self.detail_tabs.currentWidget()
        if current is self.reference_tools:
            self._ensure_tools_rendered(item)
        elif current is self.reference_permissions:
            self._ensure_permissions_rendered(item)
        elif current is self._ui_tab_pane:
            if self._status_dirty or (item and str(item.get("id") or "") != self._rendered_status_ext_id):
                self._request_extension_status_async(item)
            else:
                self._render_status_static_header(item)
        elif current is self._logs_tab_pane:
            if self._logs_dirty or (item and str(item.get("id") or "") != self._rendered_logs_ext_id):
                self._request_extension_logs_async(item)

    def _refresh_details(self) -> None:
        self._detail_cancel.cancel()
        self._detail_cancel = _AsyncCancelToken()
        self._detail_gen += 1

        item = self._selected_installed()
        ext_id = str(item.get("id") or "") if item else ""

        if self._tools_signature(item) != self._rendered_tools_sig:
            self._tools_dirty = True
        if self._perms_signature(item) != self._rendered_perms_sig:
            self._perms_dirty = True
        self._status_dirty = True
        self._logs_dirty = True
        self.ui_preview.setPlainText("")
        self._update_ext_tool_policy_info(item)

        self.detail_tabs.set_section_available(self.reference_tools, bool(item and item.get("tools")))
        self.detail_tabs.set_section_available(
            self.reference_permissions,
            bool(item and item.get("requested_permissions")),
        )
        self.detail_tabs.set_section_available(self._ui_tab_pane, bool(item))
        self.detail_tabs.set_section_available(
            self._logs_tab_pane,
            bool(item and self._has_extension_logs_fast(ext_id)),
        )
        self._render_status_static_header(item)
        self._on_detail_tab_changed(self.detail_tabs.currentIndex())
        self._sync_collection_inspector(self.collection_tabs.currentIndex())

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
            self.extensions_changed.emit()
            self._edit_permissions_extension(res)
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def _install_catalog_id(self, ext_id: str) -> None:
        try:
            res = self.manager.install_official(ext_id, enable_after_install=False)
            self._selected_id = res["id"]
            self.toast_requested.emit(tr("extensions.toast.installed", name=res["name"]))
            self.refresh_all()
            self.extensions_changed.emit()
        except Exception as exc:  # noqa: BLE001
            SilentMessageBox.warning(self, tr("extensions.title"), str(exc))

    def _apply_inflight_visual_state(self, ext_id: str) -> None:
        for row, entry in enumerate(self._installed_cache):
            if str(entry.get("id") or "") == ext_id:
                self._update_single_installed_row_in_place(row, entry)
                break
        self.selection_summary.refresh()
        if self._selected_id == ext_id:
            item = self._selected_installed()
            self._render_status_static_header(item)
            if self.detail_tabs.currentWidget() is self._ui_tab_pane and ext_id in self._inflight_toggles:
                inflight = self._inflight_toggles[ext_id]
                self.ext_readiness_badge.setText(tr(f"extensions.status.{inflight}"))
                self.ext_readiness_badge.set_variant("neutral")
                self.ext_readiness_badge.show()

    def _toggle_extension(self, item: dict[str, Any]) -> None:
        if self._shutting_down:
            return
        ext_id = str(item.get("id") or "").strip()
        if not ext_id or ext_id in self._inflight_toggles:
            return
        currently_enabled = bool(item.get("enabled"))
        expected_stamp = str(item.get("registry_stamp") or "") or None
        initial_phase = "disabling" if currently_enabled else "enabling"
        self._inflight_toggles[ext_id] = initial_phase
        self._toggle_gen += 1
        gen = self._toggle_gen
        self._apply_inflight_visual_state(ext_id)

        def _job() -> None:
            next_phase = "stopping" if currently_enabled else "starting"
            if not self._shutting_down:
                self._async_toggle_phase.emit(gen, ext_id, next_phase)
            try:
                if currently_enabled:
                    updated = self.manager.disable(ext_id, expected_stamp=expected_stamp)
                else:
                    updated = self.manager.enable(ext_id, expected_stamp=expected_stamp)
                if not self._shutting_down:
                    self._async_toggle_finished.emit(gen, ext_id, True, updated, "")
            except Exception as exc:  # noqa: BLE001
                actual: dict[str, Any] | None = None
                try:
                    actual = self.manager.info(ext_id)
                except Exception:  # noqa: BLE001
                    actual = None
                if not self._shutting_down:
                    self._async_toggle_finished.emit(gen, ext_id, False, actual, str(exc))

        if not self._submit_bg_job(_job):
            self._inflight_toggles.pop(ext_id, None)
            self._apply_inflight_visual_state(ext_id)

    def _on_async_toggle_phase(self, _gen: int, ext_id: str, phase: str) -> None:
        if self._shutting_down or ext_id not in self._inflight_toggles:
            return
        self._inflight_toggles[ext_id] = phase
        self._apply_inflight_visual_state(ext_id)

    def _on_async_toggle_finished(
        self,
        _gen: int,
        ext_id: str,
        ok: bool,
        record_obj: object,
        error_text: str,
    ) -> None:
        if self._shutting_down:
            self._inflight_toggles.pop(ext_id, None)
            return
        self._inflight_toggles.pop(ext_id, None)
        ext_name = ext_id
        if isinstance(record_obj, dict):
            ext_name = str(record_obj.get("name") or ext_id)
            self._sync_cached_extension_record(record_obj)
            for row, entry in enumerate(self._installed_cache):
                if str(entry.get("id") or "") == ext_id:
                    self._update_single_installed_row_in_place(row, entry)
                    break
        else:
            for entry in self._installed_cache:
                if str(entry.get("id") or "") == ext_id:
                    ext_name = str(entry.get("name") or ext_id)
                    break
            self.refresh_all()

        self.selection_summary.refresh()
        if self._selected_id == ext_id:
            self._refresh_details()
        self.extensions_changed.emit()

        if not ok:
            clean_reason = self._redactor.redact_text(error_text).strip() or "Error"
            self.status_message.emit(
                tr("extensions.toggle_error", name=ext_name, reason=clean_reason),
                "error",
            )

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
            self.extensions_changed.emit()
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            self.extensions_changed.emit()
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
            self.extensions_changed.emit()
        except Exception as exc:  # noqa: BLE001
            self.refresh_all()
            self.extensions_changed.emit()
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
        self.extension_uninstalled.emit(str(item["id"]))
        self.refresh_all()
        self.extensions_changed.emit()

    def set_pinned_pages(self, pinned_nav_ids: set[str] | list[str] | tuple[str, ...]) -> None:
        self._pinned_nav_ids = {str(x) for x in pinned_nav_ids}
        item = self._selected_installed()
        if item:
            ui_pages = list(item.get("ui_pages") or [])
            nav_pages = [p for p in ui_pages if p.get("show_in_navigation", True) and p.get("pinnable", True)]
            if nav_pages:
                nid = f"ext:{item['id']}:{nav_pages[0].get('id')}"
                self.pin_ext_page_btn.setText(tr("ext.nav.unpin" if nid in self._pinned_nav_ids else "ext.nav.pin"))

    def _toggle_selected_extension_pin(self) -> None:
        item = self._selected_installed()
        if not item:
            return
        ui_pages = [p for p in (item.get("ui_pages") or []) if p.get("show_in_navigation", True) and p.get("pinnable", True)]
        if not ui_pages:
            return
        nav_id = f"ext:{item['id']}:{ui_pages[0].get('id')}"
        self.pin_page_requested.emit(nav_id, nav_id not in self._pinned_nav_ids)

    def uninstall_selected(self) -> None:
        item = self._selected_installed()
        if item:
            self._uninstall_extension(item)

    def shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        self._search_timer.stop()
        self._page_cancel.cancel()
        self._list_cancel.cancel()
        self._detail_cancel.cancel()
        self._list_gen += 1
        self._detail_gen += 1
        self._toggle_gen += 1
        self._inflight_toggles.clear()
        try:
            i18n.language_changed.disconnect(self._on_global_language_changed)
        except (TypeError, RuntimeError):
            pass
        self.manager.shutdown_all()
        try:
            self._executor.shutdown(wait=True, cancel_futures=True)
        except Exception:  # noqa: BLE001
            pass

    def retranslate(self) -> None:
        self._rendered_tools_sig = None
        self._rendered_perms_sig = None
        self._tools_dirty = True
        self._perms_dirty = True
        self._status_dirty = True
        self._logs_dirty = True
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
        self.open_ext_page_btn.setText(tr("extensions.btn.open_page"))
        self.open_ext_settings_btn.setText(tr("extensions.status.open_settings"))
        self._widget_toggle_title.setText(tr("extensions.ui.widget_toggle"))
        self._widget_toggle_note.setText(tr("extensions.ui.widget_toggle_note"))
        self.refresh_all()
