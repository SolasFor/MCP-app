"""Local-only allowlist and per-client permissions dialogs for OAuth MCP clients.

There is no per-action approval queue. The settings are protected by the
Windows user's encrypted OAuth database and not exposed through Cloudflare.
"""
from __future__ import annotations

import re
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QMouseEvent
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.paths import user_data_dir
from app.ui import icons, theme
from app.ui.components.cards import Divider
from app.ui.components.modal_shell import ModalFooter, ModalHeaderBar, make_field_label
from app.ui.components.safe_combo import SafeComboBox
from app.ui.components.safe_spin import SafeSpinBox
from app.ui.components.silent_dialog import SilentDialog, SilentMessageBox
from app.ui.components.toggle_switch import ToggleSwitch
from app.ui.i18n import extension_tool_description, i18n, tool_description, tr
from app.ui.widgets import repolish
from backend.desktop.models import DesktopPolicyStore
from backend.oauth_execution import (
    DEFAULT_WINDOWS_ALLOWLIST,
    ExecutionApprovals,
)
from backend.oauth_store import OAuthStore
from backend.tool_registry import DEFAULT_REGISTRY


class ExecutionPolicyDialog(SilentDialog):
    def __init__(self, approvals: ExecutionApprovals, parent: QWidget | None = None):
        super().__init__(parent)
        self.approvals = approvals
        self.setWindowTitle(tr("home.access.allowlist_btn").rstrip("…"))
        self.setMinimumWidth(min(520, self.content_bounds().width()))
        self.resize(620, 590)
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(10)

        self.header_bar = ModalHeaderBar(
            icon_name="shield",
            title=tr("security.policy.editor_title"),
            subtitle=tr("security.policy.summary"),
            parent=self,
        )
        root.addWidget(self.header_bar)
        root.addWidget(Divider(self))

        warning = QLabel(tr("security.policy.note"))
        warning.setObjectName("ModalMutedNote")
        warning.setWordWrap(True)
        root.addWidget(warning)

        policy = approvals.policy()
        self.windows = QPlainTextEdit("\n".join(policy["windows"]))
        self.windows.setObjectName("ConsoleLog")
        self.windows.setPlaceholderText("\n".join(DEFAULT_WINDOWS_ALLOWLIST))
        self.hosts = QPlainTextEdit("\n".join(policy["hosts"]))
        self.hosts.setObjectName("ConsoleLog")
        self.hosts.setPlaceholderText(tr("security.policy.hosts"))
        self.ssh_commands = QPlainTextEdit("\n".join(policy["ssh_commands"]))
        self.ssh_commands.setObjectName("ConsoleLog")
        self.ssh_commands.setPlaceholderText("uptime\nhostname")
        for editor in (self.windows, self.hosts, self.ssh_commands):
            editor.setTabChangesFocus(True)
            editor.setMinimumHeight(96)

        body = QVBoxLayout()
        body.setSpacing(6)
        body.addWidget(make_field_label(tr("security.policy.windows"), self, buddy=self.windows))
        body.addWidget(self.windows, 1)

        reset_row = QHBoxLayout()
        self.reset_windows = QPushButton(tr("security.policy.reset"))
        self.reset_windows.setObjectName("ModalGhostBtn")
        self.reset_windows.setToolTip(", ".join(DEFAULT_WINDOWS_ALLOWLIST) + ". " + tr("security.policy.reset_tip"))
        self.reset_windows.clicked.connect(
            lambda: self.windows.setPlainText("\n".join(DEFAULT_WINDOWS_ALLOWLIST))
        )
        reset_row.addWidget(self.reset_windows)
        reset_row.addStretch(1)
        body.addLayout(reset_row)

        ssh_row = QHBoxLayout()
        ssh_row.setSpacing(10)
        for label_text, widget in (
            (tr("security.policy.hosts"), self.hosts),
            (tr("security.policy.ssh"), self.ssh_commands),
        ):
            col = QVBoxLayout()
            col.setSpacing(4)
            col.addWidget(make_field_label(label_text, self, buddy=widget))
            col.addWidget(widget, 1)
            ssh_row.addLayout(col, 1)
        body.addLayout(ssh_row, 1)
        root.addWidget(self.scroll_body(body), 1)

        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("common.save"),
            parent=self,
        )
        self.footer.cancel_btn.clicked.connect(self.reject)
        self.footer.primary_btn.clicked.connect(self.save)
        root.addWidget(self.footer)

    def save(self) -> None:
        try:
            self.approvals.set_policy(
                windows=self.windows.toPlainText(),
                hosts=self.hosts.toPlainText(),
                ssh_commands=self.ssh_commands.toPlainText(),
            )
        except (ValueError, OSError) as exc:
            SilentMessageBox.warning(
                self, self.windowTitle(), tr("security.policy.invalid", error=exc)
            )
            return
        self.accept()


def _existing_i18n() -> dict[str, str]:
    from app.ui.i18n import _STRINGS

    return _STRINGS.get(i18n.language, {})


class _ScenarioOptionCard(QFrame):
    """Clickable radio option card representing a single client access scenario."""

    chosen = pyqtSignal(str)

    def __init__(
        self,
        key: str,
        title: str,
        description: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.key = key
        self.setObjectName("ScenarioCard")
        self.setProperty("selected", False)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 9, 12, 9)
        lay.setSpacing(2)

        self.radio = QRadioButton(title, self)
        self.radio.setObjectName("ScenarioRadio")
        self.radio.setAutoDefault(False) if hasattr(self.radio, "setAutoDefault") else None  # type: ignore[func-returns-value]
        self.radio.toggled.connect(self._on_radio_toggled)
        lay.addWidget(self.radio)

        self.desc_label = QLabel(description, self)
        self.desc_label.setObjectName("ModalMutedNote")
        self.desc_label.setTextFormat(Qt.TextFormat.PlainText)
        self.desc_label.setWordWrap(True)
        self.desc_label.setContentsMargins(24, 0, 0, 0)
        self.desc_label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        lay.addWidget(self.desc_label)

    def _on_radio_toggled(self, checked: bool) -> None:
        self.setProperty("selected", bool(checked))
        repolish(self)
        if checked:
            self.chosen.emit(self.key)

    def mouseReleaseEvent(self, event: QMouseEvent | None) -> None:  # noqa: N802
        if event is not None and event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            if not self.radio.isChecked():
                self.radio.setChecked(True)
            event.accept()
            return
        super().mouseReleaseEvent(event)


def _discover_tool_catalog(existing_denied: tuple[str, ...]) -> list[dict[str, str]]:
    """Collect built-in, extension, gateway, and preserved unknown tool IDs read-only."""
    entries: list[dict[str, str]] = []
    seen: set[str] = set()

    # 1. Preserved unknown / temporarily unavailable entries first so they are never lost
    builtin_names = {spec.name for spec in DEFAULT_REGISTRY.all_specs()}

    # 2. Best-effort read-only discovery of installed enabled extensions and gateway servers
    extra_tools: list[dict[str, str]] = []
    try:
        from backend.extensions.store import ExtensionStore

        ext_dir = user_data_dir() / "extensions"
        if (ext_dir / "registry.json").is_file():
            ext_store = ExtensionStore(ext_dir)
            for item in ext_store.list_installed():
                if not item.enabled or item.signing_key_revoked or item.trust_store_error:
                    continue
                for tool in item.manifest.tools:
                    fq = f"ext:{item.manifest.id}:{tool.name}"
                    extra_tools.append({
                        "name": fq,
                        "category": "extensions",
                        "category_label": item.manifest.name or item.manifest.id,
                        "description": extension_tool_description(
                            item.manifest.id,
                            {
                                "name": tool.name,
                                "description": tool.description,
                                "descriptions": getattr(tool, "descriptions", {}),
                            },
                        ),
                    })
    except Exception:  # noqa: BLE001
        pass

    extra_names = {e["name"] for e in extra_tools}
    for raw in existing_denied:
        clean = str(raw or "").strip()
        if clean and clean not in builtin_names and clean not in extra_names and clean not in seen:
            seen.add(clean)
            entries.append({
                "name": clean,
                "category": "saved",
                "category_label": tr("clients.perms.cat.saved"),
                "description": tr("clients.perms.saved_unknown_desc"),
            })

    # 3. All 73 built-in tools
    for spec in DEFAULT_REGISTRY.all_specs():
        if spec.name in seen:
            continue
        seen.add(spec.name)
        entries.append({
            "name": spec.name,
            "category": spec.category,
            "category_label": tr(f"clients.perms.cat.{spec.category}") if f"clients.perms.cat.{spec.category}" in _existing_i18n() else spec.category.title(),
            "description": tool_description(spec.name, spec.description),
        })

    for et in extra_tools:
        if et["name"] not in seen:
            seen.add(et["name"])
            entries.append(et)

    return entries


def _split_tool_tokens(raw_text: str) -> list[str]:
    out: list[str] = []
    for part in re.split(r"[\s,]+", (raw_text or "").strip()):
        clean = part.strip()
        if clean and clean not in out:
            out.append(clean)
    return out


class ClientPermissionsDialog(SilentDialog):
    """Per-client access scenario, Computer Use, context-aware allowlists, and interactive tool blocks."""

    def __init__(
        self,
        approvals: ExecutionApprovals,
        client_id: str,
        client_name: str,
        *,
        desktop_store: DesktopPolicyStore | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.approvals = approvals
        self.client_id = client_id
        self.client_name = client_name or client_id
        self.desktop_store = desktop_store
        self._syncing_tools = False

        self.setWindowTitle(tr("clients.perms.dialog_title"))
        self.setMinimumSize(520, 460)
        screen = self.screen()
        available_height = screen.availableGeometry().height() - 64 if screen is not None else 700
        self.resize(600, max(480, min(720, available_height)))

        outer = QVBoxLayout(self)
        outer.setContentsMargins(18, 16, 18, 14)
        outer.setSpacing(10)

        # Compact client identity header
        short_id = f"{client_id[:8]}…{client_id[-4:]}" if len(client_id) > 16 else client_id
        approved = approvals.client_approved(client_id)
        self.header_bar = ModalHeaderBar(
            icon_name="shield_check" if approved else "shield",
            title=self.client_name,
            subtitle=f"{tr('clients.status.approved' if approved else 'clients.status.registered')} · {short_id}",
            badge_text=tr("clients.status.approved" if approved else "clients.status.registered"),
            badge_variant="ok" if approved else "neutral",
            parent=self,
        )
        self.header_bar.setToolTip(client_id)
        outer.addWidget(self.header_bar)
        outer.addWidget(Divider(self))

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        host = QWidget(scroll)
        root = QVBoxLayout(host)
        root.setContentsMargins(0, 0, 6, 4)
        root.setSpacing(12)
        scroll.setWidget(host)
        outer.addWidget(scroll, 1)

        # Hidden scenario_combo preserved for caller/test API compatibility
        global_profile = approvals.profile()
        self._global_profile = global_profile
        self.scenario_combo = SafeComboBox(self)
        self.scenario_combo.addItem(
            tr("clients.perms.inherit_default", role=tr(f"clients.role.{global_profile}")),
            "inherit",
        )
        for key in ("safe", "allowlist", "full"):
            self.scenario_combo.addItem(tr(f"clients.role.{key}"), key)
        self.scenario_combo.hide()

        explicit_profiles = approvals.client_profiles()
        initial_scen = explicit_profiles.get(client_id, "inherit")

        # 1. Access scenario radio cards
        scen_hdr = QHBoxLayout()
        scen_hdr.setSpacing(6)
        scen_lbl = QLabel(tr("clients.perms.scenario"), host)
        scen_lbl.setObjectName("ModalItemTitle")
        scen_tip = QLabel(host)
        scen_tip.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        scen_tip.setToolTip(tr("clients.perms.scenario_tip"))
        scen_hdr.addWidget(scen_lbl)
        scen_hdr.addWidget(scen_tip)
        scen_hdr.addStretch(1)
        root.addLayout(scen_hdr)

        self._scenario_group = QButtonGroup(self)
        self._scenario_group.setExclusive(True)
        self._scenario_cards: dict[str, _ScenarioOptionCard] = {}
        scen_specs = (
            (
                "inherit",
                tr("clients.perms.inherit_title", role=tr(f"clients.role.{global_profile}").lower()),
                tr("clients.perms.inherit_desc"),
            ),
            ("safe", tr("clients.role.safe"), tr("clients.perms.role_desc.safe")),
            ("allowlist", tr("clients.role.allowlist"), tr("clients.perms.role_desc.allowlist")),
            ("full", tr("clients.role.full"), tr("clients.perms.role_desc.full")),
        )
        for key, title, desc in scen_specs:
            card = _ScenarioOptionCard(key, title, desc, host)
            self._scenario_group.addButton(card.radio)
            card.chosen.connect(self._on_scenario_card_chosen)
            self._scenario_cards[key] = card
            root.addWidget(card)

        self.scenario_combo.currentIndexChanged.connect(self._on_scenario_combo_changed)
        self._select_scenario(initial_scen)

        # 2. Computer Use row
        dt_row = QHBoxLayout()
        dt_row.setSpacing(8)
        dt_lbl = QLabel(tr("clients.perms.desktop_short"), host)
        dt_lbl.setObjectName("ModalItemTitle")
        dt_tip = QLabel(host)
        dt_tip.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
        dt_tip.setToolTip(tr("clients.perms.desktop_tip"))
        self.desktop_combo = SafeComboBox(host)
        self.desktop_combo.setObjectName("ModalCombo")
        for mode_key in ("inherit", "disabled", "view", "control"):
            self.desktop_combo.addItem(tr(f"clients.perms.desktop.{mode_key}"), mode_key)
        current_dt = "inherit"
        if self.desktop_store is not None:
            try:
                current_dt = self.desktop_store.load().client_overrides.get(client_id, "inherit")
            except Exception:  # noqa: BLE001
                current_dt = "inherit"
        else:
            self.desktop_combo.setEnabled(False)
        self.desktop_combo.setCurrentIndex(max(self.desktop_combo.findData(current_dt), 0))
        dt_row.addWidget(dt_lbl)
        dt_row.addWidget(dt_tip)
        dt_row.addStretch(1)
        root.addLayout(dt_row)
        self.desktop_combo.setAccessibleName(dt_lbl.text())
        root.addWidget(self.desktop_combo)

        # 3. Collapsible Custom Allowlist Card (context-aware & non-destructive across scenario switches)
        custom_al = approvals.client_allowlist(client_id)
        base_pol = approvals.policy()
        self._had_saved_custom_allowlist = custom_al is not None
        al_src = custom_al if custom_al is not None else base_pol

        self.custom_card = QFrame(host)
        self.custom_card.setObjectName("ModalSectionCard")
        self.custom_card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        cc_lay = QVBoxLayout(self.custom_card)
        cc_lay.setContentsMargins(12, 10, 12, 10)
        cc_lay.setSpacing(8)

        cc_hdr = QHBoxLayout()
        cc_hdr.setSpacing(8)
        cc_icon = QLabel(self.custom_card)
        cc_icon.setPixmap(icons.vector_icon("settings", theme.TEXT_MUTED, 16).pixmap(16, 16))
        cc_titles = QVBoxLayout()
        cc_titles.setContentsMargins(0, 0, 0, 0)
        cc_titles.setSpacing(1)
        cc_title = QLabel(tr("clients.perms.custom_title"), self.custom_card)
        cc_title.setObjectName("ModalItemTitle")
        cc_sub = QLabel(tr("clients.perms.custom_sub"), self.custom_card)
        cc_sub.setObjectName("ModalMutedNote")
        cc_sub.setWordWrap(True)
        cc_titles.addWidget(cc_title)
        cc_titles.addWidget(cc_sub)

        self.use_custom_allowlist = ToggleSwitch(parent=self.custom_card)
        self.use_custom_allowlist.setChecked(custom_al is not None)
        self.use_custom_allowlist.toggled.connect(self._on_custom_toggled)

        self._custom_expand_btn = QPushButton(self.custom_card)
        self._custom_expand_btn.setObjectName("IconBtn")
        self._custom_expand_btn.setFixedSize(26, 26)
        self._custom_expand_btn.setCheckable(True)
        self._custom_expand_btn.setChecked(custom_al is not None)
        self._custom_expand_btn.setAutoDefault(False)
        self._custom_expand_btn.toggled.connect(lambda _c: self._sync_custom_allowlist_visibility())

        cc_hdr.addWidget(cc_icon, 0, Qt.AlignmentFlag.AlignTop)
        cc_hdr.addLayout(cc_titles, 1)
        cc_hdr.addWidget(self.use_custom_allowlist, 0, Qt.AlignmentFlag.AlignVCenter)
        cc_hdr.addWidget(self._custom_expand_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        cc_lay.addLayout(cc_hdr)

        self.custom_inactive_note = QLabel(tr("clients.perms.custom_inactive_note"), self.custom_card)
        self.custom_inactive_note.setObjectName("ModalMutedNote")
        self.custom_inactive_note.setWordWrap(True)
        self.custom_inactive_note.hide()
        cc_lay.addWidget(self.custom_inactive_note)

        self.custom_body = QWidget(self.custom_card)
        cb_lay = QVBoxLayout(self.custom_body)
        cb_lay.setContentsMargins(0, 4, 0, 0)
        cb_lay.setSpacing(8)

        self.windows_edit = QPlainTextEdit("\n".join(al_src["windows"]), self.custom_body)
        self.windows_edit.setObjectName("ConsoleLog")
        self.windows_edit.setMinimumHeight(86)
        self.windows_edit.setMaximumHeight(130)
        self.windows_edit.setPlaceholderText("\n".join(DEFAULT_WINDOWS_ALLOWLIST))

        self.hosts_edit = QPlainTextEdit("\n".join(al_src["hosts"]), self.custom_body)
        self.hosts_edit.setObjectName("ConsoleLog")
        self.hosts_edit.setMinimumHeight(42)
        self.hosts_edit.setMaximumHeight(68)
        self.hosts_edit.setPlaceholderText("server.local, lab.host")

        self.ssh_edit = QPlainTextEdit("\n".join(al_src["ssh_commands"]), self.custom_body)
        self.ssh_edit.setObjectName("ConsoleLog")
        self.ssh_edit.setMinimumHeight(42)
        self.ssh_edit.setMaximumHeight(68)
        self.ssh_edit.setPlaceholderText("uptime\nhostname")

        self._ssh_toggle_btn = QPushButton(tr("clients.perms.ssh_toggle"), self.custom_body)
        self._ssh_toggle_btn.setObjectName("ModalFilterPill")
        self._ssh_toggle_btn.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._ssh_toggle_btn.setCheckable(True)
        self._ssh_toggle_btn.setAutoDefault(False)
        has_ssh = bool(al_src["hosts"] or al_src["ssh_commands"])
        self._ssh_toggle_btn.setChecked(has_ssh)
        self._ssh_toggle_btn.toggled.connect(lambda _c: self._sync_custom_allowlist_visibility())

        ssh_toggle_row = QHBoxLayout()
        ssh_toggle_row.setContentsMargins(0, 0, 0, 0)
        ssh_toggle_row.setSpacing(6)
        ssh_toggle_row.addStretch(1)
        ssh_toggle_row.addWidget(self._ssh_toggle_btn, 0)
        cb_lay.addLayout(ssh_toggle_row)

        self.win_pane = QWidget(self.custom_body)
        win_col = QVBoxLayout(self.win_pane)
        win_col.setContentsMargins(0, 0, 0, 0)
        win_col.setSpacing(4)
        win_hdr = QHBoxLayout()
        win_hdr.setSpacing(6)
        win_icon = QLabel(self.win_pane)
        win_icon.setPixmap(icons.vector_icon("terminal", theme.TEXT_MUTED, 14).pixmap(14, 14))
        win_lbl = make_field_label(tr("clients.perms.win_cmds"), self.win_pane)
        win_hdr.addWidget(win_icon)
        win_hdr.addWidget(win_lbl, 1)
        win_col.addLayout(win_hdr)
        win_col.addWidget(self.windows_edit)

        self.ssh_pane = QWidget(self.custom_body)
        ssh_col = QVBoxLayout(self.ssh_pane)
        ssh_col.setContentsMargins(0, 0, 0, 0)
        ssh_col.setSpacing(4)
        ssh_hdr = QHBoxLayout()
        ssh_hdr.setSpacing(6)
        ssh_icon = QLabel(self.ssh_pane)
        ssh_icon.setPixmap(icons.vector_icon("connections", theme.TEXT_MUTED, 14).pixmap(14, 14))
        ssh_lbl = make_field_label(tr("clients.perms.ssh_section"), self.ssh_pane)
        ssh_hdr.addWidget(ssh_icon)
        ssh_hdr.addWidget(ssh_lbl, 1)
        ssh_col.addLayout(ssh_hdr)
        ssh_col.addWidget(make_field_label(tr("clients.perms.ssh_hosts"), self.ssh_pane))
        ssh_col.addWidget(self.hosts_edit)
        ssh_col.addWidget(make_field_label(tr("clients.perms.ssh_cmds"), self.ssh_pane))
        ssh_col.addWidget(self.ssh_edit)

        cmd_cols = QHBoxLayout()
        cmd_cols.setSpacing(10)
        cmd_cols.addWidget(self.win_pane, 1)
        cmd_cols.addWidget(self.ssh_pane, 1)
        cb_lay.addLayout(cmd_cols)
        cc_lay.addWidget(self.custom_body)
        root.addWidget(self.custom_card)

        # 4. Collapsible Interactive MCP Tool Restrictions
        tool_pol = approvals.client_tool_policy(client_id)
        initial_denied = tuple(tool_pol.get("denied_tools", ()))
        self._denied_set: set[str] = set(initial_denied)

        # Hidden denied_tools_edit preserved for programmatic/legacy test compatibility
        self.denied_tools_edit = QPlainTextEdit("\n".join(initial_denied), self)
        self.denied_tools_edit.hide()
        self.denied_tools_edit.textChanged.connect(self._on_denied_text_changed)

        self.tools_card = QFrame(host)
        self.tools_card.setObjectName("ModalSectionCard")
        self.tools_card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        tc_lay = QVBoxLayout(self.tools_card)
        tc_lay.setContentsMargins(12, 10, 12, 10)
        tc_lay.setSpacing(8)

        tc_hdr = QHBoxLayout()
        tc_hdr.setSpacing(8)
        tc_icon = QLabel(self.tools_card)
        tc_icon.setPixmap(icons.vector_icon("extensions", theme.TEXT_MUTED, 16).pixmap(16, 16))
        tc_titles = QVBoxLayout()
        tc_titles.setContentsMargins(0, 0, 0, 0)
        tc_titles.setSpacing(1)
        tc_title = QLabel(tr("clients.perms.tools_title"), self.tools_card)
        tc_title.setObjectName("ModalItemTitle")
        tc_sub = QLabel(tr("clients.perms.tools_sub"), self.tools_card)
        tc_sub.setObjectName("ModalMutedNote")
        tc_sub.setWordWrap(True)
        tc_titles.addWidget(tc_title)
        tc_titles.addWidget(tc_sub)

        self.blocked_count_lbl = QLabel(self.tools_card)
        self.blocked_count_lbl.setObjectName("Pill")
        self._tools_expand_btn = QPushButton(self.tools_card)
        self._tools_expand_btn.setObjectName("IconBtn")
        self._tools_expand_btn.setFixedSize(26, 26)
        self._tools_expand_btn.setCheckable(True)
        self._tools_expand_btn.setChecked(True)
        self._tools_expand_btn.setAutoDefault(False)
        self._tools_expand_btn.toggled.connect(lambda _c: self._sync_tools_section_visibility())

        tc_hdr.addWidget(tc_icon, 0, Qt.AlignmentFlag.AlignTop)
        tc_hdr.addLayout(tc_titles, 1)
        tc_hdr.addWidget(self.blocked_count_lbl, 0, Qt.AlignmentFlag.AlignVCenter)
        tc_hdr.addWidget(self._tools_expand_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        tc_lay.addLayout(tc_hdr)

        self.tools_body = QWidget(self.tools_card)
        tb_lay = QVBoxLayout(self.tools_body)
        tb_lay.setContentsMargins(0, 4, 0, 0)
        tb_lay.setSpacing(8)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self.tool_search_edit = QLineEdit(self.tools_body)
        self.tool_search_edit.setObjectName("ModalInput")
        self.tool_search_edit.setPlaceholderText(tr("clients.perms.tools_search"))
        self.tool_search_edit.setClearButtonEnabled(True)
        self.tool_search_edit.addAction(
            icons.vector_icon("search", theme.TEXT_MUTED, 14),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        self.tool_search_edit.textChanged.connect(lambda _t: self._apply_tool_filters())

        self.tool_category_combo = SafeComboBox(self.tools_body)
        self.tool_category_combo.setObjectName("ModalCombo")
        self.tool_category_combo.addItem(tr("clients.perms.cat.all"), "all")
        filter_row.addWidget(self.tool_search_edit, 1)
        filter_row.addWidget(self.tool_category_combo)
        tb_lay.addLayout(filter_row)

        bulk_row = QHBoxLayout()
        bulk_row.setSpacing(6)
        self.block_visible_btn = QPushButton(tr("clients.perms.tools_select_visible"), self.tools_body)
        self.block_visible_btn.setObjectName("ModalFilterPill")
        self.block_visible_btn.setAutoDefault(False)
        self.block_visible_btn.clicked.connect(lambda: self._bulk_set_visible_tools(True))
        self.clear_visible_btn = QPushButton(tr("clients.perms.tools_clear_visible"), self.tools_body)
        self.clear_visible_btn.setObjectName("ModalFilterPill")
        self.clear_visible_btn.setAutoDefault(False)
        self.clear_visible_btn.clicked.connect(lambda: self._bulk_set_visible_tools(False))
        bulk_row.addWidget(self.block_visible_btn)
        bulk_row.addWidget(self.clear_visible_btn)
        bulk_row.addStretch(1)
        tb_lay.addLayout(bulk_row)

        self.tools_list_scroll = QScrollArea(self.tools_body)
        self.tools_list_scroll.setObjectName("ModalListBox")
        self.tools_list_scroll.setWidgetResizable(True)
        self.tools_list_scroll.setMinimumHeight(170)
        self.tools_list_scroll.setMaximumHeight(240)
        self.tools_list_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        list_vp = QWidget(self.tools_list_scroll)
        list_vp.setObjectName("ModalListViewport")
        list_lay = QVBoxLayout(list_vp)
        list_lay.setContentsMargins(4, 4, 4, 4)
        list_lay.setSpacing(0)

        self._tool_entries = _discover_tool_catalog(initial_denied)
        categories_seen: dict[str, str] = {}
        for ent in self._tool_entries:
            categories_seen.setdefault(ent["category"], ent["category_label"])
        for cat_key, cat_lbl in categories_seen.items():
            self.tool_category_combo.addItem(cat_lbl, cat_key)
        self.tool_category_combo.currentIndexChanged.connect(lambda _i: self._apply_tool_filters())

        self._tool_checkboxes: dict[str, QCheckBox] = {}
        self._tool_rows: dict[str, QFrame] = {}
        for ent in self._tool_entries:
            tname = ent["name"]
            row_w = QFrame(list_vp)
            row_w.setObjectName("ToolCheckRow")
            rl = QHBoxLayout(row_w)
            rl.setContentsMargins(8, 6, 8, 6)
            rl.setSpacing(8)

            chk = QCheckBox(row_w)
            chk.setObjectName("ModalCheck")
            chk.setChecked(tname in self._denied_set)
            chk.toggled.connect(lambda checked, name=tname: self._on_tool_check_toggled(name, checked))

            txt_col = QVBoxLayout()
            txt_col.setContentsMargins(0, 0, 0, 0)
            txt_col.setSpacing(1)
            top_line = QHBoxLayout()
            top_line.setContentsMargins(0, 0, 0, 0)
            top_line.setSpacing(6)
            name_lbl = QLabel(tname, row_w)
            name_lbl.setObjectName("ModalMonoCode")
            cat_pill = QLabel(ent["category_label"], row_w)
            cat_pill.setObjectName("ToolCategoryPill")
            top_line.addWidget(name_lbl)
            top_line.addWidget(cat_pill)
            top_line.addStretch(1)
            txt_col.addLayout(top_line)

            desc_txt = ent["description"]
            if desc_txt:
                desc_lbl = QLabel(desc_txt, row_w)
                desc_lbl.setObjectName("ModalMutedNote")
                desc_lbl.setTextFormat(Qt.TextFormat.PlainText)
                desc_lbl.setWordWrap(True)
                txt_col.addWidget(desc_lbl)

            info_lbl = QLabel(row_w)
            info_lbl.setPixmap(icons.vector_icon("info", theme.TEXT_MUTED, 14).pixmap(14, 14))
            info_lbl.setToolTip(desc_txt or tname)

            rl.addWidget(chk, 0, Qt.AlignmentFlag.AlignTop)
            rl.addLayout(txt_col, 1)
            rl.addWidget(info_lbl, 0, Qt.AlignmentFlag.AlignVCenter)

            list_lay.addWidget(row_w)
            self._tool_checkboxes[tname] = chk
            self._tool_rows[tname] = row_w

        list_lay.addStretch(1)
        self.tools_list_scroll.setWidget(list_vp)
        tb_lay.addWidget(self.tools_list_scroll)
        tc_lay.addWidget(self.tools_body)
        root.addWidget(self.tools_card)
        root.addStretch(1)

        # Pinned footer
        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("common.save"),
            parent=self,
        )
        self.footer.cancel_btn.clicked.connect(self.reject)
        self.footer.primary_btn.clicked.connect(self.save)
        outer.addWidget(self.footer)

        self._sync_custom_allowlist_visibility()
        self._sync_tools_section_visibility()
        self._update_blocked_count()
        self._apply_tool_filters()
        theme.apply_to_widget(self)

    def _effective_selected_scenario(self) -> str:
        chosen = str(self.scenario_combo.currentData() or "inherit")
        return self._global_profile if chosen == "inherit" else chosen

    def _select_scenario(self, key: str) -> None:
        idx = max(self.scenario_combo.findData(key), 0)
        self.scenario_combo.blockSignals(True)
        self.scenario_combo.setCurrentIndex(idx)
        self.scenario_combo.blockSignals(False)
        for k, card in self._scenario_cards.items():
            card.radio.blockSignals(True)
            card.radio.setChecked(k == key)
            card.setProperty("selected", k == key)
            repolish(card)
            card.radio.blockSignals(False)

    def _on_scenario_card_chosen(self, key: str) -> None:
        idx = self.scenario_combo.findData(key)
        if idx >= 0 and self.scenario_combo.currentIndex() != idx:
            self.scenario_combo.setCurrentIndex(idx)
        self._sync_custom_allowlist_visibility()

    def _on_scenario_combo_changed(self, _index: int) -> None:
        key = str(self.scenario_combo.currentData() or "inherit")
        for k, card in self._scenario_cards.items():
            card.radio.blockSignals(True)
            card.radio.setChecked(k == key)
            card.setProperty("selected", k == key)
            repolish(card)
            card.radio.blockSignals(False)
        self._sync_custom_allowlist_visibility()

    def _on_custom_toggled(self, checked: bool) -> None:
        if checked:
            self._custom_expand_btn.setChecked(True)
        self._sync_custom_allowlist_visibility()

    def _sync_custom_allowlist_visibility(self) -> None:
        eff = self._effective_selected_scenario()
        custom_on = self.use_custom_allowlist.isChecked()
        allowlist_active = eff == "allowlist"
        # Hide whole section when scenario is safe/full and no custom allowlist is active
        self.custom_card.setVisible(allowlist_active or custom_on)
        expanded = self._custom_expand_btn.isChecked()
        self._custom_expand_btn.setIcon(
            icons.vector_icon("chevron-down" if expanded else "chevron-right", theme.TEXT_MUTED, 14)
        )
        show_inactive_note = (not allowlist_active) and custom_on
        self.custom_inactive_note.setVisible(show_inactive_note)
        show_body = allowlist_active and custom_on and expanded
        self.custom_body.setVisible(show_body)
        for w in (self.windows_edit, self.hosts_edit, self.ssh_edit):
            w.setEnabled(custom_on)
        self.ssh_pane.setVisible(
            self._ssh_toggle_btn.isChecked()
            or bool(self.hosts_edit.toPlainText().strip() or self.ssh_edit.toPlainText().strip())
        )

    def _sync_tools_section_visibility(self) -> None:
        expanded = self._tools_expand_btn.isChecked()
        self._tools_expand_btn.setIcon(
            icons.vector_icon("chevron-down" if expanded else "chevron-right", theme.TEXT_MUTED, 14)
        )
        self.tools_body.setVisible(expanded)

    def _apply_tool_filters(self) -> None:
        query = self.tool_search_edit.text().strip().lower()
        cat = str(self.tool_category_combo.currentData() or "all")
        for ent in self._tool_entries:
            name = ent["name"]
            row = self._tool_rows.get(name)
            if row is None:
                continue
            matches_cat = cat == "all" or ent["category"] == cat
            matches_q = (
                not query
                or query in name.lower()
                or query in ent["description"].lower()
                or query in ent["category_label"].lower()
            )
            row.setVisible(matches_cat and matches_q)

    def _on_tool_check_toggled(self, name: str, checked: bool) -> None:
        if self._syncing_tools:
            return
        if checked:
            self._denied_set.add(name)
        else:
            self._denied_set.discard(name)
        self._sync_denied_text_from_set()
        self._update_blocked_count()

    def _bulk_set_visible_tools(self, block: bool) -> None:
        self._syncing_tools = True
        try:
            for ent in self._tool_entries:
                name = ent["name"]
                row = self._tool_rows.get(name)
                chk = self._tool_checkboxes.get(name)
                if row is not None and chk is not None and not row.isHidden():
                    chk.setChecked(block)
                    if block:
                        self._denied_set.add(name)
                    else:
                        self._denied_set.discard(name)
        finally:
            self._syncing_tools = False
        self._sync_denied_text_from_set()
        self._update_blocked_count()

    def _sync_denied_text_from_set(self) -> None:
        ordered = [e["name"] for e in self._tool_entries if e["name"] in self._denied_set]
        for extra in sorted(self._denied_set):
            if extra not in ordered:
                ordered.append(extra)
        self._syncing_tools = True
        try:
            self.denied_tools_edit.setPlainText("\n".join(ordered))
        finally:
            self._syncing_tools = False

    def _on_denied_text_changed(self) -> None:
        if self._syncing_tools:
            return
        tokens = _split_tool_tokens(self.denied_tools_edit.toPlainText())
        self._denied_set = set(tokens)
        self._syncing_tools = True
        try:
            for name, chk in self._tool_checkboxes.items():
                chk.setChecked(name in self._denied_set)
        finally:
            self._syncing_tools = False
        self._update_blocked_count()

    def _update_blocked_count(self) -> None:
        self.blocked_count_lbl.setText(tr("clients.perms.tools_blocked_count", count=len(self._denied_set)))

    def save(self) -> None:
        selected_scen = str(self.scenario_combo.currentData() or "inherit")
        eff_new = self._effective_selected_scenario()
        eff_prev = self.approvals.profile_for(self.client_id)
        if eff_new == "full" and eff_prev != "full":
            answer = SilentMessageBox.warning(
                self,
                tr("clients.role.full"),
                tr("home.access.hint.full"),
                SilentMessageBox.StandardButton.Yes | SilentMessageBox.StandardButton.No,
                SilentMessageBox.StandardButton.No,
            )
            if answer != SilentMessageBox.StandardButton.Yes:
                return

        try:
            target = self.approvals
            if getattr(target, "_read_only", False):
                st = target.store
                writable_store = OAuthStore(st.path, st.issuer, st.resource_url, read_only=False)
                target = ExecutionApprovals(
                    writable_store,
                    default_profile=getattr(target, "_default_profile_hint", None),
                    read_only=False,
                )
            if selected_scen == "inherit":
                target.clear_client_profile(self.client_id)
            else:
                target.set_client_profile(self.client_id, selected_scen)

            if self.use_custom_allowlist.isChecked():
                target.set_client_allowlist(
                    self.client_id,
                    windows=self.windows_edit.toPlainText(),
                    hosts=self.hosts_edit.toPlainText(),
                    ssh_commands=self.ssh_edit.toPlainText(),
                )
            else:
                target.clear_client_allowlist(self.client_id)

            denied_list = _split_tool_tokens(self.denied_tools_edit.toPlainText())
            for item in sorted(self._denied_set):
                if item not in denied_list:
                    denied_list.append(item)
            existing_only = target.client_tool_policy(self.client_id).get("allowed_tools_only", ())
            target.set_client_tool_policy(
                self.client_id,
                denied_tools=denied_list,
                allowed_tools_only=list(existing_only),
            )

            if self.desktop_store is not None:
                dt_mode = str(self.desktop_combo.currentData() or "inherit")
                self.desktop_store.set_client_override(self.client_id, dt_mode)
        except (ValueError, OSError, RuntimeError) as exc:
            SilentMessageBox.warning(self, tr("clients.title"), str(exc))
            return
        self.accept()


class TemporaryGrantDialog(SilentDialog):
    """Owner modal for issuing a time-bounded OAuth temporary grant."""

    def __init__(self, client_id: str, client_name: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.client_id = client_id
        self.setWindowTitle(tr("security.grant.title", name=client_name or client_id))
        self.setMinimumWidth(min(480, self.content_bounds().width()))
        self.resize(590, 570)
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(10)

        self.header_bar = ModalHeaderBar(
            icon_name="shield",
            title=tr("security.grant.title", name=client_name or client_id),
            subtitle=client_id,
            parent=self,
        )
        root.addWidget(self.header_bar)
        root.addWidget(Divider(self))

        self.risk_label = QLabel(self)
        self.risk_label.setWordWrap(True)
        root.addWidget(self.risk_label)

        top_row = QHBoxLayout()
        top_row.setSpacing(10)
        dur_col = QVBoxLayout()
        dur_col.setSpacing(4)
        self.duration_spin = SafeSpinBox(self)
        self.duration_spin.setObjectName("ModalSpin")
        self.duration_spin.setRange(1, 1440)
        self.duration_spin.setValue(15)
        dur_col.addWidget(make_field_label(tr("security.grant.duration"), self, buddy=self.duration_spin))
        dur_col.addWidget(self.duration_spin)

        prof_col = QVBoxLayout()
        prof_col.setSpacing(4)
        self.profile_combo = SafeComboBox(self)
        self.profile_combo.setObjectName("ModalCombo")
        self.profile_combo.addItem(tr("clients.role.allowlist"), "allowlist")
        self.profile_combo.addItem(tr("clients.role.full"), "full")
        prof_col.addWidget(make_field_label(tr("security.grant.profile"), self, buddy=self.profile_combo))
        prof_col.addWidget(self.profile_combo)

        top_row.addLayout(dur_col, 1)
        top_row.addLayout(prof_col, 2)
        root.addLayout(top_row)

        self.profile_combo.currentIndexChanged.connect(self._update_risk)
        self._update_risk()

        body = QVBoxLayout()
        body.setSpacing(6)
        self.windows_edit = QPlainTextEdit(self)
        self.hosts_edit = QPlainTextEdit(self)
        for field, editor in (("security.grant.windows", self.windows_edit), ("security.grant.hosts", self.hosts_edit)):
            editor.setObjectName("ConsoleLog")
            editor.setFixedHeight(72)
            editor.setTabChangesFocus(True)
            body.addWidget(make_field_label(tr(field), self, buddy=editor))
            body.addWidget(editor)

        self.reason_edit = QLineEdit(self)
        self.reason_edit.setObjectName("ModalInput")
        body.addWidget(make_field_label(tr("security.grant.reason"), self, buddy=self.reason_edit))
        body.addWidget(self.reason_edit)
        body.addStretch(1)
        root.addWidget(self.scroll_body(body), 1)

        self.footer = ModalFooter(
            cancel_text=tr("common.cancel"),
            primary_text=tr("security.grant.issue"),
            parent=self,
        )
        self.footer.cancel_btn.clicked.connect(self.reject)
        self.footer.primary_btn.clicked.connect(self.accept)
        root.addWidget(self.footer)
        self.footer.prefer_cancel()

    def _update_risk(self) -> None:
        full = self.profile_combo.currentData() == "full"
        self.risk_label.setObjectName("ModalBannerWarn" if full else "ModalMutedNote")
        self.risk_label.setText(tr("security.grant.full_risk" if full else "security.grant.lead"))
        repolish(self.risk_label)

    def payload(self) -> dict[str, Any]:
        win = [ln.strip() for ln in self.windows_edit.toPlainText().splitlines() if ln.strip()]
        hosts = [ln.strip() for ln in self.hosts_edit.toPlainText().splitlines() if ln.strip()]
        return {
            "duration_minutes": int(self.duration_spin.value()),
            "profile": str(self.profile_combo.currentData() or "allowlist"),
            "windows_commands": win,
            "ssh_hosts": hosts,
            "reason": self.reason_edit.text().strip(),
        }
