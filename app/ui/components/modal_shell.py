"""Shared minimalist modal primitives matching the Stage A2.3 visual references."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from PyQt6.QtCore import QPoint, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QDragEnterEvent, QDragLeaveEvent, QDropEvent, QGuiApplication, QShowEvent, QWheelEvent
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.components.cards import Badge, Divider
from app.ui.components.silent_dialog import SilentDialog
from app.ui.i18n import tr
from app.ui.widgets import repolish


def make_field_label(
    text: str, parent: QWidget | None = None, *, buddy: QWidget | None = None,
) -> QLabel:
    """Create a compact muted field label placed cleanly above modal inputs."""
    lbl = QLabel(text, parent)
    lbl.setObjectName("ModalFieldLabel")
    lbl.setWordWrap(True)
    if buddy is not None:
        lbl.setBuddy(buddy)
        buddy.setAccessibleName(text)
    return lbl


class WrappedCheckBox(QCheckBox):
    """A single clickable, keyboard-accessible control with a wrapping plain caption."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._caption = QLabel(self)
        self._caption.setTextFormat(Qt.TextFormat.PlainText)
        self._caption.setWordWrap(True)
        self._caption.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._row = QHBoxLayout(self)
        self._row.addWidget(self._caption)
        self.setText(text)

    def showEvent(self, event: QShowEvent | None) -> None:  # noqa: N802
        super().showEvent(event)
        # Let Qt measure the themed indicator (switch or square) after polish.
        self._row.setContentsMargins(super().sizeHint().width() + 8, 3, 2, 3)

    def setText(self, text: str) -> None:  # noqa: N802
        self.setAccessibleName(text)
        self._caption.setText(text)

    def text(self) -> str:
        return self._caption.text()

    def hitButton(self, pos: QPoint) -> bool:  # noqa: N802
        return self.rect().contains(pos)

    def sizeHint(self) -> QSize:  # noqa: N802
        return self._row.sizeHint().expandedTo(super().sizeHint())

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return self._row.minimumSize().expandedTo(super().sizeHint())


class ModalSegmentBar(QWidget):
    """Compact horizontal segmented selector (e.g. Manual / AI Clients / Import JSON)."""

    changed = pyqtSignal(str)

    def __init__(self, options: tuple[tuple[str, str], ...], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self._buttons: dict[str, QPushButton] = {}

        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        for key, label in options:
            btn = QPushButton(label, self)
            btn.setObjectName("ModalSegmentBtn")
            btn.setCheckable(True)
            btn.setAutoDefault(False)
            btn.clicked.connect(lambda _checked=False, k=key: self._on_btn_clicked(k))
            self._group.addButton(btn)
            self._buttons[key] = btn
            row.addWidget(btn)
        row.addStretch(1)

        if options:
            self.set_current(options[0][0], emit=False)

    def _on_btn_clicked(self, key: str) -> None:
        self.changed.emit(key)

    def set_current(self, key: str, *, emit: bool = True) -> None:
        btn = self._buttons.get(key)
        if btn is None:
            return
        btn.setChecked(True)
        if emit:
            self.changed.emit(key)

    def current_key(self) -> str:
        for key, btn in self._buttons.items():
            if btn.isChecked():
                return key
        return ""

    def button(self, key: str) -> QPushButton | None:
        return self._buttons.get(key)

    def wheelEvent(self, event: QWheelEvent | None) -> None:  # noqa: N802
        if event is not None:
            event.ignore()


class CollapsibleSection(QWidget):
    """Expandable disclosure section (`> Дополнительные параметры`) without card bloat."""

    toggled = pyqtSignal(bool)

    def __init__(
        self, title: str, *, expanded: bool = False, resize_dialog: bool = True, parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._expanded = bool(expanded)
        self._resize_dialog = resize_dialog

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 2, 0, 0)
        outer.setSpacing(8)

        self.toggle_btn = QPushButton(title, self)
        self.toggle_btn.setObjectName("ModalCollapsibleBtn")
        self.toggle_btn.setCheckable(True)
        self.toggle_btn.setChecked(self._expanded)
        self.toggle_btn.setAutoDefault(False)
        self.toggle_btn.setIconSize(QSize(14, 14))
        self.toggle_btn.toggled.connect(self._on_toggled)
        outer.addWidget(self.toggle_btn, 0, Qt.AlignmentFlag.AlignLeft)

        self.content = QWidget(self)
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(0, 2, 0, 4)
        self.content_layout.setSpacing(10)
        self.content.setVisible(self._expanded)
        outer.addWidget(self.content)
        self._sync_icon()

    def _sync_icon(self) -> None:
        icon_name = "chevron-down" if self._expanded else "chevron-right"
        self.toggle_btn.setIcon(icons.vector_icon(icon_name, theme.TEXT_MUTED, 14))

    def _on_toggled(self, checked: bool) -> None:
        self._expanded = bool(checked)
        self.content.setVisible(self._expanded)
        self._sync_icon()
        self.toggled.emit(self._expanded)
        self.updateGeometry()
        top = self.window()
        if self._resize_dialog and isinstance(top, QDialog):
            top.adjustSize()

    def is_expanded(self) -> bool:
        return self._expanded

    def set_expanded(self, expanded: bool) -> None:
        self.toggle_btn.setChecked(bool(expanded))


class PasswordLineEdit(QLineEdit):
    """Masked password/token input with trailing eye toggle (never pre-populated with stored secrets)."""

    def __init__(self, placeholder: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ModalInput")
        self.setEchoMode(QLineEdit.EchoMode.Password)
        if placeholder:
            self.setPlaceholderText(placeholder)
        self._revealed = False
        self._toggle_action = QAction(self)
        self._toggle_action.triggered.connect(self._toggle_visibility)
        self.addAction(self._toggle_action, QLineEdit.ActionPosition.TrailingPosition)
        self._sync_eye()

    def _sync_eye(self) -> None:
        icon_name = "eye" if self._revealed else "eye_off"
        self._toggle_action.setIcon(icons.vector_icon(icon_name, theme.TEXT_MUTED, 15))
        self._toggle_action.setToolTip(tr("modal.hide_secret" if self._revealed else "modal.show_secret"))

    def _toggle_visibility(self) -> None:
        self._revealed = not self._revealed
        self.setEchoMode(
            QLineEdit.EchoMode.Normal if self._revealed else QLineEdit.EchoMode.Password
        )
        self._sync_eye()

    def set_revealed(self, revealed: bool) -> None:
        if bool(revealed) != self._revealed:
            self._toggle_visibility()


class PathBrowseRow(QWidget):
    """LineEdit + compact browse button for executable, file, or directory paths."""

    textChanged = pyqtSignal(str)  # noqa: N815

    def __init__(
        self,
        *,
        mode: str = "file",
        dialog_title: str = "",
        file_filter: str = "All Files (*.*)",
        placeholder: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._mode = mode
        self._dialog_title = dialog_title
        self._file_filter = file_filter

        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)

        self.edit = QLineEdit(self)
        self.edit.setObjectName("ModalInput")
        if placeholder:
            self.edit.setPlaceholderText(placeholder)
        self.edit.textChanged.connect(self.textChanged.emit)

        self.browse_btn = QPushButton(tr("common.browse"), self)
        self.browse_btn.setObjectName("ModalSecondary")
        self.browse_btn.setAutoDefault(False)
        self.browse_btn.setIcon(icons.vector_icon("folder", theme.TEXT_MUTED, 14))
        self.browse_btn.setIconSize(QSize(14, 14))
        self.browse_btn.clicked.connect(self._browse)

        row.addWidget(self.edit, 1)
        row.addWidget(self.browse_btn, 0)

    def _browse(self) -> None:
        title = self._dialog_title or tr("common.browse")
        if self._mode == "dir":
            chosen = QFileDialog.getExistingDirectory(self, title, self.edit.text().strip())
        else:
            chosen, _ = QFileDialog.getOpenFileName(
                self, title, self.edit.text().strip(), self._file_filter
            )
        if chosen:
            self.edit.setText(chosen)

    def text(self) -> str:
        return self.edit.text()

    def setText(self, value: str) -> None:  # noqa: N802
        self.edit.setText(value)


class ZipDropZone(QFrame):
    """Compact dashed drag-and-drop ZIP picker matching the Extension Install reference."""

    file_selected = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ModalDropZone")
        self.setAcceptDrops(True)
        self.setProperty("dragActive", False)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 18, 18, 18)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.icon_label = QLabel(self)
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_label.setPixmap(icons.vector_icon("zip", theme.TEXT_MUTED, 28).pixmap(28, 28))

        self.title_label = QLabel(tr("extensions.dlg.drop_title"), self)
        self.title_label.setObjectName("ModalDropTitle")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title_label.setMinimumWidth(260)
        self.title_label.setWordWrap(False)

        self.subtitle_label = QLabel(tr("extensions.dlg.drop_or"), self)
        self.subtitle_label.setObjectName("ModalMutedNote")
        self.subtitle_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.subtitle_label.setMinimumWidth(220)

        self.choose_btn = QPushButton(tr("extensions.dlg.choose_file"), self)
        self.choose_btn.setObjectName("ModalSecondary")
        self.choose_btn.setAutoDefault(False)
        self.choose_btn.clicked.connect(self._browse)

        lay.addWidget(self.icon_label)
        lay.addWidget(self.title_label)
        lay.addWidget(self.subtitle_label)
        lay.addSpacing(2)
        lay.addWidget(self.choose_btn, 0, Qt.AlignmentFlag.AlignCenter)

    def _browse(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self, tr("extensions.dlg.zip_title"), "", "ZIP (*.zip);;All Files (*.*)"
        )
        if chosen:
            self.file_selected.emit(chosen)

    def _set_drag_active(self, active: bool) -> None:
        self.setProperty("dragActive", bool(active))
        repolish(self)

    def dragEnterEvent(self, event: QDragEnterEvent | None) -> None:  # noqa: N802
        if event is None:
            return
        mime = event.mimeData()
        if mime is not None and mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile() and url.toLocalFile().lower().endswith(".zip"):
                    self._set_drag_active(True)
                    event.acceptProposedAction()
                    return
        event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent | None) -> None:  # noqa: N802
        self._set_drag_active(False)
        if event is not None:
            event.accept()

    def dropEvent(self, event: QDropEvent | None) -> None:  # noqa: N802
        self._set_drag_active(False)
        if event is None:
            return
        mime = event.mimeData()
        if mime is not None and mime.hasUrls():
            for url in mime.urls():
                if url.isLocalFile():
                    local_path = str(Path(url.toLocalFile()))
                    if local_path.lower().endswith(".zip"):
                        event.acceptProposedAction()
                        self.file_selected.emit(local_path)
                        return
        event.ignore()


class StructuredKeyValueEditor(QWidget):
    """Structured key/value row editor keeping plain entries separate from secret entries."""

    changed = pyqtSignal()

    def __init__(
        self,
        *,
        key_placeholder: str = "KEY",
        value_placeholder: str = "VALUE",
        allow_secret_toggle: bool = True,
        all_secret: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._key_placeholder = key_placeholder
        self._value_placeholder = value_placeholder
        self._allow_secret_toggle = allow_secret_toggle
        self._all_secret = all_secret
        self._rows: list[tuple[QWidget, QLineEdit, QLineEdit, QCheckBox | None, bool]] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(6)

        self._rows_layout = QVBoxLayout()
        self._rows_layout.setContentsMargins(0, 0, 0, 0)
        self._rows_layout.setSpacing(6)
        outer.addLayout(self._rows_layout)

        self.add_row_btn = QPushButton(tr("modal.kv.add"), self)
        self.add_row_btn.setObjectName("ModalGhostBtn")
        self.add_row_btn.setAutoDefault(False)
        self.add_row_btn.setIcon(icons.vector_icon("plus", theme.TEXT_MUTED, 13))
        self.add_row_btn.clicked.connect(lambda: self.add_row())
        outer.addWidget(self.add_row_btn, 0, Qt.AlignmentFlag.AlignLeft)

    def clear(self) -> None:
        for row_w, _k, _v, _s, _p in list(self._rows):
            self._rows_layout.removeWidget(row_w)
            row_w.hide()
            row_w.deleteLater()
        self._rows.clear()

    def set_entries(
        self,
        *,
        plain: dict[str, str] | None = None,
        secret_keys: tuple[str, ...] | list[str] | set[str] | None = None,
    ) -> None:
        self.clear()
        for k, v in sorted((plain or {}).items()):
            self.add_row(key=k, value=v, is_secret=False, saved_secret=False)
        for sk in sorted(secret_keys or ()):
            self.add_row(key=sk, value="", is_secret=True, saved_secret=True)

    def add_row(
        self,
        *,
        key: str = "",
        value: str = "",
        is_secret: bool | None = None,
        saved_secret: bool = False,
    ) -> None:
        secret_flag = self._all_secret if is_secret is None else bool(is_secret)
        row_w = QWidget(self)
        row_l = QHBoxLayout(row_w)
        row_l.setContentsMargins(0, 0, 0, 0)
        row_l.setSpacing(6)

        key_edit = QLineEdit(key, row_w)
        key_edit.setObjectName("ModalInput")
        key_edit.setPlaceholderText(self._key_placeholder)
        key_edit.textChanged.connect(self.changed.emit)

        if secret_flag:
            val_edit: QLineEdit = PasswordLineEdit(
                tr("modal.kv.saved_secret_hint") if saved_secret else self._value_placeholder,
                row_w,
            )
            if value:
                val_edit.setText(value)
        else:
            val_edit = QLineEdit(value, row_w)
            val_edit.setObjectName("ModalInput")
            val_edit.setPlaceholderText(self._value_placeholder)
        val_edit.textChanged.connect(self.changed.emit)

        row_l.addWidget(key_edit, 2)
        row_l.addWidget(val_edit, 3)

        sec_chk: QCheckBox | None = None
        if self._allow_secret_toggle:
            sec_chk = QCheckBox(tr("modal.kv.secret"), row_w)
            sec_chk.setChecked(secret_flag)

            def _on_sec_toggled(checked: bool, ve: QLineEdit = val_edit, saved: bool = saved_secret) -> None:
                ve.setEchoMode(QLineEdit.EchoMode.Password if checked else QLineEdit.EchoMode.Normal)
                if saved and checked and not ve.text():
                    ve.setPlaceholderText(tr("modal.kv.saved_secret_hint"))
                elif not checked:
                    ve.setPlaceholderText(self._value_placeholder)
                self.changed.emit()

            sec_chk.toggled.connect(_on_sec_toggled)
            row_l.addWidget(sec_chk, 0)

        rm_btn = QPushButton("×", row_w)
        rm_btn.setObjectName("ModalGhostBtn")
        rm_btn.setAutoDefault(False)
        rm_btn.setFixedWidth(28)
        rm_btn.setToolTip(tr("modal.kv.remove"))
        rm_btn.clicked.connect(lambda _c=False, rw=row_w: self._remove_row(rw))
        row_l.addWidget(rm_btn, 0)

        self._rows.append((row_w, key_edit, val_edit, sec_chk, saved_secret))
        self._rows_layout.addWidget(row_w)
        self.changed.emit()

    def _remove_row(self, row_w: QWidget) -> None:
        self._rows = [item for item in self._rows if item[0] is not row_w]
        self._rows_layout.removeWidget(row_w)
        row_w.hide()
        row_w.deleteLater()
        self.changed.emit()

    def collect(
        self,
        existing_secret_refs: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        """Return `(plain_values, new_or_updated_secrets, preserved_secret_refs)`."""
        plain: dict[str, str] = {}
        new_secrets: dict[str, str] = {}
        preserved_refs: dict[str, str] = {}
        old_refs = dict(existing_secret_refs or {})

        for _rw, key_edit, val_edit, sec_chk, saved_secret in self._rows:
            k = key_edit.text().strip()
            if not k:
                continue
            v = val_edit.text()
            is_sec = self._all_secret or (sec_chk is not None and sec_chk.isChecked())
            if is_sec:
                if v.strip():
                    new_secrets[k] = v.strip()
                elif (saved_secret or k in old_refs) and k in old_refs:
                    preserved_refs[k] = old_refs[k]
            else:
                plain[k] = v.strip()
        return plain, new_secrets, preserved_refs


class ModalNotice(QFrame):
    """A visible outcome or warning, with a second cue independent of color."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 10, 14, 10)
        row.setSpacing(12)
        self.icon = QLabel(self)
        self.icon.setFixedSize(22, 22)
        row.addWidget(self.icon)
        text = QVBoxLayout()
        text.setSpacing(2)
        self.title_label = QLabel(self)
        self.title_label.setObjectName("ModalNoticeTitle")
        self.detail_label = QLabel(self)
        self.detail_label.setObjectName("ModalNoticeDetail")
        for label in (self.title_label, self.detail_label):
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            text.addWidget(label)
        row.addLayout(text, 1)
        self.count_label = QLabel(self)
        self.count_label.setObjectName("ModalNoticeCount")
        self.count_label.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.count_label)
        theme.manager().theme_changed.connect(self._refresh_icon)

    def set_content(self, title: str, detail: str, *, variant: str = "warn", count: str = "") -> None:
        self.setObjectName({"ok": "ModalNoticeOk", "warn": "ModalNoticeWarn"}.get(variant, "ModalNotice"))
        self.title_label.setText(title)
        self.detail_label.setText(detail)
        self.count_label.setText(count)
        self.count_label.setVisible(bool(count))
        self.setAccessibleName(" · ".join(filter(None, (title, count, detail))))
        self._refresh_icon()
        repolish(self)
        repolish(self.count_label)

    def _refresh_icon(self) -> None:
        icon, color = {
            "ModalNoticeOk": ("check_circle", theme.OK),
            "ModalNoticeWarn": ("warning", theme.WARN),
        }.get(self.objectName(), ("info", theme.TEXT_MUTED))
        self.icon.setPixmap(icons.vector_icon(icon, color, 22).pixmap(22, 22))


class ModalFooter(QWidget):
    """Consistent modal footer with divider, optional left button, Cancel, and Primary action."""

    def __init__(
        self,
        *,
        cancel_text: str | None = None,
        primary_text: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 4, 0, 0)
        outer.setSpacing(12)
        outer.addWidget(Divider(self))

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)

        self.left_slot = QHBoxLayout()
        self.left_slot.setContentsMargins(0, 0, 0, 0)
        self.left_slot.setSpacing(8)
        row.addLayout(self.left_slot)
        row.addStretch(1)

        self.cancel_btn = QPushButton(cancel_text or tr("common.cancel"), self)
        self.cancel_btn.setObjectName("ModalSecondary")
        # A focused Cancel must own Return, not forward it to the primary action.
        self.cancel_btn.setAutoDefault(True)
        self.cancel_btn.setMinimumHeight(34)

        self.primary_btn = QPushButton(primary_text, self)
        self.primary_btn.setObjectName("ModalPrimary")
        self.primary_btn.setDefault(True)
        self.primary_btn.setMinimumHeight(34)
        self.primary_btn.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

        row.addWidget(self.cancel_btn)
        row.addWidget(self.primary_btn)
        outer.addLayout(row)

    def prefer_cancel(self) -> None:
        """Sensitive actions require deliberate activation, never implicit Return."""
        self.primary_btn.setDefault(False)
        self.primary_btn.setAutoDefault(False)
        self.cancel_btn.setDefault(True)
        self.cancel_btn.setFocus()


class ModalHeaderBar(QWidget):
    """Compact entity header inside dialogs (icon tile + title + subtitle + status badge)."""

    def __init__(
        self,
        *,
        icon_name: str = "info",
        title: str = "",
        subtitle: str = "",
        badge_text: str = "",
        badge_variant: str = "neutral",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._icon_name = icon_name
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)

        self.icon_tile = QLabel(self)
        self.icon_tile.setObjectName("ModalIconTile")
        self.icon_tile.setFixedSize(40, 40)
        self.icon_tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        row.addWidget(self.icon_tile, 0, Qt.AlignmentFlag.AlignVCenter)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)
        self.title_label = QLabel(title, self)
        self.title_label.setObjectName("ModalTitle" if icon_name else "ModalWindowTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        self.subtitle_label = QLabel(subtitle, self)
        self.subtitle_label.setObjectName("ModalMutedNote")
        self.subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subtitle_label.setWordWrap(True)
        self.subtitle_label.setVisible(bool(subtitle))
        text_col.addWidget(self.title_label)
        self.subtitle_row = QHBoxLayout()
        self.subtitle_row.setSpacing(4)
        self.subtitle_row.addWidget(self.subtitle_label)
        text_col.addLayout(self.subtitle_row)
        row.addLayout(text_col, 1)

        self.badge = Badge(badge_text, variant=badge_variant)
        self.badge.setVisible(bool(badge_text))
        row.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignVCenter)
        self.apply_theme()

    def set_content(
        self,
        *,
        icon_name: str | None = None,
        title: str | None = None,
        subtitle: str | None = None,
        badge_text: str | None = None,
        badge_variant: str | None = None,
    ) -> None:
        if icon_name is not None:
            self._icon_name = icon_name
            self.apply_theme()
        if title is not None:
            self.title_label.setText(title)
        if subtitle is not None:
            self.subtitle_label.setText(subtitle)
            self.subtitle_label.setVisible(bool(subtitle))
        if badge_text is not None:
            self.badge.setText(badge_text)
            self.badge.setVisible(bool(badge_text))
        if badge_variant is not None:
            self.badge.set_variant(badge_variant)

    def apply_theme(self) -> None:
        self.icon_tile.setVisible(bool(self._icon_name))
        if self._icon_name:
            self.icon_tile.setPixmap(icons.vector_icon(self._icon_name, theme.TEXT_STRONG, 20).pixmap(20, 20))


class ProfileForm(QVBoxLayout):
    """Scrollable form sections between a stable profile heading and action row."""

    def __init__(self, dialog: SilentDialog, header: ModalHeaderBar) -> None:
        super().__init__(dialog)
        self.setContentsMargins(16, 14, 16, 14)
        self.addWidget(header)
        self.addWidget(Divider(dialog))
        self._body = QVBoxLayout()
        self._body.setSpacing(16)
        self._body.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.addWidget(dialog.scroll_body(self._body), 1)

    def section(self, title: str) -> QFormLayout:
        form = QFormLayout()
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        form.setSpacing(8)
        heading = QLabel(title)
        heading.setObjectName("ModalItemTitle")
        heading.setTextFormat(Qt.TextFormat.PlainText)
        form.addRow(heading)
        self._body.addLayout(form)
        return form

    def add_actions(self, buttons: QDialogButtonBox) -> None:
        self.addWidget(Divider())
        save = buttons.button(QDialogButtonBox.StandardButton.Ok)
        if save is not None:
            save.setObjectName("ModalPrimary")
            save.setText(tr("common.save"))
        self.addWidget(buttons)


class ParameterValueRow(QFrame):
    """Structured parameter/value row with smart wrapping and optional inline copy action."""

    copied = pyqtSignal(str)

    def __init__(
        self,
        label: str,
        value: str,
        *,
        copyable: bool = False,
        monospace: bool = False,
        multiline_card: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._value = value
        self._copy_reset_timer = QTimer(self)
        self._copy_reset_timer.setSingleShot(True)
        self._copy_reset_timer.timeout.connect(self._reset_copy_icon)

        self.value_label = self._make_value(label, value, monospace, multiline_card)
        if multiline_card:
            self.setObjectName("ModalInfoCard")
            outer = QVBoxLayout(self)
            outer.setContentsMargins(12, 9, 10, 9)
            outer.setSpacing(6)
            top = QHBoxLayout()
            top.setContentsMargins(0, 0, 0, 0)
            top.setSpacing(8)
            self.key_label = QLabel(label, self)
            self.key_label.setObjectName("ModalFieldLabel")
            self.key_label.setTextFormat(Qt.TextFormat.PlainText)
            top.addWidget(self.key_label, 1)
            self.copy_btn: QPushButton | None = None
            if copyable:
                self.copy_btn = self._make_copy_btn()
                top.addWidget(self.copy_btn, 0)
            outer.addLayout(top)
            outer.addWidget(self.value_label)
        else:
            self.setObjectName("ReferenceKV")
            self.setMinimumHeight(34)
            row = QHBoxLayout(self)
            row.setContentsMargins(2, 6, 2, 6)
            row.setSpacing(10)
            self.key_label = QLabel(label, self)
            self.key_label.setObjectName("Hint")
            self.key_label.setTextFormat(Qt.TextFormat.PlainText)
            self.key_label.setWordWrap(True)
            row.addWidget(self.key_label, 2)
            row.addWidget(self.value_label, 3)
            self.copy_btn = None
            if copyable:
                self.copy_btn = self._make_copy_btn()
                row.addWidget(self.copy_btn, 0, Qt.AlignmentFlag.AlignVCenter)

    def _make_value(self, label: str, value: str, monospace: bool, multiline: bool) -> QLabel | QPlainTextEdit:
        # A word-wrapping QLabel still reserves the entire width of an unbroken
        # identifier. Use a native wrapping, selectable text view in that case.
        if any(len(word) > 32 for word in value.split()):
            text = QPlainTextEdit(self)
            text.setPlainText(value)
            text.setReadOnly(True)
            text.setObjectName("ModalLongValue")
            text.setAccessibleName(label)
            text.setTabChangesFocus(True)
            text.setFixedHeight(max(88, self.fontMetrics().height() * 5 + 12))
            return text
        field = QLabel(value or "—", self)
        field.setObjectName("ModalMonoCode" if monospace else "ReferenceValue")
        field.setTextFormat(Qt.TextFormat.PlainText)
        field.setWordWrap(True)
        field.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if not multiline:
            field.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return field

    def _make_copy_btn(self) -> QPushButton:
        btn = QPushButton("", self)
        btn.setObjectName("IconBtn")
        btn.setAutoDefault(True)
        btn.setFixedSize(26, 26)
        btn.setIconSize(QSize(13, 13))
        btn.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 13))
        btn.setToolTip(tr("common.copy"))
        btn.setAccessibleName(tr("modal.copy_item", name=self.key_label.text()))
        btn.clicked.connect(self._copy_value)
        return btn

    def _copy_value(self) -> None:
        if not self._value:
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(self._value)
        if self.copy_btn is not None:
            self.copy_btn.setIcon(icons.vector_icon("check", theme.OK, 13))
            self._copy_reset_timer.start(1400)
        self.copied.emit(self._value)

    def _reset_copy_icon(self) -> None:
        if self.copy_btn is not None:
            self.copy_btn.setIcon(icons.vector_icon("copy", theme.TEXT_MUTED, 13))


class StructuredParameterList(QWidget):
    """Vertical list of ParameterValueRow items separating technical values cleanly."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._lay = QVBoxLayout(self)
        self._lay.setContentsMargins(0, 0, 0, 0)
        self._lay.setSpacing(4)
        self._rows: list[ParameterValueRow] = []

    def clear(self) -> None:
        for row in self._rows:
            self._lay.removeWidget(row)
            row.hide()
            row.deleteLater()
        self._rows.clear()

    def add_row(
        self,
        label: str,
        value: str,
        *,
        copyable: bool = False,
        monospace: bool = False,
        multiline_card: bool = False,
    ) -> ParameterValueRow:
        row = ParameterValueRow(
            label,
            value,
            copyable=copyable,
            monospace=monospace,
            multiline_card=multiline_card,
            parent=self,
        )
        self._rows.append(row)
        self._lay.addWidget(row)
        return row


class StructuredInfoDialog(SilentDialog):
    """Shared structured modal for entity details, diagnostics summaries, and confirmations."""

    def __init__(
        self,
        *,
        title: str,
        header_title: str = "",
        header_subtitle: str = "",
        icon_name: str = "info",
        badge_text: str = "",
        badge_variant: str = "neutral",
        rows: Sequence[tuple[str, str, bool]] = (),
        card_rows: Sequence[tuple[str, str, bool]] = (),
        callout_text: str = "",
        callout_variant: str = "warn",
        details_title: str = "",
        details_text: str = "",
        primary_text: str = "",
        cancel_text: str | None = None,
        show_cancel: bool = False,
        danger_primary: bool = False,
        copy_report_text: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        bounds = self.content_bounds()
        self.setMinimumWidth(min(460, bounds.width()))
        self.setMaximumWidth(min(640, bounds.width()))
        self.setMaximumHeight(bounds.height())
        self.resize(min(520, bounds.width()), min(620, bounds.height()))

        outer = QVBoxLayout(self)
        outer.setContentsMargins(18, 16, 18, 14)
        outer.setSpacing(12)

        self.header_bar = ModalHeaderBar(
            icon_name=icon_name,
            title=header_title or title,
            subtitle=header_subtitle,
            badge_text=badge_text,
            badge_variant=badge_variant,
            parent=self,
        )
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        body_w = QWidget(scroll)
        body = QVBoxLayout(body_w)
        body.setContentsMargins(0, 0, 4, 0)
        body.setSpacing(10)

        body.addWidget(self.header_bar)
        body.addWidget(Divider(body_w))
        self.param_list = StructuredParameterList(body_w)
        for label, value, copyable in rows:
            self.param_list.add_row(
                label,
                value,
                copyable=copyable,
                monospace=copyable and len(value) > 12 and " " not in value,
            )
        if rows:
            body.addWidget(self.param_list)

        self.card_list = StructuredParameterList(body_w)
        for label, value, copyable in card_rows:
            self.card_list.add_row(
                label,
                value,
                copyable=copyable,
                monospace=True,
                multiline_card=True,
            )
        if card_rows:
            body.addWidget(self.card_list)

        self.callout_label: QLabel | None = None
        if callout_text:
            lbl = QLabel(callout_text, body_w)
            lbl.setObjectName("ModalBannerErr" if callout_variant == "err" else "ModalBannerWarn")
            lbl.setTextFormat(Qt.TextFormat.PlainText)
            lbl.setWordWrap(True)
            body.addWidget(lbl)
            self.callout_label = lbl

        self.details_section: CollapsibleSection | None = None
        self.details_edit: QPlainTextEdit | None = None
        if details_text:
            sec = CollapsibleSection(details_title or tr("modal.details.toggle"), resize_dialog=False, parent=body_w)
            edit = QPlainTextEdit(details_text, sec)
            edit.setObjectName("ConsoleLog")
            edit.setReadOnly(True)
            edit.setMaximumHeight(160)
            sec.content_layout.addWidget(edit)
            body.addWidget(sec)
            self.details_section = sec
            self.details_edit = edit

        body.addStretch(1)
        scroll.setWidget(body_w)
        outer.addWidget(scroll, 1)

        self.footer = ModalFooter(
            cancel_text=cancel_text or tr("common.cancel"),
            primary_text=primary_text or tr("modal.ok"),
            parent=self,
        )
        if copy_report_text:
            copy_btn = QPushButton(tr("modal.copy_report"), self.footer)
            copy_btn.setObjectName("ModalSecondary")
            copy_btn.setAutoDefault(True)
            copy_btn.setMinimumHeight(34)

            def _copy_report() -> None:
                cb = QGuiApplication.clipboard()
                if cb is not None:
                    cb.setText(copy_report_text)

            copy_btn.clicked.connect(_copy_report)
            self.footer.left_slot.addWidget(copy_btn)
        self.footer.cancel_btn.setVisible(show_cancel)
        if danger_primary:
            self.footer.primary_btn.setObjectName("Danger")
            if show_cancel:
                self.footer.prefer_cancel()
            else:
                self.footer.primary_btn.setDefault(False)
                self.footer.primary_btn.setAutoDefault(False)
        self.footer.cancel_btn.clicked.connect(self.reject)
        self.footer.primary_btn.clicked.connect(self.accept)
        outer.addWidget(self.footer)
        theme.apply_to_widget(self)
