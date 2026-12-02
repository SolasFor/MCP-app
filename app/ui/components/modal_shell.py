"""Shared minimalist modal primitives matching the Stage A2.3 visual references."""
from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QDragEnterEvent, QDragLeaveEvent, QDropEvent
from PyQt6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from app.ui import icons, theme
from app.ui.components.cards import Divider
from app.ui.i18n import tr
from app.ui.widgets import repolish


def make_field_label(text: str, parent: QWidget | None = None) -> QLabel:
    """Create a compact muted field label placed cleanly above modal inputs."""
    lbl = QLabel(text, parent)
    lbl.setObjectName("ModalFieldLabel")
    lbl.setWordWrap(True)
    return lbl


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


class CollapsibleSection(QWidget):
    """Expandable disclosure section (`> Дополнительные параметры`) without card bloat."""

    toggled = pyqtSignal(bool)

    def __init__(self, title: str, *, expanded: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._expanded = bool(expanded)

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
        top = self.window()
        if top is not None:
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
        self.cancel_btn.setAutoDefault(False)
        self.cancel_btn.setMinimumHeight(34)

        self.primary_btn = QPushButton(primary_text, self)
        self.primary_btn.setObjectName("ModalPrimary")
        self.primary_btn.setDefault(True)
        self.primary_btn.setMinimumHeight(34)
        self.primary_btn.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

        row.addWidget(self.cancel_btn)
        row.addWidget(self.primary_btn)
        outer.addLayout(row)
