"""The Windows shell, Qt windows and tray share a legible, rescalable mark."""
from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PyQt6.QtCore import QSize
from PyQt6.QtGui import QColor, QImage, QPixmap
from PyQt6.QtWidgets import QApplication

from app.ui import icons, tokens


class AppIconTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        resources = patch.object(icons, "resource_dir", return_value=self.root)
        resources.start()
        self.addCleanup(resources.stop)
        for cached in (icons._custom_base, icons.app_icon, icons.status_icon):
            cached.cache_clear()
            self.addCleanup(cached.cache_clear)

    def test_shell_frames_match_qt_and_have_two_separate_layers(self) -> None:
        file = self.root / "MCPApp.ico"
        icons.write_ico(file)
        data = file.read_bytes()
        sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
        self.assertEqual(struct.unpack_from("<HHH", data), (0, 1, len(sizes)))
        for i, size in enumerate(sizes):
            with self.subTest(size=size):
                w, h, _, _, planes, depth, length, pos = struct.unpack_from("<BBBBHHII", data, 6 + 16 * i)
                self.assertEqual((w or 256, h or 256, planes, depth), (size, size, 1, 32))
                frame = QImage.fromData(data[pos:pos + length], "PNG")
                qt = icons.app_icon().pixmap(QSize(size, size), 1.0).toImage()
                self.assertEqual(frame.size(), qt.size())
                self.assertEqual(frame.convertToFormat(qt.format()), qt)
                self.assertLess(frame.pixelColor(0, 0).alpha(), 8)
                center = [frame.pixelColor(size // 2, y).alpha() >= 128 for y in range(size)]
                # Two faces around the island cutout, then the lower chevron.
                self.assertEqual(sum(on and not prev for on, prev in zip(center, [False] + center[:-1], strict=True)), 3)

    def test_small_mark_contrasts_against_both_taskbars(self) -> None:
        for size in (16, 20, 24, 32):
            image = icons.app_icon().pixmap(QSize(size, size), 1.0).toImage()
            colors = [image.pixelColor(x, y) for x in range(size) for y in range(size)]
            solid = [c.name() for c in colors if c.alpha() == 255]
            self.assertGreater(len(solid), size * size // 6)
            for bg in ("#14161A", "#F3F4F8"):
                with self.subTest(size=size, bg=bg):
                    self.assertGreaterEqual(min(tokens.contrast_ratio(c, bg) for c in solid), 3)

    def test_tray_preserves_badge_and_slot(self) -> None:
        for palette in (tokens.DARK_TOKENS, tokens.LIGHT_TOKENS):
            for size in (16, 20, 24, 32):
                with self.subTest(size=size, theme=palette.name):
                    image = icons.status_icon(palette.ok, palette.bg).pixmap(QSize(size, size), 1.0).toImage()
                    dot = int(size * 0.78)
                    self.assertEqual(image.pixelColor(dot, dot), QColor(palette.ok))
                    self.assertLess(image.pixelColor(int(size * 0.41), int(size * 0.25)).alpha(), 128)
                    self.assertGreater(image.pixelColor(int(size * 0.41), int(size * 0.65)).alpha(), 128)

    def test_custom_resource_is_not_replaced_by_default_mark(self) -> None:
        custom = self.root / "assets" / "icon.ico"
        custom.parent.mkdir()
        pixmap = QPixmap(32, 32)
        pixmap.fill(QColor("#AB2735"))
        self.assertTrue(pixmap.save(str(custom), "ICO"))
        for icon in (icons.app_icon(), icons.status_icon("#12AB34")):
            self.assertEqual(icon.pixmap(QSize(16, 16), 1.0).toImage().pixelColor(1, 1), QColor("#AB2735"))
