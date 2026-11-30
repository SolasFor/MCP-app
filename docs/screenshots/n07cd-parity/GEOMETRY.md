# Reference geometry evidence (native Qt, 1366 × 768, dark RU)

Measured from the original PNG and isolated native Qt screenshot, at fixed x-coordinates 212 (first list row) and 680 (inspector surface). Surface bounds are inclusive pixel coordinates. These measurements do not constitute a full pixel-diff or visual approval.

| Page | First row reference / Qt | Inspector reference / Qt |
|---|---|---|
| 03-clients | 272 / 272 | 143–635 / 143–635 |
| 04-devices | 272 / 272 | 143–635 / 143–635 |
| 05-workspaces | 272 / 273 | 143–699 / 143–699 |
| 06-gateway | 272 / 272 | 143–630 / 143–630 |
| 07-extensions | 272 / 273 | 143–635 / 143–635 |
| 08-tasks | 272 / 272 | 143–721 / 143–716 |

Local regression: 330 unit passed, 1 skipped; 152 integration passed, 1 skipped; Ruff and configured mypy passed; 44 native captures. No production service started by capture fixture.

Remaining: real runtime values and additional existing capabilities differ from demo data; N08/N09/N10/N11 features are not simulated. Full visual and live Windows DPI acceptance remain open.
