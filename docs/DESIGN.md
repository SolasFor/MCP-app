# MCP App — Design System & UI Guidelines

## 1. Визуальная концепция (Visual Direction)
- **Стиль:** Minimalist Desktop UI в сдержанной эстетике **Linear**, **Raycast** и **Docker Desktop** на нативной рамке окна **Windows 10/11**.
- **Приоритет (Operate Mode):** приложение является профессиональной системной утилитой управления MCP-сервером, туннелями, OAuth-правами, шлюзом, задачами и журналами. Интерфейс должен быть компактным, плотным ровно настолько, чтобы максимум полезной информации помещалось без лишней прокрутки, и понятным за три секунды.
- **Базовое правило:** меньше контейнеров, больше типографической и пространственной иерархии. Секции разделяются отступами и тонкими линиями (`1px`), а не вложенными карточками.

---

## 2. Цветовые токены (Dark / Light)

Все пары текста и поверхностей соответствуют **WCAG AA (≥ 4.5:1)**; значения заданы в [`app/ui/tokens.py`](../app/ui/tokens.py) и синхронизируются через [`app/ui/theme.py`](../app/ui/theme.py).

### Тёмная тема (основной референс)

| Токен | Hex | Назначение |
|---|---|---|
| `BG` | `#151617` | Основной фон рабочей области и верхней полосы |
| `SIDEBAR` | `#1B1C1E` | Боковая панель навигации |
| `SURFACE` | `#202124` | Карточки и таблицы |
| `ELEVATED` | `#252629` | Всплывающие меню, command palette, tooltips |
| `CONTROL` | `#2C2E31` | Вторичные кнопки |
| `CONTROL_HOVER` | `#35373A` | Hover вторичных кнопок |
| `CONTROL_PRESSED` | `#3D4044` | Pressed-состояние контролов |
| `ACTIVE` | `#303236` | Активный пункт навигации / выбранная строка |
| `INPUT` | `#1D1F21` | Поля ввода, copy-bar, область логов |
| `HAIRLINE` | `#2B2D30` | Тонкие разделители (`1px`) и границы карточек |
| `BORDER` | `#35373B` | Границы полей ввода и кнопок |
| `BORDER_STRONG` | `#484B50` | Усиленные границы при hover и для popups |
| `TEXT_STRONG` | `#F0F0F2` | Заголовки, активный пункт, моноширинные значения |
| `TEXT` | `#EDEEF0` | Основной текст и пункты списков |
| `TEXT_MUTED` | `#A1A4AB` | Вторичный текст, подписи, неактивные пункты меню |
| `TEXT_FAINT` | `#8D9199` | Вспомогательный текст, временные метки (≥ 4.65:1 на `#252629`) |
| `SUCCESS` / `OK` | `#69B78B` | Индикатор работы сервера, подключения и готовности |
| `ACCENT_STRONG` | `#2F7A4D` | Заливка основной кнопки запуска/остановки сервера (`#FFFFFF` текст, ≥ 5.2:1) |
| `ACCENT_HOVER` | `#286B43` | Hover основной кнопки |
| `ACCENT_PRESSED` | `#225C39` | Pressed основной кнопки |
| `BTN_EMPHASIS` | `#35383D` | Нейтральный акцент для кнопок сохранения/подтверждения (не зелёный и не фиолетовый) |
| `WARNING` / `WARN` | `#D9A65C` | Предупреждения и переходные состояния |
| `ERROR` / `ERR` | `#E57373` | Ошибки и опасные действия |

### Светлая тема

| Токен | Hex | Назначение |
|---|---|---|
| `BG` | `#F7F8F9` | Фон рабочей области |
| `SIDEBAR` | `#EFEFF2` | Боковая панель |
| `SURFACE` / `ELEVATED` | `#FFFFFF` | Карточки, таблицы и popups |
| `CONTROL` | `#ECEEF0` | Вторичные кнопки |
| `ACTIVE` | `#E3E6EA` | Активный пункт навигации / выбранная строка |
| `INPUT` | `#FFFFFF` | Поля ввода |
| `HAIRLINE` / `BORDER` | `#E2E4E8` / `#D1D5DC` | Разделители и границы |
| `TEXT_STRONG` / `TEXT` | `#141517` / `#232529` | Основной текст |
| `TEXT_MUTED` / `TEXT_FAINT` | `#555961` / `#636871` | Вторичный текст (≥ 5.2:1 на `#FFFFFF`) |
| `OK` / `ACCENT_STRONG` | `#1F6E43` / `#267349` | Рабочие состояния и кнопка сервера |
| `WARN` / `ERR` | `#9A6516` / `#C43E3E` | Предупреждения и ошибки |

> **Правило акцента:** зелёный (`ACCENT_STRONG`) используется только для основного управления сервером («Запустить» / «Остановить»), индикаторов рабочего состояния и включённых переключателей. Вторичные и диалоговые действия «Сохранить» / «Добавить» используют нейтральный `BTN_EMPHASIS`.

---

## 3. Типографика

- **Основной шрифт:** `"Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif`
- **Моноширинный шрифт:** `"Cascadia Mono", "JetBrains Mono", "Consolas", monospace`

| Роль | ObjectName / Класс | Размер | Начертание |
|---|---|---|---|
| Заголовок страницы | `PageTitle` | `22 px` | Bold (`700`) |
| Заголовок секции | `SectionTitle` | `14 px` | SemiBold (`600`) |
| Основной текст / навигация | default `QWidget`, `Nav` | `13 px` | Regular / Medium (`500`) |
| Вторичный текст / поля / таблицы | `FieldLabel`, `QLineEdit`, `QComboBox` | `12 px` | Regular / SemiBold (`600` labels) |
| Кнопки | `QPushButton` | `12–13 px` | SemiBold (`600`) |
| Подписи / подсказки / статус | `Hint`, `ServiceState` | `11–12 px` | Regular / Medium |
| Журналы / URL / код | `Log`, `Mono`, `CopyFieldInput` | `12–13 px` | Monospace |

---

## 4. Геометрия и шкала отступов

- **Шкала отступов:** `4`, `6`, `8`, `12`, `16`, `20`, `24 px`.
- **Размер окна:** по умолчанию `960 × 640`, минимальный `800 × 540`.
- **Боковая панель:** `184 px` (свёрнутая `52 px`), высота пункта `32 px`, иконки `16 px` (`1.5 px` stroke, `RoundCap` / `RoundJoin`).
- **Контролы:** высота кнопок и полей ввода `30–32 px`, высота строки настроек `36–40 px`, высота строки таблицы `34 px`.
- **Скругления:** карточки и таблицы `8 px`, кнопки и поля ввода `6 px`, copy-bar `7 px`.
- **Границы:** `1 px` сплошная линия `$HAIRLINE` / `$BORDER`; focus ring — `1 px solid $TEXT_MUTED` / `$BORDER_STRONG` (зелёный зарезервирован для рабочего состояния сервера).
- **Отступы контента страницы:** `20 px` по бокам и снизу, `12 px` сверху, `16 px` между секциями, `12–16 px` внутри карточек.

---

## 5. Правила компоновки и поведения

1. **Без лишних карточек:** на страницах использовать плоские секции с `SectionHeader` и разделителями `Divider` (`1px`); карточки применять только для смыслового блока hero-статуса и единичных таблиц/полей. Запрещены карточки внутри карточек.
2. **Home / N08:** preserve server hero/start-stop, address/copy/diagnostics actions, error banner, all four native metric tiles, 36 x 5-second activity buckets, errors/latency and six subsystem rows. Honest unavailable/stale/starting/stopped states; see N08 below.
3. **Адаптивные панели инструментов:** при ≥ 3 кнопках использовать `FlowLayout`, чтобы при ширине `800 px` ни одна кнопка не сжималась и не обрезалась.
4. **Длинные данные:** длинные URL, домены и Windows-пути не расширяют окно (`QSizePolicy.Ignored` по горизонтали, eliding или перенос, tooltip для несекретных значений). Копирование всегда помещает в буфер полное несекретное значение. Секреты (токены, пароли, ключи) маскируются и никогда не раскрываются в tooltip/логах.
5. **Интерактивные состояния:** проработаны `default`, `hover`, `pressed`, `active/checked`, `focus`, `disabled`, `loading`, `success`, `warning`, `error`, `empty`. Отключённые зависимые переключатели (Computer Use) визуально серые, но сохраняют внутреннее выбранное состояние.
6. **Диалоги:** все диалоги наследуются от `SilentDialog` (без системного звука Windows), поддерживают `Enter`/`Esc`, видимый фокус, единую высоту элементов и одно основное действие.

---

## 6. Анимации и движение (Animation Vocabulary & Restraint)

Применены правила `remove-animations`, `apple-design` и `animation-vocabulary`:
- **Полностью удалены из основного окна:** курсорное свечение (`SpotlightFrame`), бесконечный блик текста (`ShinyLabel`), искры клика (`SparkButton`), анимация сворачивания высоты (`reveal`), бесконечная пульсация индикатора статуса (`StatusDot`), анимации смены страниц, вкладок и командной палитры (`Ctrl+K`).
- **Разрешённые переходы (`QVariantAnimation`, `QEasingCurve.Type.OutCubic`, защищено `test_remove_animations_static_guard`):**
  1. Плавное скольжение ползунка `ToggleSwitch` (`150 ms`, прерываемая при повторном клике).
  2. Согласованная motion-система исключительно для `DynamicIslandWindow` (`app/ui/dynamic_island.py`, `180–320 ms`, управляемая `Settings -> Dynamic Island -> Плавные анимации размеров`): морфинг ширины и высоты из верхней центральной точки крепления (`240 ms`), плавный переход цвета свечения (`220 ms`) и мягкая пульсация активного индикатора только во время выполнения задач (в состоянии `idle` все таймеры и анимации острова остановлены).
- **Учёт настроек ОС:** если в Windows отключена анимация (`SPI_GETCLIENTAREAANIMATION == 0`), отключена настройка анимаций острова или используется headless/offscreen-режим, переключение происходит мгновенно (`0 ms`).

---

## 7. Запрещённые паттерны

- Карточка для каждого отдельного параметра или переключателя.
- Вложенные карточки («карточка в карточке»).
- Надзаголовки (kickers/eyebrows вроде `ОСНОВНОЕ` в верхнем регистре).
- В основном окне `MainWindow` и диалогах: фиолетовые, неоновые акценты, градиенты, свечения, glassmorphism, декоративные иллюстрации, эмодзи вместо векторных иконок. *(Исключение: изолированные токены `ISLAND_PALETTE` плавающей чёлки `DynamicIslandWindow` и её мини-превью `IslandLivePreviewWidget`, описанные в разделе `v1.4.0` ниже.)*
- Шрифты с засечками (Georgia и др.).
- Дублирование заголовка страницы в верхней полосе.
- Возврат удалённых элементов (Loopback-провайдер, бейджи «Не найден», «Доступ и AI-клиенты» на Главной, «Остановить Computer Use», «Разрешённые команды и хосты», «Экспортировать диагностику», toast о смене темы/сворачивании в трей).

## Cross-page acceptance and current navigation
- Preserve native PyQt6, keyboard navigation, visible focus, no clipping at DPI 100–200%, RU/EN, Dark/Light/System and 800×540 minimum. Use existing Qt controls, not a new UI stack.
- Workspaces: project selection, files/Git, processes, commands/tasks and logs; preserve access to all existing server profiles. Workspace/SSH wizards: short steps, preview, cancel without side effects, clear errors, rights and host fingerprint; mask sensitive fields.
- Updates: version/changelog/progress, explicit verification/blocked state, download/restart/rollback; color is never the only signal. No background polling/download.
- Current 11-page reference set: [gallery](design-reference/index.html) and [specification](design-reference/README.md); later owner-approved refinements below take priority. Do not restore retired Automation navigation (legacy identifier redirects to Settings). N08–N11 are not authorized by these reference designs.

## N07C/D implementation
Native Qt capture evidence: [screenshots/n07cd](screenshots/n07cd/README.md). Settings uses seven categories with compact selector; connection state/recovery and provider/history groups; home component status (quick access removed at owner request); selected redacted log line; compact management tables with selected-item summaries and full-column toggle. Reference layout adapted to existing capabilities; N08-N11 future features not simulated in runtime. No backend or dependency changes.

### N07C/D reference fidelity correction
Original `docs/design-reference` is immutable. The 19 SVG paths are verified against `reference.js`. Native Qt uses reference header, navigation, split, inspector, rows and switch geometry; actual capabilities remain authoritative. Home quick navigation is removed at the owner request. Normal-log export is limited to redacted displayed text and blocks protected storage destinations; retired diagnostics export is not restored. Gateway tool switches visualize existing global policy, without introducing new grants or N09 features. Pixel-identical visual acceptance is still open.

### Inspector and journal follow-up
Management tabs use full readable short labels, no scroll arrows; complete labels remain accessible as tooltips. Overview actions are pinned below the scrollable content. Extension tools and permissions use existing manifest/stored grants; UI/status and logs remain available. Terminal journal is the default at the owner-requested compact layout; event table is an alternative with the same data and separate audit. Provider rows are clickable exclusive choices with the original confirmation handler; not independent toggles. The original reference files are unchanged.

### Owner refinement: terminal-only journal and confirmations
Supersedes the earlier alternate-table journal: terminal only, no duplicate inspector. Audit remains a separate read-only view. The duplicate Home URL panel is hidden; Connections remains authoritative. Compact sidebar toggle uses the same footprint as navigation items. Extension summary is compact; full trust and sandbox notes remain in Permissions. Shared confirmation dialogs use existing theme tokens and a safe default; irreversible operations and security boundary changes retain explicit consent. Non-actionable information uses toasts when possible.

### Owner refinement: settings and access
Use existing green application emblem in all app branding. Sidebar compact preference changes via sidebar only. Windows launch and service startup are independent. Computer Use indicator reports actual state with distinct active/blocked warnings. Client rights inspector separates overview/tools/grants and editor keeps save/cancel visible. Antigravity setup copies a current URL-only JSON example; no credential export or automatic external config mutation.

### Owner refinement: chrome and journal
Keep the layered blue-violet app icon with its island cutout and the app name in the native window title only; internal toolbar and sidebar do not repeat the identity. Home start/stop uses text only. Security omits redundant status/profile badges while retaining corruption and full-access warnings. Gateway client import supports Antigravity configuration discovery; AI Clients remains an OAuth-client manager. The live terminal is session-only and chronologically ordered; search/source/severity are the only filters, clear affects the display only, and historical files/audit remain separate. Common modal shells use compact spacing and existing policy-safe confirmation semantics.

Updater v1.2.2: distinguish informational GitHub release metadata from installation authority. In-app updates require owner-pinned Ed25519 schema-v2 manifest verification, expiry/key validity/revocation, SHA-256/size, anti-downgrade and signed exact-source rollback. Check/download are explicit user actions only; missing or invalid trust falls back to the official Releases page. Authenticode/SmartScreen is separate from updater trust.




## Current shell UI clarification (2026-12-01)
- The sidebar expand/collapse control (`SidebarCollapse`) sits at the far left of `TopBar` directly above the `Sidebar` navigation icon column, without any duplicate button in `Sidebar` and without any hidden brand logo/wordmark container or empty top header strip inside `Sidebar`.
- `SidebarCollapse` keeps stable compact `35×28` geometry matching `TopBar` controls and aligns its `17 px` icon center horizontally with `Sidebar` navigation icons in both expanded (`184 px`, `TopBar` left margin `9 px`) and collapsed (`52 px`, `TopBar` left margin `8 px`) modes; only navigation state, `TopBar` left margin, and accessible tooltip/name (`sidebar.collapse` / `sidebar.expand`, `Ctrl+B`) change.
- The rest of `TopBar` retains only the desktop indicator, command palette search button, and theme selector (`Light`/`Dark`/`System`).
- The toolbar Filter button opens a dropdown. Its page-specific contents may include filter selectors and secondary actions passed to `management_toolbar`. Do not remove these actions without checking their purpose, callback and alternative access path.


## Stage A toolbar decisions (2026-12-01)
- AI Clients, Devices, Extensions, MCP Gateway and Workspaces do not show the generic Filter dropdown. Their useful page actions remain available through the intended primary/header or list-row context-menu paths.
- Devices: remove the standalone `Import ~/.ssh/config` action and the SSH-config source from the Add Device wizard. Manual/CIDR/Tailscale onboarding and the Devices `All/Local/Remote` scope tabs remain. Backend SSH-config parsing helpers remain separate from the UI and retain their security/unit coverage.
- Extensions: remove the top-level `Install from Catalog` button. Catalog installation remains available from each catalog row context menu; ZIP installation remains a primary header action.
- MCP Gateway: remove the page-specific `All/Connected/Disconnected` strip and its predicate callback as well as the Filter dropdown. Search, Refresh and the separate list menu (Add, Import, SolidWorks, Manual, Export) remain.
- Tasks retains its actual status filter; do not remove shared filtering infrastructure needed by Tasks or other pages.

## Stage B updates and toolbar decisions (2026-12-01)
- Settings / Updates: one main action Check for Update -> Update, concise current/new version and status; Cancel and progress are visible only during explicit downloading. One optional, default-off startup check (at most once in 24 hours) can announce a verified newer version. No periodic checks, background package downloads, automatic installation or changelog panel. On explicit check, if trust is unavailable, Update opens the official releases page for manual installation.
- Security / Clients: remove the generic Filter menu that contains actions rather than predicates; row context menu retains temporary grant, permissions, reset and revoke. Keep explicit navigation and permissions. Preserve actual task, audit, tool and log filters.
- Devices: supersede the Stage A scope-strip decision; All and Remote were identical, Local only displayed an informational empty state. Remove the strip and keep functional search.

## Stage A2 Extension Permissions Dialog (2026-12-02)
- `ExtensionPermissionsDialog(SilentDialog)` (`app/ui/pages/extensions_page.py`, tokens/QSS in `app/ui/theme.py`) replaces comma-separated client/tool text fields with a native PyQt6 layout:
  1. **Access mode**: `#ExtModeRadio` (`allowlist` default vs `full`) with inline muted descriptions and a compact amber `#ExtWarnBanner` shown only when `full` is selected (without sound). Legacy `policy_version=1` extensions with unrestricted empty `allowed_clients` show `#ExtInfoBanner` explaining migration to explicit v2 on Save.
  2. **Allowed clients**: rounded `#ExtSearchInput` live filter (preserves hidden checked clients), `#ExtPillBtn` Select all / Clear selection, `#ExtCounter` (`Selected: N`), and bounded `#ExtListBox` scroll list using circular `#ExtCheckItem` indicators (explicitly overriding global `QCheckBox` toggle switches) populated from read-only `OAuthStore` (fail-closed `#ExtErrorBanner` + disabled Save if DB load fails).
  3. **Allowed tools**: visible in `allowlist` mode, hidden while preserving selection in `full` mode, showing declared manifest tools with `#ExtToolTag` (`Read-only`) / `#ExtToolTagMutating` (`Mutating`) badges.
  4. **Extension capabilities (manifest)**: separate compact grid of `#ExtCheckItem` controls for `granted_permissions`.
  5. **Footer**: `#Ghost` Cancel and neutral high-emphasis `#Accent` (`BTN_EMPHASIS`) Save button. Supports RU/EN, Dark/Light/System, keyboard focus rings, Enter/Esc, and 100–200% DPI.

## Stage A2.3 Unified Modal Primitives & Theme Latency Fix (2026-12-02)
- **Shared Modal Foundation (`app/ui/components/modal_shell.py`, `app/ui/theme.py`, `app/ui/icons.py`)**:
  - Added reusable compact native PyQt6 modal components (`ModalSegmentBar`, `CollapsibleSection`, `PasswordLineEdit`, `PathBrowseRow`, `ZipDropZone`, `StructuredKeyValueEditor`, `ModalFooter`, `make_field_label`) styled cleanly in both Dark and Light themes without nested cards, colored button bloat, or `PointingHandCursor` overrides.
  - Applied uniformly across `InstallZipDialog` (extensions), `ServerProfileDialog` (workspace servers), `GatewayServerDialog`, `GatewayImportPreviewDialog`, and `AddMcpServerWizard` (`Вручную` / `Из AI-клиентов` / `Импорт JSON` + Review step).
- **Theme Switch Optimization (`< 200 ms`)**:
  - Split `_build_qss()` into minified `shell_stylesheet` (MainWindow chrome) and `page_stylesheet` (stack content) plus `stylesheet()` (dialogs), pre-warmed cached QSS per theme/DPI in `MainWindow`, guarded `NavButton.refresh_theme()` against redundant repolishing, cached per-page `apply_theme` hooks, and moved `ToastContainer` theming lazily to `show_toast()`.

## Updater and release policy
See [auto-update.md](auto-update.md), [offline-release.md](offline-release.md) and [ROADMAP.md](../ROADMAP.md). Historical design and previous stage planning: [archive](archive/DESIGN-through-v1.2.2.md).


### Stage A2.4 - adaptive session terminal
The live terminal takes all available vertical and horizontal layout space; no fixed 280/420 px cap. Long lines wrap to the viewport. Appending records and re-rendering keep a reader's scroll position unless already following the tail. Strip the duplicate legacy backend timestamp/level in the UI only. Routine 401 without credentials: first occurrence per method/path/peer, one warning for a batch of at least 30 repeated rejections, then silence until a 30-minute quiet interval or session clear. Display memory is bounded (128 keys). Healthy Cloudflare DNS timeout: first occurrence per health episode; no periodic summaries. Unhealthy DNS warnings, invalid Bearer, TLS and origin failures remain visible. Backend aggregation, redacted retained logs and security audit remain unchanged.

## Stage N08 — Home Telemetry & Activity Chart (2026-12-05)
- **Single-focus Home preservation:** `HomePage` keeps `hero_card` as the sole `Card` (`len(findChildren(Card)) == 1`), hidden legacy `url_panel`, zero `quick_links` («Быстрый переход»), and no separate Monitoring tab.
- **System metrics grid & `MetricLoadBar`:** Four flat borderless metric tiles (`CPU`, `RAM`, `Uptime`, `Запросы`/`Requests`) switch cleanly between 4 columns (`≥ 760 + max(0, font_size_delta) * 14`) and 2×2 grid (`800×540` compact). `CPU` and `RAM` tiles include a 4 px native `QPainter` `MetricLoadBar` colored by threshold (`OK` `< 70%`, `WARN` `70–89%`, `ERR` `≥ 90%`, faint track when `None`).
- **Native `QPainter` `ActivityChartWidget`:** Renders 36×5-second request buckets over the last 3 minutes with smooth line + translucent `$OK` fill, `$ERR` error point markers, subtle 2-step gridlines, and monospace X-axis timestamps without WebEngine, matplotlib, or pyqtgraph. When inactive or empty, displays centered muted state text (`stopped`, `starting`, `stale`, or zero-request idle).
- **Honest states & subsystem rows:** Six `StatusRow` items (`MCP-сервер`, `Tunnel`, `MCP Gateway`, `AI-клиенты`, `OAuth`, `Задачи`) use right-aligned muted `subtitle` labels for secondary counts (`tools · servers`, `approved · reg. · last_activity`, `done · failed`) and strictly clear volatile numbers, bars, and green dots to `—` / `theme.WARN` / `theme.IDLE` on `stopped` and `stale` states.
- **Native Qt captures (`docs/screenshots/n08/`):** Verified visually in `1366×768` Dark RU, `1366×768` Light EN, `960×640` Stopped Dark RU, and `800×540` Compact Dark RU.

## Stage N09 — MCP Gateway Permissions, Conflict Review & Protocol Inspector (2026-12-06)
- **Minimalist continuity:** Preserves the single `GatewayPage` split layout (`DataTable` + `SelectionSummary` + `ManagementTabs`: `Tools` / `Overview` / `Diagnostics`), RU/EN + `LANG_SYSTEM`, Dark/Light/System tokens, and existing row `⋯` / header `Add Server` / toolbar `Refresh & Test` actions without adding duplicate tabs or filter bloat.
- **Per-client & server access UX:**
  - `GatewayClientAccessDialog(SilentDialog)` uses `ModalSegmentBar` (`All approved clients` / `Selected clients only`), client search/select-all/clear pills, readable OAuth client display names, and an amber fail-closed warning banner when selected-only has an empty checklist (`Denied to all`).
  - Inline scope toolbar above Gateway tool switches provides an `Область прав:` / `Scope:` selector (`Global (all clients)` + registered clients), `Доступ клиентов…` / `Client access…`, and `Сбросить правила клиента` / `Reset client rules`, marking globally disabled tools cleanly (`Отключён глобально` / disabled switch) and summarizing per-client overrides on global view.
- **Onboarding & conflict clarity:** `AddMcpServerWizard` Review step surfaces static precheck warnings, 4-state duplicate badges, `Assign unique ID` / `Skip` conflict buttons, STDIO working directory (`PathBrowseRow`), and an unchecked-by-default `rev_approve_stdio_chk` separating config import from local command execution approval; `GatewayPage._toggle_server` confirms explicit owner approval before enabling an unapproved server.
- **Non-blocking & honest status:** Async `_GatewayRefreshWorker` keeps GUI responsive with `Checking…` tone and clean shutdown cancellation; `Overview` reference fields and `Diagnostics` show `protocolVersion`, `capabilities` (including honest `No tools` degraded badge when `tools` capability is missing), and fail-closed corrupt-config banners.
- **Native Qt captures (`docs/screenshots/n09/`):** Verified visually across Dark RU overview, per-client scope view, `GatewayClientAccessDialog`, Wizard conflict review, Light EN overview, and compact `840×619` Dark RU.

## E01–E04 Minimalist Desktop Design & SDK 1.4 Native Extension UI (2026-12-07)

- **Unified design system (`app/ui/tokens.py`, `app/ui/theme.py`, `app/ui/components/management_layout.py`, `app/ui/components/context_menu.py`):**
  - Standardized subtle flat panels (`[flatPanel="true"]`), calm callout styles (`ReferenceCallout`, `ReferenceCompactCallout`), monospace font inheritance (`$FONT_MONO`), unified `6 px` pill button radii, responsive `AppContextMenu` font scaling (`max(11, ui_font_size - 1)`), and non-empty contextual empty-state hints inside inspector panels (`SelectionSummary.empty_hint`).
- **11-page progressive disclosure (`E02`):**
  - `HomePage` preserves `hero_card` as the sole `Card`, all four KPI tiles inside `#HomeKpiRow`, native `QPainter` `ActivityChartWidget` (36×5s), and all six honest subsystem rows; an optional opt-in `#HomeExtWidgetStrip` sits hidden by default unless enabled by the owner.
  - `ConnectionsPage`, `ProxyPage`, `ClientsPage`, `DevicesPage`, `WorkspacesPage`, `SecurityPage`, and `SettingsPage` remove redundant fixed-height clamps, duplicate section labels, and static placeholder noise while preserving every action, shortcut, context menu, and fail-closed warning.
- **Expandable Extensions navigation & native SDK 1.4 UI (`E03` / `E04`):**
  - Built-in permanent **Extensions Manager** (`extensions`) remains anchor navigation; active SDK 1.4 `ui_pages` register under stable IDs `ext:<ext_id>:<page_id>` as collapsible child items in expanded `Sidebar` (`ExtNavChild` / `ExtNavExpand`) and in an `AppContextMenu` popup when `Sidebar` is collapsed (`52 px`).
  - Declarative widgets render strictly through native PyQt6 controls (`ExtensionHostPage`, `ExtensionUiRenderer`, `DeclarativeChartWidget`, `HomeExtensionWidgetCard`) without HTML/WebEngine. See [Extension SDK 1.4](extension-sdk-1.4.md).

## R01–R08 Refinement, Modal System & Extension Architecture v1.5 (2026-12-07)

- **Flat Sidebar Navigation (`R05.1`):** Removed nested extension child buttons and collapsed popups from `Sidebar`; top-level navigation stays minimalist while keeping `extensions` checked for `ext:<id>:<page>` views, adding a `← Расширения` / `← Extensions` back button on `ExtensionHostPage`, and retaining `Ctrl+K` Command Palette routes.
- **Interaction & Modal System (`R01`, `TabWheelGuard`):** Installed idempotent `TabWheelGuard` / `AdaptiveTabBar` / `ModalSegmentBar` guards so wheel scrolling never switches tabs accidentally and forwards cleanly to scroll containers. Unified modal dialogs (`ClientPermissionsDialog`, `ConnectionDiagnosticsDialog`, `ExecutionPolicyDialog`, `TemporaryGrantDialog`, `StructuredInfoDialog`, `SendToAgentDialog`) around `ModalHeaderBar`, `ModalFooter`, `_ScenarioOptionCard`, and non-destructive `CollapsibleSection`.
- **Unified Clients Inspector, Honest Connections & Multi-Range Home Chart (`R02–R04`):** `ClientsPage` presents a single scrollable Inspector (Status, Permissions, honest session Activity or unavailable notice) and `StructuredInfoDialog`. `ConnectionsPage` hides `"—"` recovery fields when idle and folds connection history cleanly. `HomePage` adds `3m`/`15m`/`1h`/`6h` range selector chips (`#RangeGroup`/`#RangeChip`) backed by true window p95 latency and honest pre-start uncollected markers.
- **Structured Extension Status & Multi-Surface Core Integration (`R05–R07`):** `ExtensionsPage` replaces raw JSON with `ExtensionStatusPanel` (readiness badges never claiming `Ready` when disabled/crashed/missing dependency/blocked, dependency status rows, contribution and service-provider toggles, callout banners, and collapsed raw JSON). SDK 1.5 extensions dynamically mount contextual tabs/actions/log sources/settings groups in `WorkspacesPage`, `TasksPage`, `LogsPage`, and `SettingsPage` only while enabled and permitted.

## R08 Addenda & R09 Universal SDK 1.5 Interaction Architecture (2026-12-08)

- **Calm `ConnectionsPage` (`R08 Addendum`):** Removed duplicate standalone recovery/history collapsible sections; keeps an inline `recovery_inline_lbl` banner shown only during active recovery or errors, retains `auto_restart` in `SettingsPage`, and writes deduplicated `tunnel` transition entries via `LoggingManager`.
- **Unified Management Inspectors (`R08 Addendum`):** Unselected inspector states hide detail tabs, `detail`, and menu actions while keeping `SelectionSummary` top-aligned without MainWindow `adjustSize()` jumps (`CollapsibleSection` only resizes dialogs) or fixed pixel split clamps. `GatewayPage` puts `Overview` at index `0`, `ExtensionsPage` shows localized provenance + short `SHA-256` marker in the main overview and places full untruncated `Package SHA-256`, raw provenance, and collapsed diagnostic JSON inside `StructuredInfoDialog` with a **Copy Report** footer action.
- **Universal SDK 1.5 Interaction UI (`R09`):** Added `compact_header` (`header_status`, `header_actions`), `divider`, `list` cards with `header_actions`/`header_menu`/`menu_actions` and double-click triggers, `output_block` conversational turn viewer, 2-column cascading `form` controls (`depends_on` + `options_map` with draft preservation across refreshes), `ExtensionDeclarativeDialog`, `copy_text`, `navigate_page`, and `ContributionSpec.meta` (`inline_render`, `focus_detail_tab`, `open_page`, `ui_action`) routing with zero hardcoded extension IDs in Core.
- **Safe Teardown (`R09 Stabilization`):** `SettingsPage.sync_extension_integrations` blocks spurious `category_combo` signals on item removal so disabling or uninstalling the currently active extension settings category reliably returns to `"general"` while `MainWindow.sync_extension_pages` falls back cleanly to `"extensions"`.

## v1.4.0 — Dynamic Island (Notch & Neon), Async Extensions, Pinned Navigation & Extension SDK 1.6 (2026-12-10)

- **Dynamic Island Visual System (`app/ui/dynamic_island.py`, `ISLAND_PALETTE`):**
  - Independent PyQt6 floating window inside the main process (`Qt.WindowType.Tool | FramelessWindowHint | WindowStaysOnTopHint | WindowDoesNotAcceptFocus`, `WA_ShowWithoutActivating`, `WA_TranslucentBackground`, Win32 `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`), compatible with **GlazeWM** (never tiled, never steals focus) and **YASB** (attaches flush to `QScreen.availableGeometry().top()` directly below YASB with `0 px` overlap).
  - **Two shape modes:** **Notch** (default — organic MacBook-notch silhouette built via `build_notch_painter_path` with concave top cubic Bezier ears and smooth rounded bottom corners, anchored at the top-center attachment edge) and **Capsule** (alternative floating rounded pill).
  - **Dedicated obsidian & controlled neon tokens (`ISLAND_PALETTE`):** Background `#08090F`, Elevated `#11131C`, Primary text `#F1F3FA`, Secondary text `#969DB2`, Cyan `#45DFFF`, Electric Blue `#637BFF`, Violet `#A679FF`, Success `#35D5A0`, Attention `#FFC46B`, Error `#FF526E`. Active states render a restrained `Cyan → Blue → Violet` rim/halo selectable as `off` / `soft` (default) / `expressive` without turning `idle` into a glowing gaming overlay.
  - **Minimalist Idle & Rich Expanded Panel:** `Idle` shows only the compact MCP vector glyph and status dot (`~116×29` body, zero verbose `"Локальный сервер MCP не запущен"` strings). `Expanded` renders an organic Notch panel with `#11131C` activity card, `‹ 1/N ›` parallel task switcher, monospace result preview, bounded in-memory **Recent Results** history (`maxlen=6`), and valid Open / Cancel / Owner-Confirm actions.
  - **9-State Multi-Source Connection Model (`ConnectionStateTracker`):** Explicitly separates 6 facets (`local_backend`, `public_tunnel`, `public_endpoint`, `sse_stream`, `agents`, `extensions`) across 9 states (`stopped`, `starting`, `connecting`, `connected`, `reconnecting`, `degraded`, `disconnected`, `blocked`, `error`) with health-aligned startup grace (`30 s`) and transient blip debounce (`6 s`) while reporting confirmed `blocked` and `error` states immediately (`0 ms`).
  - **Transport, Event Consistency & 6-State AI-Agent Readiness:** Decodes loopback `GET /api/v1/activity/stream` via `SseStreamDecoder` over HTTP-decoded `HTTPResponse.read1` chunks, generation-fenced worker lifecycle (`0` timers and `0` threads when disabled), and monotonic `seq` snapshot resynchronization. External AI-agent adapters (`Claude Code`, `Codex`, `Antigravity`) enforce isolated `activity:hook` tokens and report 6 distinct readiness states (`installed`, `configured`, `connected`, `active`, `unavailable`, `unsupported`).
  - **Settings & Live Preview:** `SettingsPage -> Dynamic Island` adds `Notch` / `Capsule`, Neon intensity (`off` / `soft` / `expressive`), Live Hub density (`compact` / `comfortable`), 5 pin-capable **Informative Idle** modes (`minimal`, `server_clients`, `active_tasks`, `last_result`, `extension_widget` — retiring meaningless `"Готов"` labels without auto-rotation), optional Win32 `RegisterHotKey` global Command Palette shortcut, and `IslandLivePreviewWidget` with an explicit `ДЕМО` / `DEMO` badge while preserving `800×540` zero horizontal overflow in RU/EN and Dark/Light/System.
  - **MCP Live Hub Surfaces (`LH-01`–`LH-09`):**
    - **4-Section Expanded Hub:** `Активность` (active task card, 3-bar vector wave without fake `%`, parallel-task segmented dots, and bounded `<= 6 KiB` declarative SDK `1.6` `island_widget` cards), `Агенты` (declarative `workspace_agent_provider` sessions, brief results, cancel/resume, quick task launch, 6-state external CLI readiness, and opt-in `activity:hook` snippets dialog), `Сервер` (4 independent facets `Backend`/`Tunnel`/`Endpoint`/`SSE`, factual uptime/call/approved-client counters, `Start`/`Stop`/`Restart` with active-task confirmation guard, and factual `ProviderTelemetryService` separating `usage` vs `quota`), and `История` (redacted recent outcomes with `[обр.]`/`[trunc]` marker and jump to `ActivityCenterDialog`).
    - **Interaction & Passive Focus Discipline:** Single-click vs double-click discrimination prevents double triggering; mouse wheel switches tasks strictly over the task switcher hit-zone; `Escape` and window deactivation collapse cleanly without global input hooks; passive `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE` is preserved at all times except when the user explicitly activates temporary inline prompt input (and restored immediately on submit/cancel/collapse).
    - **Unified Activity & Notification Center, Command Palette & Safe Capture:** `ActivityCenterDialog` unites `Activity` and `Notifications` over a single `LiveHubStore` (`0` timers/threads when idle or when the island is disabled) with TopBar/Tray unread badges; `CommandPaletteDialog` adds `★` persisted favorites (`Ctrl+D`, `Alt+↑/↓`), `⚡` Quick Actions, and honest `[Недоступно: ...]` reasons; `QuickAiPromptDialog` + `capture_safe_screen_region` masks protected/elevated/credential windows (`PROTECTED`), keeps image bytes strictly in RAM (`bytearray` zero-wipe, zero clipboard/disk writes), and requires an explicit consent checkbox before dispatch.
- **Non-Blocking `ExtensionsPage` & Pinned Navigation (`app/ui/pages/extensions_page.py`, `app/ui/components/sidebar.py`, `docs/extension-sdk-1.6.md`):**
  - `ExtensionsPage` offloads list refreshes, `enable`/`disable`, worker `status.describe` probes, and log reads onto a bounded background executor (`mcp-ext-ui`, generation-fenced + `_AsyncCancelToken`), renders cached lists in `< 15 ms`, provides `< 2 ms` transitional visual feedback (`Включение…` / `Запуск…` / `Отключение…` / `Остановка…`), lazily materializes `Tools`/`Permissions`/`Status`/`Logs` inspector tabs, and spawns Win32 extension workers with `CREATE_NO_WINDOW | STARTF_FORCEOFFFEEDBACK` (zero console flashes, zero busy mouse cursor).
  - `Sidebar` provides a flat, compact **Pinned Extensions** (`ЗАКРЕПЛЁННЫЕ` / `PINNED`) section integrated with the unified `QStackedWidget` (`ext:<ext_id>:<page_id>`) with incremental updates preserving scroll/selection, `52 px` collapsed icons, bounded activity badges, live teardown on disable/uninstall, and saved-pin restoration on re-enable.
