# MCP App — Design System & UI Guidelines

## 1. Визуальная концепция (Visual Direction)
- **Стиль:** Minimalist Desktop UI в сдержанной эстетике **Linear**, **Raycast** и **Docker Desktop** на нативной рамке окна **Windows 10/11**.
- **Приоритет (Operate Mode):** приложение является профессиональной системной утилитой управления MCP-сервером, туннелями, OAuth-правами, шлюзом, задачами и журналами. Интерфейс должен быть компактным, плотным ровно настолько, чтобы максимум полезной информации помещалось без лишней прокрутки, и понятным за три секунды.
- **Базовое правило:** меньше контейнеров, больше типографической и пространственной иерархии. Секции разделяются отступами и тонкими линиями (`1px`), а не вложенными карточками.

---

## 2. Цветовые токены (Dark / Light)

Все пары текста и поверхностей соответствуют **WCAG AA (≥ 4.5:1)**; значения заданы в [`app/ui/tokens.py`](app/ui/tokens.py) и синхронизируются через [`app/ui/theme.py`](app/ui/theme.py).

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
2. **Один фокус на Главной:** только статус-блок (индикатор + состояние + локальный адрес + статус туннеля + кнопка «Запустить» / «Остановить»), секция «Адрес подключения» (`CopyField`), список «Состояние компонентов» (реальные статусы MCP-сервера, активного туннеля и OAuth) и компактная ссылка «Диагностика подключения ›».
3. **Адаптивные панели инструментов:** при ≥ 3 кнопках использовать `FlowLayout`, чтобы при ширине `800 px` ни одна кнопка не сжималась и не обрезалась.
4. **Длинные данные:** длинные URL, домены и Windows-пути не расширяют окно (`QSizePolicy.Ignored` по горизонтали, eliding или перенос, tooltip для несекретных значений). Копирование всегда помещает в буфер полное несекретное значение. Секреты (токены, пароли, ключи) маскируются и никогда не раскрываются в tooltip/логах.
5. **Интерактивные состояния:** проработаны `default`, `hover`, `pressed`, `active/checked`, `focus`, `disabled`, `loading`, `success`, `warning`, `error`, `empty`. Отключённые зависимые переключатели (Computer Use) визуально серые, но сохраняют внутреннее выбранное состояние.
6. **Диалоги:** все диалоги наследуются от `SilentDialog` (без системного звука Windows), поддерживают `Enter`/`Esc`, видимый фокус, единую высоту элементов и одно основное действие.

---

## 6. Анимации и движение (Animation Vocabulary & Restraint)

Применены правила `remove-animations`, `apple-design` и `animation-vocabulary`:
- **Полностью удалены:** курсорное свечение (`SpotlightFrame`), бесконечный блик текста (`ShinyLabel`), искры клика (`SparkButton`), анимация сворачивания высоты (`reveal`), бесконечная пульсация индикатора статуса (`StatusDot`), анимации смены страниц, вкладок и командной палитры (`Ctrl+K`).
- **Единственный разрешённый переход:** плавное скольжение ползунка `ToggleSwitch` (`150 ms`, `QEasingCurve.Type.OutCubic`, прерываемая при повторном клике).
- **Учёт настроек ОС:** если в Windows отключена анимация (`SPI_GETCLIENTAREAANIMATION == 0`) или используется headless/offscreen-режим, переключение происходит мгновенно (`0 ms`).

---

## 7. Запрещённые паттерны

- Карточка для каждого отдельного параметра или переключателя.
- Вложенные карточки («карточка в карточке»).
- Надзаголовки (kickers/eyebrows вроде `ОСНОВНОЕ` в верхнем регистре).
- Фиолетовые, неоновые акценты, градиенты, свечения, glassmorphism, декоративные иллюстрации, эмодзи вместо векторных иконок.
- Шрифты с засечками (Georgia и др.).
- Дублирование заголовка страницы в верхней полосе.
- Возврат удалённых элементов (Loopback-провайдер, бейджи «Не найден», «Доступ и AI-клиенты» на Главной, «Остановить Computer Use», «Разрешённые команды и хосты», «Экспортировать диагностику», toast о смене темы/сворачивании в трей).

## Следующий цикл (проектирование, не текущая реализация)
- Сохранять референс v1.0.2: компактные кнопки 25–28 px и поля 36 px при базовом DPI, FlowLayout для узких окон, контекстные меню, регулируемые list/detail панели, ясные состояния. Проверить доступность клавиатуры, фокус, отсутствие обрезки при DPI 100–200%, RU/EN и Dark/Light/System.
- Workspaces: выбор проекта → обзор, файлы/Git, процессы, команды/задачи и журналы; отдельная навигация «Серверы» удаляется только после миграции и доступа ко всем профилям. Не перегружать главный список.
- Мастера Workspace/SSH: короткие шаги, назад/далее, предпросмотр, отмена без side effects, понятные ошибки, подтверждение прав и host fingerprint. Чувствительные поля маскировать; не показывать приватные ключи.
- Обновления: текущая/доступная версия, changelog, прогресс, проверка подписи, явный статус blocked, download/restart/rollback; не использовать цвет как единственный сигнал. Центр безопасности, мониторинг, Gateway, SFTP, каталог и automation должны использовать существующие Qt-компоненты, а не новый UI-стек.

## N06B (реализовано, 11 разделов навигации)
Убран пункт «Автоматизация» из навигации и Command Palette (старый идентификатор `"automation"` безопасно ведёт в `settings`). В `SettingsPage` добавлены плоские hairline-секции «Обновления» и «Резервные копии» на `FlowLayout` с единым `UpdateManager` в `UpdateUiController`. Расписания и история запусков перенесены в «Задачи» (`TasksPage`), мониторинг и экспорт redacted diagnostics — во вкладку «Мониторинг и аудит» в «Журналах» (`LogsPage`), компактный `MCP Playground` — во вкладку инспектора `GatewayPage`. Проверено для RU/EN, Dark/Light/System, DPI `100–200%`, `800×540` и `1366×768`.

## N07A–N07D — новые референсы (проектирование)
[Интерактивная галерея](docs/design-reference/index.html) и [спецификация 11 экранов](docs/design-reference/README.md) — проектное предложение для согласования, не текущая GUI. Сохранить нативный PyQt6, реальные API и существующие ограничения. Группировка боковой навигации, компактный list/detail, плоские категории настроек, фильтры и контекстные действия. Реальные метрики/каталог/SFTP/расширенные политики остаются N08–N11. Удаление остаточной автоматизации — отдельный этап N07A; TaskManager, аудит, BackupManager и signed updater остаются. Не добавлять новые функции бэкапа. Реализация только после разрешения владельца.

## N07C/D implementation
Native Qt capture evidence: [screenshots/n07cd](docs/screenshots/n07cd/README.md). Settings uses seven categories with compact selector; connection state/recovery and provider/history groups; home component status (quick access removed at owner request); selected redacted log line; compact management tables with selected-item summaries and full-column toggle. Reference layout adapted to existing capabilities; N08-N11 future features not simulated in runtime. No backend or dependency changes.

### N07C/D reference fidelity correction
Original `docs/design-reference` is immutable. The 19 SVG paths are verified against `reference.js`. Native Qt uses reference header, navigation, split, inspector, rows and switch geometry; actual capabilities remain authoritative. Home quick navigation is removed at the owner request. Normal-log export is limited to redacted displayed text and blocks protected storage destinations; retired diagnostics export is not restored. Gateway tool switches visualize existing global policy, without introducing new grants or N09 features. Pixel-identical visual acceptance is still open.

### Inspector and journal follow-up
Management tabs use full readable short labels, no scroll arrows; complete labels remain accessible as tooltips. Overview actions are pinned below the scrollable content. Extension tools and permissions use existing manifest/stored grants; UI/status and logs remain available. Terminal journal is the default at the owner-requested compact layout; event table is an alternative with the same data and separate audit. Provider rows are clickable exclusive choices with the original confirmation handler; not independent toggles. The original reference files are unchanged.

### Owner refinement: terminal-only journal and confirmations
Supersedes the earlier alternate-table journal: terminal only, no duplicate inspector. Audit remains a separate read-only view. The duplicate Home URL panel is hidden; Connections remains authoritative. Compact sidebar toggle uses the same footprint as navigation items. Extension summary is compact; full trust and sandbox notes remain in Permissions. Shared confirmation dialogs use existing theme tokens and a safe default; irreversible operations and security boundary changes retain explicit consent. Non-actionable information uses toasts when possible.

### Owner refinement: settings and access
Use existing green application emblem in all app branding. Sidebar compact preference changes via sidebar only. Windows launch and service startup are independent. Computer Use indicator reports actual state with distinct active/blocked warnings. Client rights inspector separates overview/tools/grants and editor keeps save/cancel visible. Antigravity setup copies a current URL-only JSON example; no credential export or automatic external config mutation.

### Owner refinement: chrome and journal
Keep the green app icon and name in the native window title only; internal toolbar and sidebar do not repeat the identity. Home start/stop uses text only. Security omits redundant status/profile badges while retaining corruption and full-access warnings. Gateway client import supports Antigravity configuration discovery; AI Clients remains an OAuth-client manager. The live terminal is session-only and chronologically ordered; search/source/severity are the only filters, clear affects the display only, and historical files/audit remain separate. Common modal shells use compact spacing and existing policy-safe confirmation semantics.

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
- Settings / Updates: one main action Check for Update -> Update, concise current/new version and status; Cancel and progress are visible only during explicit downloading. No startup/periodic checks, background prefetch, automatic-update toggles or changelog panel. If trust is unavailable, Update opens the official releases page for manual installation.
- Security / Clients: remove the generic Filter menu that contains actions rather than predicates; row context menu retains temporary grant, permissions, reset and revoke. Keep explicit navigation and permissions. Preserve actual task, audit, tool and log filters.
- Devices: supersede the Stage A scope-strip decision; All and Remote were identical, Local only displayed an informational empty state. Remove the strip and keep functional search.

## Ed25519-only trust design (released in v1.2.2)
- Updater trust and Windows publisher reputation are separate. The production updater pins the owner-generated Ed25519 public key; Authenticode is not required for in-app update verification. Windows may still show SmartScreen warnings for unsigned binaries.
- New releases use schema-v2 canonical manifests with signed published_at and expires_at (90-day default, 180-day maximum). Fresh update/handoff paths enforce expiry (`MANIFEST_EXPIRED`), key validity, revocation, anti-downgrade and SHA-256/size, with manual GitHub Releases fallback on expired/untrusted manifests. Exact-source rollback and interrupted-transaction recovery may verify an expired manifest but still reject revoked/unknown keys and >180-day intervals.
- The owner signs a successful, exact-commit CI artifact locally with encrypted PKCS8. CI never receives the private key. Only public metadata and detached signature are distributed.
- Installed rollback caches the signed source installer and Portable archive, then verifies the executable plus _internal runtime subset before launching its out-of-tree helper. Portable updates verify the complete signed source tree before handoff and before any rollback executable/self-test. A temporary HKCU Run helper outside the installation folder can recover a missing Installed or Portable install after power loss. Restore is idempotent across both directory renames. This is update transaction recovery, not a new backup feature.
- The first migration from v1.2.1 to the Ed25519 release v1.2.2 is a manual installation. The v1.2.2 release, offline approval and publication gates completed successfully; see `docs/releases/v1.2.2-compliance.md` and `docs/releases/v1.2.2-updater-acceptance.md`. Subsequent updates require the signed schema-v2 trust chain.

## Offline release workflow
- GitHub Actions uploads `MCPApp-X.Y.Z` only after all CI and distribution smoke tests. No release job publishes automatically.
- `tools/prepare_offline_release.ps1 -RunId <Build run> -ArtifactId <artifact ID>` downloads and verifies the GitHub artifact digest, then calls `tools/offline_release.py sign` to create a public owner-approval file. The `release-offline.yml` workflow verifies the exact artifact and approval again. `publish=false` verifies only; `publish=true` additionally requires `VERIFIED` compliance/acceptance records and protected `release`-environment approval.
- After the 90-day manifest validity window expires, `-RefreshReleaseTag vX.Y.Z` (`release-offline.yml` `mode=refresh_manifest`) re-signs and republishes only canonical `update-manifest.json`, `.sig`, `release-manifest-refresh.json`, and `SHA256SUMS.txt` bound to the exact published binaries without rebuild or binary substitution.

## CI platform policy (2026-12-01)
- Windows 10/11 is the sole supported target. Regular transport and Build test jobs run on Windows only; retain the complete unit/integration, lint, typing, license, SBOM and dependency audit checks as previously configured. The Ubuntu runner used by the separate offline release workflow is not a product test job; retain its cryptographic and publication gates. SonarCloud remains required for release acceptance.
