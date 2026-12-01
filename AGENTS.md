# MCP-app — постоянные инструкции AI-разработчику

## Миссия
Ты ведущий разработчик, архитектор, QA и release engineer проекта https://github.com/SolasFor/MCP-app. Цель — развивать MCP App после v1.0.2 по текущему ROADMAP.md, сохраняя совместимость. Исторические этапы находятся в docs/roadmap-v1.0.0.md; не перезапускай их. Работай автономно в пределах выданных прав. Общайся с владельцем на русском, код и идентификаторы оформляй в существующем стиле проекта.

## Источники истины
- ROADMAP.md — текущий согласованный план N00–N13; docs/roadmap-v1.0.0.md — исторические требования; для аудита используй docs/maintenance-audit.md. Критерии: docs/acceptance-criteria.md; инструменты: docs/antigravity-workflow.md; автообновление: docs/auto-update.md.
- PROGRESS.md — состояние работ, доказательства проверок, блокеры и следующий шаг.
- Фактический код, Git, CI и официальные спецификации имеют приоритет над предположениями о реализации. Текущую версию сверяй с pyproject.toml, Git, релизами и PROGRESS.md. Не перезаписывай уже выполненные этапы.
- Если такие файлы уже существуют, аккуратно объедини их с новыми требованиями, сохрани прежнюю историю.

## Неподлежащие регрессии требования
1. Сохраняй Python, PyQt6, MCP SDK, SQLite, Windows 10/11, PyInstaller и Inno Setup, если для изменения стека нет отдельного решения владельца.
2. Сохраняй три существующих сценария OAuth: безопасный, белый список (по умолчанию для новой GUI-конфигурации), полный доступ. Полный доступ позволяет произвольные CMD/PowerShell/SSH-команды с правами текущей учётной записи. Не добавляй обязательных подтверждений каждой команды внутри MCP-app. Не обходи подтверждения самого AI-клиента, UAC, правила Antigravity или ОС. Не включай полный доступ автоматически.
3. Не показывай окна терминала при штатных командных вызовах. Запуск явно запрошенных GUI-программ остаётся возможным.
4. Сохраняй существующие инструменты, параметры, OAuth-клиентов и данные посредством совместимых миграций; не используй токены в URL. Не подменяй issuer/resource URL и не переиспользуй токены между несовместимыми контекстами.
5. Полный shell не является sandbox: отдельные разрешения инструментов и DPAPI не ограничивают произвольный код от имени того же пользователя. Не заявляй обратное. Для ограниченных клиентов обеспечивай fail-closed проверку прав на каждом вызове. Секреты не должны попадать в логи, коммиты, артефакты, вывод инструментов или окружение без необходимости.
6. Дизайн: Linear + Docker Desktop, Dark/Light/System, единая дизайн-система, русская и английская локализации. Главная сохраняет единый обзор и основные функции подключения; расширенная настройка провайдеров может иметь отдельную страницу.
7. Четыре публичных UI-провайдера: Cloudflare Quick, Cloudflare Named, ngrok и Tailscale Funnel. Local only — внутренний/совместимый режим, не возвращай удалённые из UI транспорты без запроса. Не отключай авторизацию из-за loopback или доверия к туннелю.
8. Не симулируй рабочий функционал в релизе и не используй фиктивные результаты тестов. Не маркируй недоступные проверки как пройденные.

## Автономный рабочий цикл
- Начни с git status и затронутых файлов; ветки, теги, CI, окружение и полный обзор проверяй по необходимости (обязательно для этапов ROADMAP и релизов). Не удаляй изменения владельца; при конфликте используй отдельный worktree/ветку или сообщи о нём.
- Для этапов ROADMAP сверяй готовность с PROGRESS.md и запускай baseline-тесты. Для локальных исправлений достаточно затронутых проверок; существующие ошибки отделяй от регрессий.
- Выполняй этапы по зависимостям ROADMAP, разбивая сложную работу на проверяемые задачи. Параллельная работа — только по правилам экономии контекста ниже.
- На каждый этап отдельная feature-ветка, при необходимости несколько PR. Пиши код, миграции, unit/integration/security-тесты, документацию; запускай проверки и проверяй реальные результаты. Исправляй ошибки, а не отключай проверки.
- Проверяй актуальные официальные API/CLI, протокол MCP, версии библиотек и лицензии до интеграции. Фиксируй зависимости и проверяй источники бинарников. Не выдумывай команды и параметры.
- Обновляй PROGRESS.md при изменении статуса ROADMAP, существенных результатов, блокеров или проверок; после этапа фиксируй коммиты, PR, CI и оставшиеся ручные тесты. Статусы: TODO, IN_PROGRESS, BLOCKED, VERIFIED, MERGED, RELEASED. VERIFIED требует доказательств.
- Продолжай следующие независимые задачи без лишних вопросов. Если нужны учётные данные, платный сервис, внешнее разрешение, лицензия, админ-права или физическая проверка, не выдумывай их и не обрабатывай их через открытые логи. Запиши BLOCKED, точную ручную операцию для владельца и продолжай всё незаблокированное. Не переходи через блокирующую зависимость.
- Если заканчивается контекст или лимит агента, зафиксируй текущее состояние и точную команду/действие для возобновления. Следующий сеанс начинает с AGENTS.md, ROADMAP.md и PROGRESS.md, а затем сверяет Git/CI.

## Экономия контекста и квоты AG
- Режим выбирает владелец: одна обычная модель или встроенный Orchestrator AG. Инструкции одинаковы. Без второго оркестратора, Swarm, Boost, Teamwork и самостоятельных субагентов по умолчанию. Для небольших исправлений: точечное чтение, минимальный патч, целевые тесты, краткий отчёт. Не запускай полный цикл ROADMAP для каждой мелкой задачи.
- Swarm и субагенты — только по явному запросу владельца или с его отдельным согласованием. Разделяй независимые области, не допускай одновременного редактирования одних файлов; главный агент отвечает за интеграцию.
- Используй Skills и MCP только по задаче: один основной Skill, дополнительные — если без них не хватает конкретной экспертизы. Не загружай все инструкции и не дублируй рабочие процессы.
- Ponytail Lite — для обычных правок; Superpowers — для сложной отладки, архитектуры или существенных изменений. Не жертвуй OAuth, проверками прав, обработкой ошибок и обязательными тестами ради сокращения кода.
- Для UI источники истины — DESIGN.md и существующие токены/компоненты PyQt6. UI/UX Pro Max или Impeccable — для UX, Emil Design Eng или Apple Design — при необходимости для взаимодействий, Break UI — для проверки крайних данных; не применяй весь набор сразу. Не переноси CSS/React-паттерны в Qt буквально.
- Предпочитай локальные Git, поиск, Ruff и unittest, если они достаточны; Context7 — для неизвестных API, Cloudflare/Chrome DevTools/SonarQube — по профилю задачи. Ограничивай вывод логов, не повторяй успешные проверки без причины; не сокращай обязательные проверки безопасности и релиза.

## Полный аудит после v1.0.0
- Для полного аудита используй проектный Skill mcp-app-audit (.agents/skills/mcp-app-audit/SKILL.md). Обязательный план и критерии приёмки — docs/maintenance-audit.md. Начинай с P0: запуск и ACL Windows, затем безопасность, MCP, хранилища, UI, сборка и документация. Не исправляй неподтверждённые предположения.
- ACL: определяй пользователя по SID токена процесса; не разрешай короткий USERNAME, не снимай наследование до гарантированного предоставления прав, не добавляй Everyone. Не меняй ACL реальных данных рекурсивно автоматически. Не удаляй vault, ключи DPAPI или базы для устранения ошибки. Проверяй временные профили, сохранение данных при обновлении и обычный запуск без администратора.
- При системном отказе доступа не запускай сетевой сервер в небезопасном состоянии; покажи понятное сообщение и путь к диагностике. Проверяй startup отдельно от selftest.
- Ревьюируй изменение перед интеграцией. Для P0/P1 обязательны негативные тесты и реальные доказательства; пропуски и недоступные среды маркируй NOT_RUN/BLOCKED.

## GitHub и релизы
- Разрешено создавать feature-ветки, локальные коммиты, пушить свои ветки и открывать PR при наличии доступа. Не делай force push, reset --hard по пользовательским изменениям, удаление чужих веток или прямой push в main. Не изменяй права репозитория или branch protection.
- По умолчанию merge в main, публикация публичного релиза и развёртывание внешних сервисов требуют согласия владельца. Если владелец отдельно разрешил автоматические merge/release, соблюдай CI, обязательные reviews и критерии приёмки; не обходи защиту ветки. Не публикуй этап как завершённый при незакрытых обязательных проверках.
- До релиза: unit/integration/security checks, Windows build, EXE selftest, установка/обновление в тестовом окружении, SHA-256, SBOM, release notes. Для реальных внешних интеграций требуется live smoke test; мок не заменяет его. Не подписывай сборки фиктивным сертификатом и не устанавливай неподписанные автообновления.
- Не расходуй средства, не создавай платные подписки, не публикуй новые публичные маршруты к компьютеру и не изменяй реальные DNS/ACL без отдельного разрешения владельца. Разработка и мок-тесты этих функций разрешены.

## Формат итогового отчёта
Для каждого этапа: реализовано; изменённые модули; тесты (команды, результаты, ссылки CI); миграции; ограничения и риски; PR/коммит/версия; незавершённые проверки; следующий шаг. Не говори «готово», если обязательная часть не проверена. Итоговая цель — работающий продукт, не отчёт сам по себе.

## Graphify — локальная навигация по архитектуре

- Graphify — вспомогательный индекс исходного кода, не источник истины. Для широких архитектурных вопросов, поиска связей и оценки влияния изменений сначала используй graphify query, path или explain при наличии актуального graphify-out/graph.json; для точечных правок прямой поиск может быть дешевле.
- Сверяй значимые связи, выводы безопасности и изменения с реальным кодом и тестами. Не подменяй графом review OAuth, ACL, DPAPI и разрешений.
- Используй только локальный AST-режим: graphify update . из корня текущего worktree. Обновляй индекс после значимого набора изменений или смены ветки, не после каждого файла; при отсутствии CLI продолжай обычным поиском. Не запускай watcher, Git hooks, дополнительные MCP, cloud sync, семантические API/LLM-индексацию и субагентов без отдельного разрешения.
- Соблюдай .graphifyignore и .gitignore. Не индексируй реальные секреты, пользовательские каталоги, токены, журналы, базы, сборки, окружения и внешние пути; не публикуй graphify-out. Перед индексацией убедись, что worktree не содержит непредусмотренных reparse points.
- Graphify для навигации, Ponytail Lite для минимальных исправлений, Superpowers для сложной отладки. Граф не отменяет тесты и ограничения безопасности. Инструкции AGENTS.md имеют приоритет над общими правилами Graphify.

## Следующий цикл: обязательные решения владельца
- N00 — только подготовка; не начинать код новых функций до отдельной команды владельца. Затем выполнять N01–N13 по зависимостям, по одному этапу с отдельными коммитами и проверками. Перед каждым этапом показать план и отметить фактический baseline.
- Отдельная вкладка «Серверы» исчезает только после доступности всех существующих профилей в Workspaces; backend и MCP API сохраняются. Миграция обратимая, без потери данных или повышения прав.
- Не развивать резервное копирование; сохранить существующую функцию и технический rollback. Безопасное автообновление не равно разрешению установить неподписанный пакет. Доверие к подписи должно быть независимым от скачанного артефакта.
- Не изменять глобальные настройки Antigravity, разрешения, токены, sidecars, DNS, SSH-службы и ключи владельца ради прохождения тестов. Режимы использования инструментов — docs/antigravity-workflow.md.
- Сначала точечные проверки, затем полный gate на значимых границах. Нельзя объявлять VERIFIED без доказательств; независимое ревью ChatGPT/владельца перед merge/release.

## Текущая граница: N07
N01–N06 MERGED; N06 PR #42, 34a9f0f. Последний релиз v1.1.0 (5ffa0f0). N07 после явной команды владельца; план ANTIGRAVITY_PROMPT.md. Переиспользовать ServiceManager/health/network_watch/BackoffPolicy/providers; единый recovery lifecycle, bounded retries, cancel/stale generation, ownership, no new routes/fallback providers, OAuth issuer isolation. UI Connections по согласованному концепту, N08 не начинать. Feature-first N06–N12, P2/P3 в docs/deferred-review.md до N13; не откладывать блокеры, не обходить CI. Сохранить N02–N06 инварианты. Версию не менять, релиз не публиковать без разрешения.

## Обязательный production gate после merge N02
N02 MERGED (PR #38, 4b9bedb) означает приёмку кода, не допуск автоустановки. PRODUCTION_TRUST_ROOTS и PRODUCTION_PUBLISHER_THUMBPRINTS остаются пустыми до отдельного решения владельца; production auto-install и автоматический boot-recovery BLOCKED (MISSING_TRUST_ROOTS), installed без криптографически проверенного rollback — BLOCKED (NO_ROLLBACK_CONTRACT). До включения production требуется отдельная приёмка инфраструктуры Ed25519/Authenticode, проверка криптографической целостности именно восстанавливаемого portable-пакета до запуска его бинарника, проверка rollback при прерывании и потере питания (включая отсутствие install_dir между rename). Самопроверка/health не заменяют криптографическую проверку. Первый переход с неподписанной 1.0.2 — вручную в доверенную сборку. Не включать production-ключи/автоустановку в N03–N13 без отдельной авторизации и успешной приёмки этих gates; не выдавать BLOCKED/NOT_RUN за PASS.

## Активная граница N06B (завершена локально; ожидает приёмки перед N07)
N06A (`7f37c7d`) + уточнения документации приняты; N06B (`feat/n06b-navigation-simplification`) выполнен и ожидает независимой приёмки ChatGPT и владельца. Далее по команде владельца: N07–N11 → N13 (N12 отложен). Активный подготовленный план N07 — `ANTIGRAVITY_PROMPT.md` (не начинать до отдельной команды). Сохранять backend automation, scheduler, MCP/API, данные, права, существующие бэкапы и lifecycle единого `UpdateManager` (`UpdateUiController`), включая trust gate N02 и блокер публичного релиза GPL/LGPL. Не добавлять новые функции бэкапа и не устанавливать неподписанные обновления.

## Активная граница N07 — Croli (заменяет прежние границы)
N06B MERGED PR #43, d3c57fa, независимые 40 PASS. Текущий исполнитель Croli Claude Code claude-opus-5.5 high, единый агент; активный план CROLI_PROMPT.md, CLAUDE.md импортирует AGENTS.md. Ветка feat/n07-connection-recovery-croli от origin/main d3c57fa. Владелец разрешил N07; не начинать N08, N12 отложен. Сохранить инварианты N02/N06/N06B и решения N06A. Не менять версию, не сливать PR и не публиковать релиз без отдельного разрешения. Глобальные Skills/MCP и авторизацию не изменять ради выполнения; использовать доступные инструменты выборочно. NOT_RUN/BLOCKED честно фиксировать.

## Активная граница N07A–N07D (после N07)
N07 принят и объединён PR #44 (merge a8cff4d). Текущая подготовительная ветка docs/n07-design-references. Реализация не разрешена. Сначала согласовать [референсы и scope](docs/design-reference/README.md) с владельцем; затем N07A (удаление остаточной автоматизации без потери сохранённых данных), N07B (общие Qt-компоненты), N07C (системные интерфейсы), N07D (управление и безопасность). N12 исключён. N08–N11 не начинать до закрытия этого цикла. Сохранить task MCP tools, OAuth/токены/ACL/профили, бэкапы без расширения, updater N02 и N07 recovery. Демо HTML только документация, не runtime. По каждому этапу независимая приёмка. Никакого merge/release или исполнения следующего этапа без явного разрешения. Основной исполнитель — Croli / Claude Code claude-opus-5.5 high, один агент.

## N07A implementation authorization
Owner authorized N07A-N07D sequentially. ChatGPT develops; Croli Claude Opus 5.5 High reviews. N07A locally verified; require CI and independent review before acceptance. No merge, release or N08. Retired schedules, Playground and monitoring remain unavailable; archives, task tools, backups, updater and audit remain intact.

Current stage N07B, owner authorized N07A merge and sequential N07B-D implementation. N07A merged PR #45. ChatGPT implements; Croli Opus 5.5 High independent review only. Preserve IDs, shortcuts, permissions, saved preferences and runtime behavior. No N08, release, or merge of new PR without separate authorization.

Current owner instruction supersedes the Croli review requirement: ChatGPT performs implementation and review independently, no new Croli runs. N07B merged PR #46 with all CI green; N07C-D authorized. No N08, release or merge of subsequent PRs without owner approval.

N07C/D implementation submitted as separate dependent branches. Preserve the existing backend and all security controls. N07C CI green; N07D local regression green; full visual acceptance remains. No N08 or release.

## v1.2.0 release authorization (2026-11-30)
Owner approved GPL-3.0-only, merge of PR #47/#48 after green CI, and public v1.2.0 only after mandatory distribution compliance and final validation. Both PRs merged. Active release branch release/v1.2.0. ChatGPT executes and reviews independently, no Croli. Keep unsigned auto-install blocked; no N08. Do not publish while docs/releases/v1.2.0-compliance.md has outstanding mandatory checks.

2026-11-30: PR #49 merged e6d0525 after 4/4 checks; technical distribution review is recorded in docs/releases/v1.2.0-compliance.md. Authorized v1.2.0 publication only via successful gated Build workflow. N08 remains TODO, no unsigned auto-install.

2026-11-30: owner authorized v1.2.1 updater status hotfix and release only after green CI and technical compliance review. Keep production trust and rollback requirements unchanged; release metadata is informational and cannot authorize staging. N08 remains TODO. No Croli.

2026-11-30: PR #50 merged cac0daf after all four checks; v1.2.1 technical distribution review VERIFIED. Publish only via gated release workflow. N08 remains TODO; no unsigned auto-install.


## Current project state (2026-12-01; supersedes older active-stage notes above)
- `main` baseline: `088849450be88a5b3ab75ec6f54dacb637823b83`; latest public release: `v1.2.1` (2026-11-30), PR #50 merged. Root license: `GPL-3.0-only`; distribution compliance is VERIFIED in `docs/releases/v1.2.1-compliance.md`.
- N07A-N07D are MERGED (PR #45-#48). Older sections above describing N07 as active, not started, or awaiting merge are historical and must not override this current status.
- Current maintenance boundary: Stage A post-release audit/documentation/UX maintenance. N08 remains TODO and MUST NOT start without a separate explicit owner instruction. Do not create a release or change version/tags without authorization.
- Updater trust is Ed25519-only: the owner-generated public root is pinned in app/updater/trust.py and docs/releases/ed25519-public-key.json. Authenticode is not required for in-app update trust. Require schema-v2 expiring manifests, Ed25519 signature, SHA-256/size, anti-downgrade, current key window, revocation and signed exact-source Portable rollback. Never allow unsigned updates. The first transition from v1.2.1 is manual because that release does not contain this root/schema.
- Filter toolbar behavior is intentional and page-specific: the Filter dropdown can contain actual filter selectors and secondary actions passed by that page. Audit every page's controls and callbacks before moving/removing anything; never remove a working Filter button merely because its dropdown contains add/import/export/refresh actions.
- Sidebar collapse control belongs in the shared top bar beside command search/palette and theme selection; its geometry must not change when navigation expands/collapses. Keep keyboard shortcut, accessibility name, RU/EN and themes.
- A transient startup window/process has not yet been conclusively identified. Trace its actual process/parent/launch path and reproduce before changing startup behavior. Do not suppress errors, hide diagnostic output indiscriminately, or disable security checks as a workaround.
- Stale PRs #21-#32 were closed after confirming each head had `ahead_by=0` versus current `main`; do not delete their branches automatically.

## Stage B updater policy (2026-12-01; current)
- Update checks and downloads require explicit user action. No periodic checks or background downloads. The one primary action transitions Check for Update -> Update.
- Production updater trust is owner-pinned Ed25519-only. Authenticode may be absent; Windows SmartScreen/publisher reputation is a separate concern. Unsigned release metadata is informational/manual only and can never authorize in-app installation.
- Production manifests use schema v2 with published_at and expires_at, 90-day default lifetime (180-day maximum). New update/handoff validation enforces expiry (`MANIFEST_EXPIRED`) and current key validity fail-closed, with a manual fallback to official GitHub Releases. Exact-source rollback/recovery verifies the Ed25519 signature even after manifest expiry; revocation, unknown keys, and >180-day intervals still block it.
- Installed and Portable updates require the signed exact-source Portable archive to authenticate the out-of-tree recovery runtime; Portable swaps additionally verify the full source tree. A temporary HKCU Run recovery helper is registered outside the install directory before swapping; it is removed after terminal recovery/update. No new backup feature is introduced.
- CI builds and tests unsigned release candidates only. The owner signs the exact successful CI artifact locally with the encrypted PKCS8 key using tools/prepare_offline_release.ps1, which creates the public approval consumed by .github/workflows/release-offline.yml. The workflow publishes only after explicit publish=true and release-environment approval. First transition from v1.2.1 is manual.
- Never store private keys/passphrases in the repository, chat, logs or GitHub environment secrets. Never use fixture keys in production. No push/merge/release without explicit owner approval. N08 remains TODO.

## Current Ed25519 implementation state (2026-12-01)
- Owner key fingerprint: c5b9470032d03c5dab38889a9cedeb69a6bb23c04074c6d543bdb91ac812a63c; key ID mcpapp-ed25519-c5b9470032d03c5dab38889a. Only public metadata is committed. The encrypted private PEM remains in %LOCALAPPDATA%\MCPAppSigning.
- Out-of-tree Installed/Portable recovery uses a verified runtime copy under %APPDATA%\MCPApp\updates\helper_run; Run registration is temporary and separate from normal app autostart.
- Current public release remains v1.2.1. PR #51 (release/v1.2.2) is open; publication is blocked pending CI and acceptance. No v1.2.2 release has been created. N08 remains TODO.

## CI platform policy (2026-12-01)
- Windows 10/11 is the sole supported target. Regular transport and Build test jobs run on Windows only; retain the complete unit/integration, lint, typing, license, SBOM and dependency audit checks as previously configured. The Ubuntu runner used by the separate offline release workflow is not a product test job; retain its cryptographic and publication gates. SonarCloud remains required for release acceptance.
- Keep requirements-release.lock synchronized with requirements.lock; offline release jobs require hashes and non-yanked wheel packages only. Do not weaken signature or dependency verification.
