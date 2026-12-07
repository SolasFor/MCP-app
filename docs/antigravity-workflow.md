# Antigravity — рабочий процесс MCP App

Основная среда разработки MCP App — Antigravity со встроенным Orchestrator. Репозиторий: `https://github.com/SolasFor/MCP-app`; локальный путь на Local: `D:\Coding\MCP App`. Этот документ описывает текущий процесс и заменяет исторические пошаговые планы N02–N07, которые перенесены в `docs/archive/`.

## Роли и оркестрация

- Use a single Antigravity agent for E01-E08. If orchestration is explicitly authorized, use only the built-in orchestrator; no nested teams.
- Если доступна согласованная схема ролей: **Sol** — основной оркестратор и принятие решений; **Luna** — поиск, чтение исходников/документации и независимое исследование; **Terra** — реализация, расчёты и тестирование. Подключай только роли, необходимые для текущей задачи; не допускай одновременного редактирования одних файлов.
- Перед каждым шагом сообщай владельцу рекомендуемую модель и reasoning effort. Для архитектуры, безопасности, updater и release acceptance выбирай сильнейшую доступную модель с High/Extra High; для ограниченных документационных и локальных задач достаточно Medium/High. Не выдумывай доступность модели в конкретном клиенте.
- Если оркестратор не нужен, используй одну обычную модель. Не дублируй работу ChatGPT: ChatGPT отвечает за постановку задач, архитектуру и независимую приёмку; владелец самостоятельно передаёт подготовленные промты выбранному агенту.

## Перед каждой задачей

1. Прочитай `AGENTS.md`, `ROADMAP.md`, `docs/DESIGN.md` и применимые документы. Для UI учитывай `docs/DESIGN.md`; для updater — `docs/auto-update.md` и `docs/offline-release.md`; для полного аудита — `docs/maintenance-audit.md` и `.agents/skills/mcp-app-audit/SKILL.md`.
2. Проверь `git status`, текущую ветку, HEAD/upstream, worktrees и релевантные PR/CI. Сверь версию `pyproject.toml`, тег и последний опубликованный GitHub Release. Сохрани все пользовательские изменения.
3. Не переключай ветку молча. Разработка в `dev`, приёмка через PR `dev → main`; временная ветка/worktree только при необходимости и с разрешения владельца. Не удаляй ветки/worktrees и не переписывай историю автоматически.
4. Для текущего поручения N10 + N11 + N13 являются одним разрешённым финальным циклом: не останавливайся для отдельных stage acceptance и не создавай промежуточные PR. Проведи одну итоговую комплексную приёмку после всего объёма.

## Выбор инструментов

| Инструмент / Skill | Использование | Ограничения |
|---|---|---|
| `mcp-app-audit` | Полный security/stability/release аудит | Сначала доказательства и воспроизведение; не выполнять полный аудит для маленькой правки |
| Ponytail | Минимальные безопасные изменения | Не упрощать обработку ошибок и проверки безопасности |
| Break UI | Стресс-тест worst-case UI данных | Только для затронутых экранов; не добавлять demo mode в продукт без требования |
| Graphify | Поиск связей и blast radius | Только локальный AST; индекс не заменяет чтение кода и тесты |
| UI/UX Pro Max | Проверка компактного PyQt6 UI и доступности | Не делать редизайн; docs/DESIGN.md и существующие theme tokens имеют приоритет |
| Context7 | Неизвестные API/библиотеки | Документация read-only; не отправлять секреты |
| SonarCloud | PR Quality Gate | Исправлять root cause; не ослаблять quality gate |
| GitHub / `gh` | Ветки, PR, CI, релизы | Не обходить branch protection; не публиковать без разрешения |
| Local MCP | Независимая проверка файлов/команд на Local | Не вызывать рекурсивно Antigravity через Antigravity |

Не подключай все Skills/MCP одновременно. Проверяй фактическую доступность нужного инструмента в текущем клиенте; конфигурация или кэш не доказывают live connection. Не устанавливай неизвестные плагины/пакеты без проверки источника и необходимости. Не используй MCP App builtin skill mcp-app-development для нативного PyQt6 приложения: он предназначен для интерактивных MCP Apps UI resources.

## Проверенная среда Antigravity на Local (2026-12-06)

- Verified CLI model: Orchestrator (Neon) (`gemini-pro-orchestrator-neon`; XHigh for complex delegated tasks). Desktop model availability and quota must be checked before launch.
- Verify the session execution mode and available tools before launch. Never bypass permission requests; no nested orchestration.
- Installed global skills: break-ui, emil-design-eng, graphify, impeccable, learn-taste, ponytail, ui-ux-pro-max, juice. Select only relevant skills and project mcp-app-audit. Note: `juice` should only be used during visual design sessions when authorized and attached; in current Desktop runtime Juice MCP is unattached (`BLOCKED`).
- Antigravity MCP config содержит sonarqube-cloud (read-only), context7, deft, supabase_media_atlas_dev, kompas_3d, solidworks и mathcad_prime; settings.json также содержит solidcraft. Для MCP App нужны только SonarCloud и Context7; Deft опционален. Supabase относится к Media Atlas, CAD MCP — к инженерным проектам; не вызывать и не перенастраивать их. Наличие записи в конфиге не подтверждает live connection.
- GitHub MCP в Antigravity config не обнаружен; GitHub CLI gh установлен. Перед операциями записи проверить gh auth status. Не выводить MCP headers, tokens, env values или secrets.
- Не менять глобальные настройки Antigravity, MCP config, инженерные MCP и другие проекты ради этой задачи.
## Выполнение и приёмка

- Реализуй минимальный согласованный scope. Сохраняй публичные MCP API, OAuth issuer isolation, токены, разрешения, пользовательские данные и Safe / Allowlist / Full Access. Не добавляй новые функции резервного копирования и не ослабляй security checks ради зелёных тестов.
- Сначала targeted checks (`powershell -NoProfile -ExecutionPolicy Bypass -File tools/verify_local.ps1 -Mode Targeted`), затем перед PR полный локальный gate (`tools/verify_local.ps1 -Mode Full`, и `-Mode Packaging`/`-Mode Updater` по scope) и релевантные Windows PR workflows в соответствии с изменением. Для реальных Windows, SSH, tunnel и GUI сценариев не подменяй live проверки моками; непроведённое отмечай `NOT_RUN`, недоступное — `BLOCKED`.
- Проверяй diff, ссылки, миграции и сохранность пользовательских данных. Обновляй `ROADMAP.md` и соответствующие документы только фактическими результатами. Не заявляй VERIFIED без доказательств.
- Для `Build` на `main` (`tools/require_transport_ci.py`) полный успешный same-repo PR `Transport CI` переиспользуется только при подтверждении run-bound артефактом `transport-ci-evidence`, совпадении номера PR, исторического `base_sha` и дерева (`git merge-tree --write-tree`), если на `main` нет отдельного ручного прогона; в остальных случаях требуется ручной `Transport` на точном SHA `main`. Release Signer `2d24f770` запускает verifier из точного main checkout; manual main CI обязателен только если допустимое эквивалентное PR evidence не доказано. Для текущего разрешённого цикла commit/push допускаются только в dev и только после интегрированной приёмки; создать ровно один итоговый PR dev → main. Merge, tag, official Build на main и release не разрешены без дополнительного поручения владельца.


## Current baseline and E-cycle

2026-12-07: PR #64 MERGED, main/dev baseline 0d673cee78eadcaf60c45a9dfe4524cf9b6b5242. Final PR head a6463f4fdae553411fc8e6537f5332e70dd99ac4, CI 47706191926 (all 3 Windows jobs PASS), SonarCloud PASS. N10/N11/N13 completed; N12 CANCELLED. Latest published v1.2.4; intermediate v1.3.0 publication skipped. Separate local portable built from merged commit, selftest and SHA256 PASS; local installer SKIP (ISCC absent). Official Build, production signing/publication and deferred live/physical checks NOT_RUN. E01-E08 PREPARED, implementation NOT_STARTED.
Read [canonical E-cycle](e-cycle-antigravity.md). Orchestrator (Neon) (`gemini-pro-orchestrator-neon`; XHigh for complex delegated tasks), single built-in orchestration layer, CLI only when authorized; no permission bypass. Juice MCP registered, OAuth/runtime and budget unverified. Use only relevant tools and synthetic briefs. Preserve CI evidence, security and release requirements. No changes to unrelated projects or global configs.

## Owner-approved Desktop session override (2026-12-07)
For E01-E08 only, the owner explicitly selects the existing MCP App project in Antigravity Desktop, native Orchestrator Gemini 4 Neon XHigh and Turbo (automatic command approvals). Desktop supports XHigh; the CLI orchestrator rejects --effort xhigh. This session permission choice supersedes earlier CLI approval/effort instructions, not the product security requirements. Restrict work to MCP App and ACP Connector dev trees. No unrelated project edits, secrets disclosure, paid Juice generation without consent, Git writes, production configuration, install, signing or release. ACP Connector security policy and MCP App access controls remain unchanged. Native Turbo is not an OS sandbox.
