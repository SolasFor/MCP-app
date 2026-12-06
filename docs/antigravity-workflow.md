# Antigravity — рабочий процесс MCP App

Основная среда разработки MCP App — Antigravity со встроенным Orchestrator. Репозиторий: `https://github.com/SolasFor/MCP-app`; локальный путь на Local: `D:\Coding\MCP App`. Этот документ описывает текущий процесс и заменяет исторические пошаговые планы N02–N07, которые перенесены в `docs/archive/`.

## Роли и оркестрация

- Используй встроенный Orchestrator Antigravity как единственный уровень оркестрации. Не подключай параллельно внешний оркестратор, Croli, Swarm или вложенные команды агентов без отдельного решения владельца.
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

- Antigravity 2.35.1 установлен и запущен. В model picker доступен Claude Opus 4.5 Preview; рекомендуемая модель для интегрированного цикла — Claude Opus 4.5 Preview с High/Deep Mode. Fallback — сильнейшая доступная Gemini Pro Preview. Доступность и квоты перепроверять в UI непосредственно перед запуском.
- Профиль Review / QA существует и настроен с planFirst=strict, deepMode=true, autoVerify=true. Для одного большого цикла использовать его либо Development с включённым Deep Mode; не запускать вложенную оркестрацию.
- Глобально установлены break-ui, emil-design-eng, graphify, impeccable, learn-taste, ponytail, ui-ux-pro-max. Для этого цикла подключать только проектный mcp-app-audit и по необходимости graphify, ponytail, ui-ux-pro-max, break-ui. Superpowers не установлен. Не загружать impeccable/learn-taste/emil-design-eng без конкретной UI-задачи.
- Antigravity MCP config содержит sonarqube-cloud (read-only), context7, deft, supabase_media_atlas_dev, kompas_3d, solidworks и mathcad_prime; settings.json также содержит solidcraft. Для MCP App нужны только SonarCloud и Context7; Deft опционален. Supabase относится к Media Atlas, CAD MCP — к инженерным проектам; не вызывать и не перенастраивать их. Наличие записи в конфиге не подтверждает live connection.
- GitHub MCP в Antigravity config не обнаружен; GitHub CLI gh установлен. Перед операциями записи проверить gh auth status. Не выводить MCP headers, tokens, env values или secrets.
- Не менять глобальные настройки Antigravity, MCP config, инженерные MCP и другие проекты ради этой задачи.
## Выполнение и приёмка

- Реализуй минимальный согласованный scope. Сохраняй публичные MCP API, OAuth issuer isolation, токены, разрешения, пользовательские данные и Safe / Allowlist / Full Access. Не добавляй новые функции резервного копирования и не ослабляй security checks ради зелёных тестов.
- Сначала targeted checks (`powershell -NoProfile -ExecutionPolicy Bypass -File tools/verify_local.ps1 -Mode Targeted`), затем перед PR полный локальный gate (`tools/verify_local.ps1 -Mode Full`, и `-Mode Packaging`/`-Mode Updater` по scope) и релевантные Windows PR workflows в соответствии с изменением. Для реальных Windows, SSH, tunnel и GUI сценариев не подменяй live проверки моками; непроведённое отмечай `NOT_RUN`, недоступное — `BLOCKED`.
- Проверяй diff, ссылки, миграции и сохранность пользовательских данных. Обновляй `ROADMAP.md` и соответствующие документы только фактическими результатами. Не заявляй VERIFIED без доказательств.
- Для `Build` на `main` (`tools/require_transport_ci.py`) полный успешный same-repo PR `Transport CI` переиспользуется только при подтверждении run-bound артефактом `transport-ci-evidence`, совпадении номера PR, исторического `base_sha` и дерева (`git merge-tree --write-tree`), если на `main` нет отдельного ручного прогона; в остальных случаях требуется ручной `Transport` на точном SHA `main`. Release Signer `2d24f770` запускает verifier из точного main checkout; manual main CI обязателен только если допустимое эквивалентное PR evidence не доказано. Для текущего разрешённого цикла commit/push допускаются только в dev и только после интегрированной приёмки; создать ровно один итоговый PR dev → main. Merge, tag, official Build на main и release не разрешены без дополнительного поручения владельца.

## Текущий baseline и ограничения

- Последний опубликованный релиз v1.2.4; PR #60–#63 merged. GitHub main/dev и Local dev: b9cc5ef2284f104b00377551166c8d12e94a09ae. До подготовки worktree clean; открытых PR нет; branch protection/rulesets отсутствуют.
- N10 + N11 + N13 разрешены как один интегрированный финальный цикл без промежуточных PR/приёмок. N12 visual automation CANCELLED; его остатки удаляются без удаления TaskManager, Backup/Updater, Security Admin API, N08 Telemetry/MetricsRegistry, Audit/logs, Browser Automation/System Monitor extensions и исторических schedule data.
- PR #63 Transport 47678660791, RC 47678660787, Signed Updater 47678660715, SonarCloud PASS. Исторический N04 timeout run 47657714242 остаётся на диагностике; official Build post-#63 NOT_RUN.
- Windows 10/11 — единственная продуктовая платформа и CI runner. Linux поддерживается как возможная удалённая SSH-цель N10, но Ubuntu product-test CI не добавлять. Ubuntu в offline release workflow — только криптографическая публикация.
- Updater: owner-pinned Ed25519 schema-v2 trust, expiry/key validity/revocation, anti-downgrade, SHA-256/size и signed exact-source rollback. Проверка/загрузка только по явному действию пользователя; фонового polling/download нет. Неподписанные обновления запрещены.
- Local root D:\Coding\MCP App: до подготовки clean; сохранить текущие правки документации. Работать только в dev, не в detached worktree; не удалять старые worktrees.

## Финальный цикл — актуальное задание
Читать [единый промт](final-cycle-antigravity.md) целиком. N10 → N11 → N13 без промежуточных PR/релизов. CI consolidation 5→3 с проверкой совместимости Signer; не запускать official Build до разрешённого merge. Локальные промежуточные commit допустимы, финальный push/PR только после независимой приёмки. Не менять глобальные настройки/старые worktrees. Skills mcp-app-audit, graphify, ponytail, UI/UX Pro Max, Break UI выборочно. CLI configured model Gemini 4 Hydrogen (High); desktop availability проверять в selector.
