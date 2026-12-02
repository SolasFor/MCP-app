> **ARCHIVED — DO NOT EXECUTE (2026-12-02).** Historical material only; it does not define the current task, stage, model or executor. Use the current repository instructions in `AGENTS.md`, `ROADMAP.md`, `PROGRESS.md` and `docs/antigravity-workflow.md`.

# Croli / Claude Code — рабочий процесс
2026-11-29: Croli Desktop 0.0.19; CLI D:/Apps/Croli/resources/bin/x64/croli-cli.exe; agent claude_code enabled/installed. Smoke test MODEL_SMOKE_OK, effective model claude-opus-5.5, effort high, mode plan; permissions deny. Это подтверждает фактическую конфигурацию Croli, не независимую аттестацию upstream модели. Идентификатор с дефисом claude-opus-5-5 отклонён CLI.
- CLAUDE.md импортирует AGENTS.md. .claude/skills/mcp-app-audit/SKILL.md — адаптер существующего Skill, без дублирования исходника.
- Croli основной исполнитель; Antigravity резерв. Использовать один агент, plan для обзора, разрешения reads/deny или wait по задаче; не использовать allow/bypassPermissions по умолчанию. Не передавать секреты CLI.
- CLI: сначала status и agents; для проверки использовать --agent claude_code --model claude-opus-5.5 --effort high --mode plan --permissions deny --workspace <path> --no-stdin --prompt <text>. Для реализации — только после разрешения владельца, на согласованной ветке, с нормальными подтверждениями. Не использовать detach для обещаний фоновой работы.
- Глобальные Skills и MCP из Antigravity не считаются автоматически доступными Croli. Проверять наличие через интерфейс/документированные команды; Git/gh и локальные тесты предпочтительны. Не копировать токены и credential stores, не устанавливать пакеты без проверки источника и необходимости. Graphify локальный AST. UI/UX Pro Max найден в ~/.agents/skills, но доступность в Croli не подтверждена.
- N06B PR #43: CI четырёх проверок SUCCESS, независимая приёмка ещё не завершена. N07 только после merge и разрешения. GPL/LGPL и N02 production trust gates остаются блокерами публичного выпуска/автоустановки.

## N07 active baseline
N06B PR #43 merged d3c57fa, independent 40/40 targeted tests. Use feat/n07-connection-recovery-croli and CROLI_PROMPT.md. Owner explicitly authorized N07 implementation. For agent execution use normal permission prompts (wait), no bypass. Existing project audit adapter available; other global Skills/MCP availability still unverified. No merge/release or N08.
