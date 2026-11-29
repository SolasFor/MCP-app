# N06A — предварительный выбор технологий
2026-11-29. IN_PROGRESS. Публичные источники и локальная инвентаризация, не полный аудит исходников. Решения предварительные.
| Источник | Решение | Что проверить |
|---|---|---|
| [Tenacity](https://github.com/jd/tenacity) | REJECT как новая зависимость по умолчанию | В app/core/reconnect.py уже есть BackoffPolicy, jitter, max attempts, stable reset. N07 — усилить supervisor и cancel |
| [DeskMCP](https://github.com/edmen12/deskmcp) | INSPIRED | Apache-2.0 по публичным документам; lifecycle, клиентские политики, подпись |
| [ChatGPT Local Bridge](https://github.com/azuremgd/chatgpt-local-bridge) | INSPIRED | OAuth и Cloudflare diagnostics; проверить лицензию |
| [MCP DeskManager](https://github.com/Protime-it/mcp-deskmanager) | INSPIRED | Закрытый коммерческий код, только публичные идеи UX |
| [ASC Remote Hub](https://github.com/tornado909/asc-remote-hub) | INSPIRED | N10 capabilities, device lifecycle; лицензия не проверена |
| [Desktop Commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) | INSPIRED | MIT по LICENSE; процессы, файлы; не добавлять Node runtime без причины |
| [Windows-MCP](https://github.com/CursorTouch/Windows-MCP) | INSPIRED | MIT; текущий manifest требует Python 3.14+, проект >=3.12; UIA timeouts, pinned код и зависимости |
| [MCPHub](https://github.com/samanhappy/mcphub) / [MCPJungle](https://github.com/mcpjungle/MCPJungle) | INSPIRED | Apache-2.0/MPL-2.0 по публичным репозиториям; N09 routing, tool visibility/revoke, MPL file-level obligations |
| [Docker MCP Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/) | INSPIRED | Профили/каталог; Docker не обязателен |
| [OpenAI Tunnel](https://github.com/openai/tunnel-client) | INTEGRATE-кандидат после отдельного разрешения, вне N07 | Доступность, auth boundary, credentials, supply chain, без автоматического добавления маршрута/платного сервиса |
| [MCP Registry](https://github.com/modelcontextprotocol/registry) / [MCPB](https://github.com/modelcontextprotocol/mcpb) | INTEGRATE-кандидат N11 | API/manifest, provenance, ZIP traversal, hash/signature, permissions; каталог не гарантия безопасности |
| psutil / Paramiko / MCP SDK | USE существующие | N08/N10/N09: уже в requirements.txt, проверить lock и API |

## Gate
Для каждого кандидата закрепить commit/tag, дату, LICENSE/NOTICE, конкретные файлы, локальный аналог, угрозы и зависимости, Windows 10/11, Python >=3.12, PyInstaller, выигрыш; решение USE/INTEGRATE/PORT/INSPIRED/REJECT. Для PORT — атрибуция, совместимость лицензии MCP App, реестр заимствований. Корневой LICENSE/COPYING в tracked дереве не найден: не считать это разрешением, не менять лицензию без владельца. В docs/third-party-licenses.md фиксировать фактические зависимости. Не устанавливать и не запускать чужие компоненты на N06A. N07 — существующий lifecycle, N08 — psutil, N09 — единый enforcement, N10 — SSH/SFTP, N11 — Registry/MCPB.
