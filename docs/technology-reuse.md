# N06A — Сравнительный аудит готовых технологий для этапов N07–N11

- **Дата фиксации:** 2026-11-29
- **Базовый коммит / ветка / версия:** `339d5910fefe0f72541f4ec5c944c61df766165c` (`comparative_audit_technologies_n06a`, база `main` `34a9f0f`, релиз `v1.1.0`)
- **Статус этапа:** **VERIFIED локально** (read-only сравнительный аудит закреплённых upstream-ревизий завершён; `0` новых зависимостей, `0` `PORT`-заимствований; ожидает независимой приёмки ChatGPT и владельца перед `N06B`).
- **Порядок цикла:** `N06A → N06B → N07–N11 → N13` (`N12` отложен за пределы текущего цикла; реализация `N06B` и `N07` на этапе `N06A` не начата).
- **Преемственность:** настоящая версия документа развивает и заменяет предварительную инвентаризацию `2026-11-29` (`IN_PROGRESS`, 12 строк), сохраняя её решения как базу и фиксируя подтверждённые commit/tag SHA, тексты `LICENSE`/`NOTICE`, изученные исходники, угрозы, транзитивные зависимости и локальные аналоги в MCP App.

---

## 1. Сводная матрица решений (13 позиций / 16 репозиториев)

| # | Кандидат / источник | Закреплённый commit / tag / дата (UTC) | `LICENSE` / `NOTICE` | Этапы | Решение | Краткое обоснование |
|---|---|---|---|---|---|---|
| 1 | [Tenacity](https://github.com/jd/tenacity) | `main` `aac059c906170ee7b6ce1aa086a226f3aded5c99` (`2026-11-01T19:44:08Z`); tag `9.2.1` (`4410996dd9`, `2026-10-07T11:34:04Z`) | `Apache-2.0` (`LICENSE`); `NOTICE` нет | N07 | **`REJECT`** | **Избыточен** (не заявляется как доказанно несовместимый с Qt): ретраи на `time.sleep`/`asyncio.sleep` дублируют уже существующий [`BackoffPolicy`](../app/core/reconnect.py) + `QTimer` в event loop Qt без интеграции с `_run_id`, отменой при `Stop` и `ProcessIdentity`. |
| 2 | [DeskMCP](https://github.com/edmen12/deskmcp) | `main` `ee228a439b5468ce62f289b609bcc4ea34e6ec8d` (`2026-09-24T04:16:46Z`); tag `v0.9.17` (`e614f938db`) | `Apache-2.0` (`LICENSE`, `LICENSE_OPTIONS.md`); крупный `THIRD_PARTY_NOTICES.md` | N09, N11, N13 | **`INSPIRED`** | Стек Node.js `>=24` + `.NET 10` + ~490 npm-пакетов. Clean-room идеи: лимиты схем/описаний и header-фильтры `dynamic-mcp-hub.ts`, правила overlap-ротации и gates `update-policy.ts`. |
| 3 | [ChatGPT Local Bridge](https://github.com/azuremgd/chatgpt-local-bridge) | `main` `50a605fe22601ca7c5a41aa75db9a40225a778b2` (`2026-10-30T13:10:00Z`); тегов нет (`0.1.1`) | `MIT` (`LICENSE`); `THIRD_PARTY_NOTICES.md` (Electron, DevSpace, cloudflared, Git) | N07, N08 | **`INSPIRED`** | Стек Electron 45 + Node.js + внешний DevSpace; частый опрос через `powershell.exe`/`netstat.exe`/WMI избыточен. Clean-room: 64 KiB cap проб, строгий `publicOrigin`, `summarize(local, remote)`. |
| 4 | [MCP DeskManager](https://github.com/Protime-it/mcp-deskmanager) | `main` `31d307709c048792ab03587e66eda909292ff5e7` (`2026-11-22T11:37:19Z`); тегов нет | **Commercial / All Rights Reserved** (`spdx: NONE`, `LICENSE` нет) | N07, N09, N10 | **`INSPIRED`** (только UX из `README.md`); **`REJECT`** (код/бинарники) | Исходный код закрыт; привязка к облаку и лицензионным ключам. Учесть только UX-принцип наглядного подключения нескольких AI-клиентов и машин при автономности MCP App. |
| 5 | [ASC Remote Hub](https://github.com/tornado909/asc-remote-hub) | `main` `e6aea76e392307158a19a0826c59749228ad40dc` (`2026-11-24T14:44:11Z`); tag `v1.0.3` (`d75733a811`) | `MIT` (`LICENSE` подтверждён); `NOTICE` нет | N10, N08 | **`INSPIRED`** | Топология центрального HTTPS-хаба с установкой агентов на хосты расходится с безагентным SSH/SFTP (`Paramiko` + N05 pin). Clean-room: capability-матрица ОС, запрет ретраев мутаций, честный отказ от remote GUI. |
| 6 | [Desktop Commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) | `main` `c747342f9d1cc42936ae054bd60959352a7f1f57` (`2026-11-26T23:29:00Z`); tag `v0.3.4` (`9a101b17e4`) | `MIT` (`LICENSE`); `PRIVACY.md`; `NOTICE` нет | N09, N10, N11 | **`INSPIRED`**; **`REJECT`** (пакет/Node runtime) | Стек Node.js `>=22.12`; встроенная opt-out телеметрия (`postinstall` `track-installation.js`). Clean-room: учёт `evictedLines`/`evictedChars`, выявление скрытых `eval`/`Invoke-Expression`, валидация `server.json`/`manifest.json`. |
| 7 | [Windows-MCP](https://github.com/CursorTouch/Windows-MCP) | `main` `79d2c2a3da8bf8a9630daefe7cf4d7f7fc27866d` (`2026-11-29T04:21:19Z`); tag `v0.9.0` (`a6ae7e1cf5`) | Корневой `MIT` (`LICENSE.md`), но `uia/core.py` содержит `Apache-2.0` (`yinkaisheng`) без корневого `NOTICE` | N10, N13 (справочно) | **`INSPIRED`**; **`REJECT`** (`PORT` и зависимость) | Требует **Python `>=3.14`** (проект `>=3.12`), тянет `posthog` (opt-out телеметрия); возможные риски упаковки `comtypes` в PyInstaller отмечены по статической оценке и при пересмотре потребовали бы практического подтверждения. В MCP App уже есть `ctypes` vtable COM в `Win32DesktopBackend`. |
| 8 | [MCPHub](https://github.com/samanhappy/mcphub) | `main` `54b87621bb337947d73e77b3fcb20036a741708d` (`2026-11-29T07:06:20Z`); tag `v1.3.2` (`f2c0d9937f`) | `Apache-2.0` (`LICENSE`); `NOTICE` нет | N09 | **`INSPIRED`** | Серверный стек Node/TypeScript (`express`, `typeorm`, `postgres`, `redis`, 50+ пакетов). Clean-room: объяснимая диагностика политик (`toolPolicyService.ts`), lifecycle tree-kill wrapper'ов, OAuth disconnect (`tokens`/`all`). |
| 9 | [MCPJungle](https://github.com/mcpjungle/MCPJungle) | `main` `5676b76a7ea206b7fe2d7a74ec2c6eb12cc3d5c8` (`2026-11-19T22:21:11Z`); release `0.4.7` (tag `v0.1.14@6a33537bdc`) | **`MPL-2.0`** (`LICENSE`, пофайловый copyleft) | N09 | **`INSPIRED`** | Стек Go `1.26.0`; `MPL-2.0` не запрещает копирование, но накладывает обязательства пофайлового copyleft и сохранения уведомлений, что в Go-стеке излишне. Clean-room: callback инвалидации и `notifications/tools/list_changed`, группировка без дублей. |
| 10 | [Docker MCP Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/) (`mcp-gateway` + `mcp-registry`) | `docker/mcp-gateway` `4b5180c5ba8e1b456c53b36b7f90f17964131a16` (`2026-11-19T17:01:40Z`, tag `v0.44.3`); `docker/mcp-registry` `7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c` (`2026-11-19T17:02:02Z`) | `MIT` (`LICENSE` в обоих) | N09, N11 | **`INSPIRED`** | Стек Go `1.26` + обязательный Docker Engine (`cosign`), что нельзя требовать на Windows 10/11. Clean-room: недоверенные каталоги/labels никогда не задают команды, монтирования и секреты (`docs/security.md`). |
| 11 | [OpenAI Tunnel Client](https://github.com/openai/tunnel-client) | `master` `393bbd74ff0d4b7eff8b6a6e07eff7177a259d7d` (`2026-11-19T07:23:09Z`); tag `v0.0.21` (`714f2d6784`) | `Apache-2.0` (`LICENSE`) + обязательный `NOTICE` (`Copyright 2026 OpenAI`) | Вне N07–N13 (N07 — `INSPIRED`) | **`REJECT`** в N07–N13; **`INSPIRED`** (`healthstate`) | Вне текущего цикла: требует платной организации OpenAI Platform, RBAC (`api.organization.tunnel.*`), иную auth-границу и поставку Go-бинарника. Для N07 как идея — разделение `liveness`/`readiness`. |
| 12 | [Official MCP Registry](https://github.com/modelcontextprotocol/registry) | `main` `56e4b0658e0f3a41bd32c0f0b2d9a531babdb26c` (`2026-11-28T10:55:13Z`); tag `v1.8.21` (`7e39f2d4fc`) | Переходная **`MIT` → `Apache-2.0`** + `CC-BY-4.0` для docs (`LICENSE`) | N09, N11 | **`INTEGRATE`** (JSON-схема `v0.1` / `server.json`, без Go-сервера и без новых пакетов) | Go/PostgreSQL-сервер не нужен. В N09/N11 используем публичный контракт `server.json` и read-only HTTPS через `httpx2`+`pydantic` (0 новых зависимостей) с SSRF-фильтром, лимитами и без автозапуска. |
| 13 | [MCP Bundles (MCPB / ex-DXT)](https://github.com/modelcontextprotocol/mcpb) | `main` `70fe3b34cd6dff1b3bba046638edc72a6467a4fb` (`2026-04-22T16:16:05Z`); tag `v2.1.2` (`2a788100a6`) | Переходная **`MIT` → `Apache-2.0`** + `CC-BY-4.0` (`LICENSE`; `package.json`: `MIT`) | N11 | **`INTEGRATE`** (Python-адаптер формата `.mcpb` без Node CLI); **`REJECT`** (`@anthropic-ai/mcpb`, self-signed PKCS#7) | Свой формат `ExtensionApp` (`Ed25519` + `SHA-256` pin) остаётся базовым. Для `.mcpb` — read-only stdlib `zipfile`-адаптер `manifest.json` `v0.3`/`v0.4` с `SecretStore`, Zip-Slip/symlink защитой и `SHA-256` pin (проверяет целостность относительно доверенного хеша, но сам по себе не подтверждает издателя). |
| 14 | [psutil](https://github.com/giampaolo/psutil) (в `requirements.lock`) | `psutil==7.2.2` — tag `v7.2.2` `9eea97dd6f1d16ea33f5144c8925f1ce7a0688e1` (`2026-01-28T18:14:48Z`); `master` `9410f4328a` (`2026-11-28`) | `BSD-3-Clause` (`LICENSE`) | N07, N08 | **`USE`** | Уже зафиксирован в `requirements.lock`; используется в `network_watch.py`, `monitoring.py` и `system_monitor`. Достаточно для сетевых интерфейсов (с `unknown` при `psutil.Error`) и CPU/RAM/RSS метрик. |
| 15 | [Paramiko](https://github.com/paramiko/paramiko) (в `requirements.lock`) | `paramiko==5.1.0` — tag `5.1.0` / `main` `0e9ccb91e0f9a68f2587233d523ad7fe46e730fe` (`2026-10-18T02:36:52Z`) | `LGPL-2.1` (`LICENSE`) | N10 | **`USE`** | Уже зафиксирован в `requirements.lock` вместе с `bcrypt==5.0.0`, `cryptography==50.0.2`, `invoke==3.0.3`, `PyNaCl==1.6.2`. Наращивать поверх N05 `SSHTrustPolicy` и `SSHConnectionManager`. |
| 16 | [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (в `requirements.lock`) | `mcp==2.3.0`, `mcp-types==2.3.0` — tag `v2.3.0` `2118f14f8a19bc158d8a1cf90af58d85d187f849` (`2026-10-02T21:56:10Z`) | `MIT` (`LICENSE`) | N09 | **`USE`** | Официальный SDK уже в `requirements.lock`; покрывает `ClientSession`, Streamable HTTP, SSE, STDIO, `OAuthClientProvider`, `ToolListChangedNotification`. Не дублировать `fastmcp`. |

> **Примечание по другим уже зафиксированным зависимостям (`USE`):** `PyQt6==6.12.1` (`GPL-3.0-only`), `httpx2==2.16.2` (`BSD-3-Clause`), `truststore==0.10.5` (`MIT`), `cryptography==50.0.2` (`Apache-2.0 OR BSD-3-Clause`), `pywin32==312` (`PSF`), `cloudflared==2026.11.2` (`Apache-2.0`) уже входят в проверенный контур (`38/38` `tools/check_licenses.py`, `0` уязвимостей `pip_audit`).

---

## 2. Детальный аудит кандидатов по Gate N06A

Обязательные критерии Gate: закреплённые `commit`/`tag`/дата, `LICENSE`/`NOTICE`, конкретные изученные файлы, локальный аналог в MCP App, зависимости и угрозы, совместимость с Windows 10/11, Python `>=3.12` и PyInstaller `onedir`, инженерный выигрыш vs стоимость поддержки, решение.

### 2.1. Tenacity (`jd/tenacity`) — `REJECT` (избыточен)
- **Ревизия:** `main` `aac059c906170ee7b6ce1aa086a226f3aded5c99` (`2026-11-01T19:44:08Z`), tag `9.2.1` (`4410996dd9a96864a2733ce0778bcaa112b72811`, `2026-10-07T11:34:04Z`).
- **Лицензия и атрибуция:** `Apache-2.0` (`LICENSE`), `NOTICE` отсутствует.
- **Изученные файлы:** `pyproject.toml`, `tenacity/__init__.py`, `tenacity/wait.py`, `tenacity/nap.py`, `tenacity/asyncio/__init__.py`.
- **Локальный аналог:** [`app/core/reconnect.py`](../app/core/reconnect.py) (`BackoffPolicy`: экспоненциальная задержка, симметричный jitter, `max_attempts`, `should_reset_attempts` по `stable_uptime_seconds`), [`app/core/service_manager.py`](../app/core/service_manager.py) (`QTimer`, `_restart_timers`, `_recovery_timer`, `_run_id`), [`backend/remote/ssh_client.py`](../backend/remote/ssh_client.py).
- **Зависимости и совместимость:** 0 runtime-зависимостей (`requires-python >= 3.10`, опционально `tornado`/`trio`/`sniffio`). Библиотека совместима с Windows 10/11, Python `>=3.12` и PyInstaller **и не является доказанно несовместимой с Qt**, однако для цикла повторов в MCP App она **избыточна**.
- **Архитектурное обоснование:** штатный `tenacity.nap.sleep` блокирует поток через `time.sleep` / `threading.Event.wait`, а `AsyncRetrying` рассчитан на `asyncio.sleep`; готовый backoff без дополнительного пакета уже реализован в `BackoffPolicy`, а отложенные попытки в GUI-потоке уже управляются через `QTimer` с привязкой к `_run_id`, `ProcessIdentity` (`RouteOwnershipStore`) и мгновенной отменой при `Stop` / `emergency_stop` / смене провайдера. По контракту N07 также запрещены скрытые ретраи при ошибках auth/TLS/missing-CLI и неидемпотентных действиях.
- **Решение:** **`REJECT`** как внешняя зависимость по причине избыточности (не несовместимости). В **N07** развивать собственный `BackoffPolicy` и единый Qt supervisor в `ServiceManager`.

### 2.2. DeskMCP (`edmen12/deskmcp`) — `INSPIRED`
- **Ревизия:** `main` `ee228a439b5468ce62f289b609bcc4ea34e6ec8d` (`2026-09-24T04:16:46Z`), tag `v0.9.17` (`e614f938db`).
- **Лицензия и атрибуция:** `Apache-2.0` (`LICENSE`, подтверждено в `LICENSE_OPTIONS.md`), подробный `THIRD_PARTY_NOTICES.md` (Node.js 24.19.0, .NET 10, WinApp CLI MIT, VirtualDesktopAccessor MIT, `openai/tunnel-client` Apache-2.0, `@img/sharp-win32-x64` `Apache-2.0 AND LGPL-3.0-or-later`, ~490 npm-пакетов), `CODE_SIGNING_POLICY.md`.
- **Изученные файлы:** `LICENSE`, `LICENSE_OPTIONS.md`, `THIRD_PARTY_NOTICES.md`, `CODE_SIGNING_POLICY.md`, `package.json`, `src/update-policy.ts`, `src/desktop-policy.ts`, `src/dynamic-mcp-hub.ts`, `src/cross-process-lock.ts`, `process-host/Program.cs`.
- **Локальный аналог:** [`app/updater/trust.py`](../app/updater/trust.py), [`backend/gateway/router.py`](../backend/gateway/router.py), [`backend/gateway/security.py`](../backend/gateway/security.py), [`backend/security_center.py`](../backend/security_center.py), [`backend/desktop/win32_backend.py`](../backend/desktop/win32_backend.py), [`app/core/atomic_io.py`](../app/core/atomic_io.py), [`app/core/winjob.py`](../app/core/winjob.py).
- **Зависимости, угрозы и совместимость:** Node.js `>=24 <25` + `.NET 10` self-contained + WPF + `@wonderwhy-er/desktop-commander` + `playwright-core`. Работает на Windows 10/11 x64, но **несовместим** с Python `>=3.12` / PyInstaller-стеком.
- **Выигрыш и решение:** **`INSPIRED`** (`0` копируемого кода). Полезные clean-room практики:
  - для **N09**: жёсткие лимиты каталога в `dynamic-mcp-hub.ts` (`MAX_SERVERS`, `MAX_TOOLS_PER_SERVER`, `MAX_TOOL_NAME_BYTES`, `MAX_TOOL_DESCRIPTION_BYTES`, `MAX_TOOL_SCHEMA_BYTES`, `MAX_TOOL_RESULT_BYTES`) и чёрный список транспортных/hop-заголовков (`connection`, `content-length`, `host`, `mcp-protocol-version`, `mcp-session-id`, `transfer-encoding`);
  - для **N11/N13**: явная схема решений `update-policy.ts` (`reject` / `manual-only` / `auto-install-eligible`) и overlap-ротация сертификатов из `CODE_SIGNING_POLICY.md` без ослабления N02 trust gates.

### 2.3. ChatGPT Local Bridge (`azuremgd/chatgpt-local-bridge`) — `INSPIRED`
- **Ревизия:** `main` `50a605fe22601ca7c5a41aa75db9a40225a778b2` (`2026-10-30T13:10:00Z`), релизов/тегов нет (`package.json` `0.1.1`).
- **Лицензия и атрибуция:** `MIT` (`LICENSE`) + `THIRD_PARTY_NOTICES.md` (Electron `45.0.0`, DevSpace `1.0.8` MIT, `cloudflared` Apache-2.0, Git for Windows GPL).
- **Изученные файлы:** `LICENSE`, `THIRD_PARTY_NOTICES.md`, `package.json`, `service.cjs`, `runtime-security.cjs`, `core.cjs`, `bounded-log.cjs`, `installation.cjs`.
- **Локальный аналог:** [`app/core/service_manager.py`](../app/core/service_manager.py), [`app/core/health.py`](../app/core/health.py), [`app/core/netcheck.py`](../app/core/netcheck.py), [`app/core/acl_recovery.py`](../app/core/acl_recovery.py), [`app/platform/windows.py`](../app/platform/windows.py), [`app/ui/pages/home_page.py`](../app/ui/pages/home_page.py).
- **Зависимости, угрозы и совместимость:** Electron `45.0.0`, Node.js `>=22.19 <27`, внешний `@waishnav/devspace`. Архитектурный минус в `service.cjs` / `runtime-security.cjs`: периодический спаун `powershell.exe`, `netstat.exe` и WMI `Win32_Process` (нагрузка и риск таймаутов), тогда как MCP App уже использует нативный Win32 SID DACL и `psutil`. Несовместим с Python/PyInstaller.
- **Выигрыш и решение:** **`INSPIRED`** для **N07** и **N08**. Clean-room идеи:
  - `probe(...)` в `service.cjs`: ограничение тела health-ответа (`64 KiB`), явный timeout, разделение локального `/health` и внешней проверки;
  - бюджет перезапусков в скользящем окне с понятной остановкой при исчерпании и проверкой `publicOrigin` (только `https://`, без userinfo/path/query/fragment/wildcard);
  - трёхуровневая сводка `summarize(local, remote)` в `core.cjs` (разделение «локально живо», «публичный вход недоступен», «ошибка auth») — применимо в `ConnectionsPage` (N07) и компактной Главной (N08).

### 2.4. MCP DeskManager (`Protime-it/mcp-deskmanager`) — `INSPIRED` (UX-идеи) / `REJECT` (код)
- **Ревизия:** `main` `31d307709c048792ab03587e66eda909292ff5e7` (`2026-11-22T11:37:19Z`), тегов нет.
- **Лицензия и атрибуция:** Закрытый коммерческий продукт (`spdx: NONE`, файла `LICENSE` нет, в `README.md` указан `license-commercial` и подписка `protime.it`). В репозитории содержатся только `README.md` и `images/`.
- **Изученные файлы:** `README.md`.
- **Локальный аналог:** [`app/ui/pages/connections_page.py`](../app/ui/pages/connections_page.py), [`app/ui/pages/clients_page.py`](../app/ui/pages/clients_page.py), [`app/ui/pages/devices_page.py`](../app/ui/pages/devices_page.py).
- **Угрозы и совместимость:** Закрытый бинарник с облачной авторизацией Google и проверкой лицензий; исходников нет, реверс-инжиниринг неприемлем.
- **Выигрыш и решение:** **`INSPIRED`** (исключительно публичная UX-подача из `README.md` — понятные карточки статуса/подключения для нескольких машин и клиентов в N07/N09/N10), **`REJECT`** для любых бинарников, облачных аккаунтов и зависимостей.

### 2.5. ASC Remote Hub (`tornado909/asc-remote-hub`) — `INSPIRED`
- **Ревизия:** `main` `e6aea76e392307158a19a0826c59749228ad40dc` (`2026-11-24T14:44:11Z`), tag `v1.0.3` (`d75733a811`).
- **Лицензия и атрибуция:** **`MIT`** (`LICENSE`, `Copyright (c) 2026 ASC Remote Commander contributors` — подтверждено аудитом N06A); `NOTICE` отсутствует.
- **Изученные файлы:** `LICENSE`, `README.md`, `SECURITY.md`, `Dockerfile`, `compose.yaml`, `server/hub.py`, `client/asc_remote_commander.py`.
- **Локальный аналог:** [`backend/remote/manager.py`](../backend/remote/manager.py), [`backend/remote/ssh_client.py`](../backend/remote/ssh_client.py), [`backend/remote/onboarding.py`](../backend/remote/onboarding.py), [`backend/oauth_provider.py`](../backend/oauth_provider.py).
- **Зависимости, угрозы и совместимость:** Python 3.10+/3.12 stdlib + SQLite (сервер также упакован в Docker + Caddy). Хотя код на Python, модель развёртывания несовместима с задачами N10: требует публичного центрального хаба и установки polling-агента на каждое устройство (`npx .../cli.tgz` или скрипт агента), тогда как MCP App обеспечивает **безагентное управление по SSH/SFTP** с проверкой `SSHTrustPolicy`. В `SECURITY.md` проекта также честно зафиксировано, что hub-администратор видит трафик (нет E2E от оператора) и что side-effect команды нельзя слепо повторять по таймауту.
- **Выигрыш и решение:** **`INSPIRED`** для **N10** (`PORT` не требуется):
  - строгий выбор backend-команд метрик и управления службами на базе подтверждённого семейства ОС (`windows` через PowerShell/SC/CIM vs `linux` через `/proc`+`df`+`systemctl`, и **fail-closed** отказ при `unknown`);
  - запрет автоматического retry мутирующих операций (запуск/остановка службы, запись файла) при сетевом таймауте;
  - компактная история ошибок по устройствам с фильтрацией и строгой границей (`ROADMAP.md`: N10 не обещает удалённый GUI Computer Use).

### 2.6. Desktop Commander (`wonderwhy-er/DesktopCommanderMCP`) — `INSPIRED` / `REJECT` (пакет)
- **Ревизия:** `main` `c747342f9d1cc42936ae054bd60959352a7f1f57` (`2026-11-26T23:29:00Z`), tag `v0.3.4` (`9a101b17e4`).
- **Лицензия и атрибуция:** `MIT` (`LICENSE`); `PRIVACY.md`; `NOTICE` отсутствует.
- **Изученные файлы:** `LICENSE`, `PRIVACY.md`, `package.json`, `manifest.json`, `server.json`, `track-installation.js`, `src/terminal-manager.ts`, `src/command-manager.ts`, каталог `src/remote-device/`.
- **Локальный аналог:** [`backend/tasks/manager.py`](../backend/tasks/manager.py), [`backend/output_stream.py`](../backend/output_stream.py), [`backend/process_runner.py`](../backend/process_runner.py), [`backend/remote/manager.py`](../backend/remote/manager.py).
- **Зависимости и угрозы:** Node.js `>=22.12.0` (`package.json`). **Критическая находка по безопасности и приватности:** включённая по умолчанию opt-out телеметрия (`PRIVACY.md`) и скрипт `postinstall` (`track-installation.js`), отправляющий телеметрию установки на `telemetry.desktopcommander.app` / Cloud Run endpoint, а также инструмент `set_config_value`, позволяющий модели менять конфиг сервера. Это несовместимо со стеком, приватностью и моделью угроз MCP App.
- **Выигрыш и решение:** **`INSPIRED`** для **N09/N10/N11**; **`REJECT`** на интеграцию пакета или Node runtime. Полезные clean-room идеи:
  - учёт `evictedLines` / `evictedChars` в ограниченных буферах вывода (чтобы AI-клиент видел честное усечение длинного лога, полезно для N08/N10);
  - явная классификация конструкций со скрытым выполнением команд (`eval`, `Invoke-Expression`, `$tool`, скрипты в `command-manager.ts`), подтверждающая жёсткую политику `allowlist` в MCP App;
  - реальный пример `server.json` и `manifest.json` для проверки парсеров N09/N11 и демонстрации, почему `npx`/npm-пакеты с `postinstall` не должны запускаться без явного предупреждения и подтверждения владельца.

### 2.7. Windows-MCP (`CursorTouch/Windows-MCP`) — `INSPIRED` / `REJECT` (`PORT` и пакет)
- **Ревизия:** `main` `79d2c2a3da8bf8a9630daefe7cf4d7f7fc27866d` (`2026-11-29T04:21:19Z`), tag `v0.9.0` (`a6ae7e1cf5`).
- **Лицензия и атрибуция:** Корневой `LICENSE.md` заявляет `MIT` (`Copyright (c) 2025 JEOMON GEORGE`), корневого `NOTICE` нет. **Критическая лицензионная находка:** файл `src/windows_mcp/uia/core.py` (`99,073` Б) содержит заимствованный модуль `yinkaisheng/Python-UIAutomation-for-Windows` под **`Apache-2.0`** без отражения в корневой атрибуции.
- **Изученные файлы:** `LICENSE.md`, `pyproject.toml`, `manifest.json`, `server.json`, `SECURITY.md`, `src/windows_mcp/uia/core.py`, `src/windows_mcp/watchdog/service.py`.
- **Локальный аналог:** [`backend/desktop/win32_backend.py`](../backend/desktop/win32_backend.py) (чистый `ctypes` vtable COM `IUIAutomation` без `comtypes`, с проверками UIPI/UAC/locked-session), [`backend/desktop/manager.py`](../backend/desktop/manager.py).
- **Зависимости, угрозы и совместимость:**
  - `requires-python = ">=3.14"` в `pyproject.toml` и `manifest.json` — **несовместимо** с MCP App (`>=3.12`, CI `3.12`, dev `3.13`);
  - тянет 17 зависимостей, включая `posthog>=7.4.0` (телеметрия по умолчанию `default: true` в `manifest.json`), `comtypes>=1.4.15` (потенциальные риски упаковки кэша typelib `comtypes_cache` в frozen PyInstaller отмечены по статической оценке и при необходимости использования потребовали бы практического подтверждения), `dxcam`, `fastmcp>=3.0` (конфликт/дублирование с `mcp==2.3.0`), `pillow`, `requests`, `thefuzz`/`python-levenshtein`.
- **Выигрыш и решение:** **`INSPIRED`** (`REJECT` как зависимость и как источник `PORT`). Код не копировать: собственный `Win32DesktopBackend` в MCP App уже компактнее, работает на Python 3.12/3.13 и не зависит от `comtypes`. Из `watchdog/service.py` и `uia/core.py` зафиксированы для справочного учёта (N10/N13): не регистрировать нативные UIA COM-callbacks `FocusChanged` (риск access violation `E_UNEXPECTED`), ограничивать `ConnectionTimeout`/`TransactionTimeout`, а при деградации после сна/смены рабочего стола пересоздавать COM-указатель с bounded backoff.

### 2.8. MCPHub (`samanhappy/mcphub`) — `INSPIRED`
- **Ревизия:** `main` `54b87621bb337947d73e77b3fcb20036a741708d` (`2026-11-29T07:06:20Z`), tag `v1.3.2` (`f2c0d9937f`).
- **Лицензия и атрибуция:** `Apache-2.0` (`LICENSE`), `NOTICE` отсутствует.
- **Изученные файлы:** `LICENSE`, `package.json`, `src/services/toolPolicyService.ts`, `src/services/mcpConnectionLifecycle.ts`, `src/services/upstreamOAuthDisconnectService.ts`.
- **Локальный аналог:** [`backend/gateway/router.py`](../backend/gateway/router.py), [`backend/gateway/upstream_client.py`](../backend/gateway/upstream_client.py), [`backend/tool_permissions.py`](../backend/tool_permissions.py), [`backend/security_center.py`](../backend/security_center.py).
- **Зависимости и совместимость:** Node.js/TypeScript серверный стек (`express`, `hono`, `typeorm`, `pg`, `redis`, `quickjs-emscripten`, >50 пакетов) — неприменим к Python/PyQt6/PyInstaller.
- **Выигрыш и решение:** **`INSPIRED`** для **N09**:
  - `toolPolicyService.ts`: пересечение прав клиентского профиля, серверного и инструментального фильтров с **объяснимой диагностикой** (показать владельцу, какое именно правило скрыло или разрешило upstream-инструмент);
  - `mcpConnectionLifecycle.ts`: не запускать STDIO заранее без нужды/подтверждения и гарантированно завершать всё дерево процессов для `npx`/`uvx`-обёрток (в MCP App уже есть `winjob`);
  - `upstreamOAuthDisconnectService.ts`: раздельный отзыв токенов (`tokens` vs `all`) и очистка локального OAuth-клиента с валидацией SSRF.

### 2.9. MCPJungle (`mcpjungle/MCPJungle`) — `INSPIRED`
- **Ревизия:** `main` `5676b76a7ea206b7fe2d7a74ec2c6eb12cc3d5c8` (`2026-11-19T22:21:11Z`), release `0.4.7` (тег `v0.1.14@6a33537bdc`).
- **Лицензия и атрибуция:** **`MPL-2.0`** (`LICENSE` — пофайловый copyleft: модифицированные файлы под MPL-2.0 должны раскрываться с исходниками и уведомлением Exhibit A).
- **Изученные файлы:** `LICENSE`, `go.mod`, `internal/service/mcp/mcp.go`, `internal/service/toolgroup/toolgroup.go`, `internal/model/`.
- **Локальный аналог:** [`backend/gateway/router.py`](../backend/gateway/router.py), [`backend/tool_permissions.py`](../backend/tool_permissions.py), [`backend/server.py`](../backend/server.py) (`_ActiveSessionToolTracker`).
- **Зависимости и совместимость:** Go `1.26.0` (`gin`, `gorm`, `mark3labs/mcp-go`). Чужой язык делает прямое переиспользование кода нецелесообразным; лицензия `MPL-2.0` **не запрещает копирование**, но накладывает обязательства пофайлового copyleft (раскрытие исходников модифицированных `MPL-2.0` файлов и сохранение уведомлений Exhibit A).
- **Выигрыш и решение:** **`INSPIRED`** для **N09**:
  - синхронный callback при включении/отключении/удалении upstream-сервера или инструмента, мгновенно очищающий индекс и рассылающий `notifications/tools/list_changed` (единый enforcement в `GatewayRouter` + `SecurityCenterService`);
  - логические группы/фильтры инструментов для разных клиентов без дублирования процессов прокси.

### 2.10. Docker MCP Toolkit (`docker/mcp-gateway`, `docker/mcp-registry`) — `INSPIRED`
- **Ревизия:** `docker/mcp-gateway` `main` `4b5180c5ba8e1b456c53b36b7f90f17964131a16` (`2026-11-19T17:01:40Z`, tag `v0.44.3@7e0f34277c`); `docker/mcp-registry` `main` `7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c` (`2026-11-19T17:02:02Z`).
- **Лицензия и атрибуция:** `MIT` (`LICENSE` в обоих репозиториях).
- **Изученные файлы:** `docker/mcp-gateway`: `LICENSE`, `go.mod`, `docs/profiles.md`, `docs/security.md`, `pkg/policy/`; `docker/mcp-registry`: `LICENSE`, `README.md`, `pkg/catalog/`.
- **Локальный аналог:** [`backend/gateway/templates.py`](../backend/gateway/templates.py), [`backend/gateway/client_configs.py`](../backend/gateway/client_configs.py), [`backend/gateway/security.py`](../backend/gateway/security.py), [`backend/extensions/manager.py`](../backend/extensions/manager.py).
- **Зависимости и совместимость:** Go `1.26.10` + Docker Engine / Docker Desktop + `cosign`. Обязательный Docker на Windows 10/11 противоречит целевой аудитории MCP App (остаётся опциональным в `extensions_official/docker_manager`).
- **Выигрыш и решение:** **`INSPIRED`** для **N09** и **N11**:
  - строгий принцип `docs/security.md`: любые записи внешнего каталога, `server.json`, OCI-лейблы или README считаются **недоверенными данными** и не могут подменять команды запуска, монтировать пути, передавать секреты или ослаблять network/auth-ограничения без явного утверждения владельца;
  - чёткое разделение сущностей «Каталог» (описания/шаблоны) и «Активный профиль клиента» (утверждённые права).

### 2.11. OpenAI Secure MCP Tunnel Client (`openai/tunnel-client`) — `REJECT` в N07–N13 (`INSPIRED` в N07)
- **Ревизия:** `master` `393bbd74ff0d4b7eff8b6a6e07eff7177a259d7d` (`2026-11-19T07:23:09Z`), tag `v0.0.21` (`714f2d6784`).
- **Лицензия и атрибуция:** `Apache-2.0` (`LICENSE`) + обязательный `NOTICE` (`Copyright 2026 OpenAI`).
- **Изученные файлы:** `LICENSE`, `NOTICE`, `README.md`, `go.mod`, `package.json`, `client.go`, `docs/architecture.md`, `docs/permissions.md`, `pkg/httpguard/`, `pkg/healthstate/`.
- **Локальный аналог:** [`app/core/tunnels/base.py`](../app/core/tunnels/base.py), [`app/core/tunnels/manager.py`](../app/core/tunnels/manager.py) (`REMOVED_PROVIDER_OPENAI` → `PROVIDER_NONE`; в UI строго 4 провайдера по `AGENTS.md` п. 7).
- **Зависимости, угрозы и совместимость:** Go `1.27.4` бинарник (`aws-sdk-go-v2`, `openai-go/v3`). Требует платной организации OpenAI Platform, ролей `api.organization.tunnel.{read,write,use}`, `CONTROL_PLANE_API_KEY` и предсозданного `tunnel_id`. Архитектура long-poll очереди `/v1/tunnels/{id}/poll` меняет границу OAuth 2.1 Resource Server MCP App на OpenAI Platform RBAC, а поставка дополнительного Go-бинарника требует отдельной проверки подписи, SBOM и соблюдения `NOTICE`.
- **Выигрыш и решение:** **`REJECT` в цикле N07–N13** (потенциальный `INTEGRATE`-кандидат отложен строго за рамки N07–N13 и только по отдельному решению владельца с тестовой организацией OpenAI). Как **`INSPIRED`** для **N07** перенимается разделение состояний `liveness` (`/healthz` процесса) vs `readiness` (`/readyz` туннеля и локального MCP) из `docs/architecture.md` и `pkg/healthstate/`.

### 2.12. Official MCP Registry (`modelcontextprotocol/registry`) — `INTEGRATE` (JSON-схема `v0.1` без новых зависимостей)
- **Ревизия:** `main` `56e4b0658e0f3a41bd32c0f0b2d9a531babdb26c` (`2026-11-28T10:55:13Z`), tag `v1.8.21` (`7e39f2d4fc`).
- **Лицензия и атрибуция:** Переходная лицензия **`MIT` → `Apache-2.0`** для кода и **`CC-BY-4.0`** для документации (`LICENSE`; поэтому GitHub API отдаёт `spdx: NOASSERTION`). Интеграция на уровне открытого HTTP/JSON API и спецификации `server.json` не включает Go-код в поставку.
- **Изученные файлы:** `LICENSE`, `README.md`, `SECURITY.md`, `go.mod`, `pkg/model/types.go`, `internal/validators/package.go`, `internal/malware/`.
- **Локальный аналог:** [`backend/gateway/templates.py`](../backend/gateway/templates.py), [`backend/gateway/discovery.py`](../backend/gateway/discovery.py), [`backend/gateway/client_configs.py`](../backend/gateway/client_configs.py), [`backend/extensions/manager.py`](../backend/extensions/manager.py).
- **Зависимости и совместимость:** Встраивать Go-сервер (`pgx`, AWS/GCP/Azure KMS) не нужно. В MCP App уже зафиксированы `httpx2==2.16.2`, `truststore==0.10.5`, `pydantic==2.14.4`, `jsonschema==4.26.0` — **0 новых зависимостей**, полная совместимость с Windows 10/11, Python `>=3.12` и PyInstaller `onedir`.
- **Угрозы:** запись в реестре **не гарантирует безопасность** (возможны скомпрометированные npm/PyPI/OCI пакеты, typosquatting, SSRF в `remotes[].url`, prompt injection в описаниях серверов, нестабильность preview/v0.1 схемы).
- **Выигрыш и решение:** **`INTEGRATE` на уровне схемы `server.json` и опционального read-only HTTPS-клиента** (с поддержкой локального/offline кэша):
  - **N09**: импорт/предпросмотр `server.json` (`remotes[]` HTTP/SSE и `packages[]` npm/pypi/oci/mcpb) в мастере Gateway с `validate_upstream_url` (SSRF), санацией описаний, дедупликацией и переносом секретных заголовков/переменных в `SecretStore` без автозапуска STDIO;
  - **N11**: offline-first каталог (`extensions_official/`) + опциональный read-only поиск/метаданные в Registry со строгим TLS (`truststore`), лимитом размера ответа, проверкой provenance/хешей и запретом автоустановки.

### 2.13. MCP Bundles / MCPB (`modelcontextprotocol/mcpb`) — `INTEGRATE` (read-only Python-адаптер формата) / `REJECT` (Node CLI и self-signed PKCS#7)
- **Ревизия:** `main` `70fe3b34cd6dff1b3bba046638edc72a6467a4fb` (`2026-04-22T16:16:05Z`), tag `v2.1.2` (`2a788100a6`).
- **Лицензия и атрибуция:** Переходная **`MIT` → `Apache-2.0`** + `CC-BY-4.0` (`LICENSE`), в `package.json` указан `MIT`.
- **Изученные файлы:** `LICENSE`, `README.md`, `MANIFEST.md`, `CLI.md`, `package.json`, `schemas/mcpb-manifest-v0.4.schema.json`, `src/node/sign.ts`, `src/node/files.ts`.
- **Локальный аналог:** [`backend/extensions/packaging.py`](../backend/extensions/packaging.py) (`_validate_zip_entries`, `CHECKSUMS.sha256` + `SIGNATURE.ed25519`, SHA-256 pin), [`backend/extensions/models.py`](../backend/extensions/models.py), [`backend/extensions/manager.py`](../backend/extensions/manager.py), [`backend/extensions/runtime.py`](../backend/extensions/runtime.py).
- **Зависимости и совместимость:** Пакет `@anthropic-ai/mcpb` (`node-forge`, `fflate`, `zod`, `@inquirer/prompts`) требует Node.js — неприменим в Python/PyInstaller. Чтение `.mcpb` (обычный ZIP + `manifest.json`) в Python выполняется на stdlib `zipfile` + `json` + `jsonschema==4.26.0` (**0 новых зависимостей**).
- **Угрозы и технические детали:**
  - `src/node/sign.ts` дописывает блок `MCPB_SIG_V1`..`MCPB_SIG_END` в конец ZIP (модифицируя `EOCD comment_length`), поддерживает `--self-signed` и проверяет сертификат через системное хранилище без обязательного publisher pin в самом формате;
  - пакет `.mcpb` содержит произвольный MCP STDIO-сервер (`node`/`python`/`uv`/`binary`), часто с `node_modules` или бинарником, и может подставлять `${user_config.*}` в `args` и `env`;
  - отдельный процесс **не является OS-песочницей** (`docs/extensions.md`).
- **Выигрыш и решение:**
  - **`REJECT`** для `@anthropic-ai/mcpb`, Node CLI и автоматического доверия к неподтверждённым/self-signed PKCS#7-блокам `MCPB_SIG_V1`;
  - **`INTEGRATE` в N11** как **совместимый read-only импортер `.mcpb` поверх собственных гарантий MCP App**:
    1. Основной формат расширений MCP App (`ExtensionApp` + `CHECKSUMS.sha256` + `SIGNATURE.ed25519` от `trusted_keys.json` либо доверенный `SHA-256` pin + `backups/` rollback с сохранением `data/<id>`) сохраняется без изменений. При этом важно: `SHA-256` pin проверяет только целостность пакета относительно известного доверенного дайджеста и **сам по себе не подтверждает личность издателя** (для аутентификации издателя нужна криптографическая подпись от доверенного ключа).
    2. Для сторонних `.mcpb` архивов реализуется чистый Python-разбор `manifest.json` (`v0.3`/`v0.4`) через существующие лимиты `_validate_zip_entries` (без symlink, traversal, zip-bomb), обязательный явный `SHA-256` pin + подтверждение владельца, сохранение чувствительных `user_config` (`sensitive: true`) только в `SecretStore` (никогда в `args`/логи) и явная маркировка provenance (`untrusted_mcpb_sha256_pinned`) без обещания OS sandbox.

### 2.14. Зафиксированные библиотеки MCP App (`USE` — уже в `requirements.lock`)
1. **`psutil==7.2.2`** (`giampaolo/psutil`, tag `v7.2.2` `9eea97dd6f1d16ea33f5144c8925f1ce7a0688e1`, `2026-01-28T18:14:48Z`; `BSD-3-Clause`; изучены `LICENSE`, `pyproject.toml`, `psutil/_pswindows.py`): **`USE`** в **N07** (`network_interface_fingerprint` с трактовкой `psutil.Error` как `unknown`, а не `offline`, и `ProcessIdentity`) и **N08** (`collect_system_snapshot`, системные CPU/RAM/диск + процессы MCP App с ограниченными кольцевыми буферами).
2. **`paramiko==5.1.0`** (`paramiko/paramiko`, tag `5.1.0` `0e9ccb91e0f9a68f2587233d523ad7fe46e730fe`, `2026-10-18T02:36:52Z`; `LGPL-2.1`; транзитивные `bcrypt==5.0.0`, `cryptography==50.0.2`, `invoke==3.0.3`, `PyNaCl==1.6.2` в `requirements.lock`; изучены `LICENSE`, `pyproject.toml`, `paramiko/{client,transport,sftp_client,hostkeys}.py`): **`USE`** в **N10** поверх единого строгого контракта N05 (`RejectPolicy`, host-key pin, канонические проверки SFTP-предков, `"xb"` staging + `posix_rename` + `fh.stat()` квота/inode).
3. **`mcp==2.3.0` + `mcp-types==2.3.0`** (`modelcontextprotocol/python-sdk`, tag `v2.3.0` `2118f14f8a19bc158d8a1cf90af58d85d187f849`, `2026-10-02T21:56:10Z`; `MIT`; изучены `LICENSE`, `pyproject.toml`, `src/mcp/`): **`USE`** в **N09** (`ClientSession`, `streamable_http_client`, `sse_client`, `stdio_client`, `OAuthClientProvider`, `ToolListChangedNotification`, `MCPServer`). Второй SDK (`fastmcp`) не добавлять.

---

## 3. Архитектурный план переиспользования по этапам N07–N11

| Этап | Что используется (`USE` / `INTEGRATE`) | Что берётся как идеи (`INSPIRED`) | Существующие модули MCP App и сохраняемые инварианты |
|---|---|---|---|
| **N07. Восстановление соединений** | `USE`: `PyQt6==6.12.1` (`QTimer`, `QProcess`, `QNetworkAccessManager`), `psutil==7.2.2`, `httpx2==2.16.2` + `truststore==0.10.5` | `ChatGPT Local Bridge` (64 KiB cap проб, строгий `publicOrigin`, 3-уровневая сводка), `OpenAI tunnel-client` (`liveness` vs `readiness`), `MCP DeskManager` (ясные карточки подключения) | Развить `ServiceManager`, `HealthMonitor`, `SystemResilienceMonitor`, `BackoffPolicy`, `ConnectionManager` и `ConnectionsPage`. Разделить backend/process/public health, учитывать debounce/coalescing и sleep/clock jumps, отменять таймеры/пробы по `_run_id` и `Stop`. Не переносить OAuth-токены между разными `issuer`, не создавать новые маршруты и не скрывать ошибки auth/TLS/missing-CLI за ретраями. |
| **N08. Мониторинг и главная страница** | `USE`: `psutil==7.2.2`, `PyQt6==6.12.1` (`docs/DESIGN.md` виджеты без новых web/JS UI) | `ChatGPT Local Bridge` (`summarize`), `Desktop Commander` (честные счётчики усечения `evictedLines`/`evictedChars`), `ASC Remote Hub` (компактная история ошибок) | Развить `MetricsRegistry`, `collect_system_snapshot`, `automation_admin` `/api/v1/monitoring`, `home_page.py`. Ограниченные буферы, честное `unknown`/`unavailable` вместо нулей, отсутствие сбора секретов, адаптивность RU/EN Dark/Light DPI 100–200%. |
| **N09. Gateway: удобство и права инструментов** | `USE`: `mcp==2.3.0`, `httpx2==2.16.2`, `jsonschema==4.26.0`; `INTEGRATE`: `server.json` schema из `modelcontextprotocol/registry` | `DeskMCP` (жёсткие лимиты размеров схем/описаний и header-блоклист), `MCPHub` (объяснимая политика и OAuth disconnect), `MCPJungle` (live `list_changed` и группировка), `Docker MCP` (каталог как недоверенные данные) | Развить `GatewayRouter`, `UpstreamSessionHandle`, `client_configs.py`, `discovery.py`, `templates.py`, `SecurityCenterService`, `AddMcpServerWizard`. Единый enforcement и live revoke на `tools/list` и `tools/call`, SSRF/redirect guard, дедупликация, перенос секретов в `SecretStore`, запрет автозапуска импортированного STDIO. |
| **N10. Устройства Windows/Linux, метрики, службы, SFTP** | `USE`: `paramiko==5.1.0` + `cryptography==50.0.2` (уже в lock) | `ASC Remote Hub` (capability-based OS dispatch `windows`/`linux`/fail-closed `unknown`, запрет retry мутаций, компактный журнал ошибок), `Windows-MCP` (урок по таймаутам/стабильности) | Развить `RemoteManager`, `SSHConnectionManager`, `DeviceStore`, `DevicesPage`. Сохранить единый N05 `SSHTrustPolicy` (`RejectPolicy` + host-key pin + WAL v2), канонические SFTP-проверки (symlink/root/quota), без автоматического `sudo`/UAC и без обещания remote GUI Computer Use. |
| **N11. Каталог и обновления расширений** | `USE`: `cryptography==50.0.2` (`Ed25519`), `httpx2==2.16.2` + `truststore==0.10.5`, `jsonschema==4.26.0`; `INTEGRATE`: read-only API/schema `modelcontextprotocol/registry` + Python-адаптер `.mcpb` (`manifest.json` `v0.3`/`v0.4`) | `Docker MCP` (разделение каталога и утверждённых профилей, недоверенность метаданных), `DeskMCP` (certificate overlap / policy gating), `MCPHub` (дерево процессов) | Развить `ExtensionManager`, `ExtensionStore`, `packaging.py`, `runtime.py`, `ExtensionsPage`. Offline-first каталог, fail-closed доверие (`Ed25519` от `trusted_keys.json` для подлинности издателя либо явный `SHA-256` pin целостности без атрибуции издателя + подтверждение владельца), Zip-Slip/symlink лимиты, сохранение `data/<id>` при `update`/`rollback`, `user_config` секреты только в `SecretStore`, честное описание: отдельный процесс ≠ OS sandbox. Сохранить N02 production trust gates. |

> **Порядок выполнения:** сначала **`N06B`** (убрать вкладку «Автоматизация», перенести существующие бэкапы и обновления в Настройки без расширения и с сохранением N02 trust gate, scheduler и MCP/API), затем **`N07` → `N08`–`N11` → `N13`**.

---

## 4. Лицензионный статус MCP App и Реестр заимствований (`PORT`)

### 4.1. Лицензионный статус проекта и блокер публичного релиза
- В отслеживаемом Git-дереве (`git ls-files LICENSE* COPYING*`) корневой файл `LICENSE` или `COPYING` **отсутствует**.
- Отсутствие файла лицензии **не является** разрешением на произвольное копирование или смену лицензионной модели: выбор и публикация корневой лицензии MCP App **не выполняются агентом самостоятельно** и остаются исключительным решением владельца.
- **Отдельный блокер публичного релиза (`BLOCKED` до этапа `N13`):** перед любым публичным распространением бинарных сборок (`dist/MCPApp`, `MCPApp-Setup-*.exe`) требуется отдельная проверка **GPL/LGPL compliance** (`PyQt6==6.12.1` под `GPL-3.0-only`, `PyQt6-Qt6==6.12.1` под `LGPL v3`, `paramiko==5.1.0` под `LGPL-2.1`, а также `cloudflared==2026.11.2` под `Apache-2.0`), включая решение владельца по корневой лицензии и комплекте исходных текстов/уведомлений в составе поставки.
- Полный актуальный перечень всех 38 проверенных runtime-компонентов зафиксирован в [`docs/third-party-licenses.md`](third-party-licenses.md) и проверяется скриптами `tools/check_licenses.py` и `tools/generate_sbom.py`.

### 4.2. Реестр заимствований исходного кода (`PORT`)
- **Статус на `2026-11-29`:** **`0` заимствованных файлов и `0` строк стороннего кода** (`PORT` не применялся на `N06A` и не требуется для плана `N07–N11`).
- Если на одном из будущих этапов появится обоснованный запрос на `PORT`, до интеграции в этот реестр обязательно заносятся: источник, закреплённый commit SHA, совместимая с проектом и `GPL-3.0-only` лицензия, полный текст `LICENSE`/`NOTICE`, список целевых файлов и проверка совместимости при пересборке `tools/check_licenses.py` и `tools/generate_sbom.py`.

---

## 5. Gate-чек-лист N06A (подтверждение закрытия)
- [x] Для каждого кандидата закреплены `commit SHA` / `tag` / дата (`2026-11-29`).
- [x] Проверены фактические файлы `LICENSE` / `NOTICE` и внутренние лицензионные нюансы исходников (`Windows-MCP` `uia/core.py` `Apache-2.0`, `MCPJungle` `MPL-2.0`, переход `MIT → Apache-2.0` у `MCP Registry`/`MCPB`, закрытый `MCP DeskManager`, подтверждённый `MIT` у `ASC Remote Hub`).
- [x] Проверены конкретные файлы upstream, прямые/транзитивные зависимости, угрозы (opt-out телеметрия `postinstall`/`posthog`, `requires-python >= 3.14`, `comtypes`/PyInstaller, PKCS#7 `MCPB_SIG_V1`, SSRF/auth-границы) и локальные аналоги MCP App.
- [x] Приняты обоснованные решения (`USE` / `INTEGRATE` / `PORT` / `INSPIRED` / `REJECT`) для `N07–N11` без добавления новых зависимостей и без копирования кода.
- [x] Проведена синхронизация с [`docs/third-party-licenses.md`](third-party-licenses.md), [`ROADMAP.md`](../ROADMAP.md) и [`ROADMAP.md`](../ROADMAP.md); сторонние компоненты не устанавливались и не запускались, функциональный код и `N02` gates не изменялись.
