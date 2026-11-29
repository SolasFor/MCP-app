# Сторонние компоненты и лицензии (MCP App v1.1.0, преемственность с v0.8.6)

Проверка совместимости лицензий выполняется автоматически скриптом [`tools/check_licenses.py`](../tools/check_licenses.py) по зафиксированному списку зависимостей [`requirements.lock`](../requirements.lock) и манифесту [`packaging/cloudflared.json`](../packaging/cloudflared.json). Полный машиночитаемый перечень компонентов с версиями, PURL и лицензиями генерируется в `SBOM.cdx.json` ([`tools/generate_sbom.py`](../tools/generate_sbom.py)).

## Статус лицензии проекта и итоги N06A (`2026-11-29`)

- В отслеживаемом Git-дереве (`git ls-files LICENSE* COPYING*`) корневой файл `LICENSE` или `COPYING` отсутствует; его выбор и публикация **не выполняются автономно** и остаются исключительным решением владельца.
- **Отдельный блокер публичного релиза (`BLOCKED` до этапа `N13`):** распространение собранных бинарных пакетов (`MCPApp.exe` / `MCPApp-Setup-*.exe`) включает `PyQt6==6.12.1` (`GPL-3.0-only`), `PyQt6-Qt6==6.12.1` (`LGPL v3`), `paramiko==5.1.0` (`LGPL-2.1`) и `cloudflared==2026.11.2` (`Apache-2.0`), что требует обязательной проверки **GPL/LGPL compliance** (включая наличие согласованной корневой лицензии и соблюдение обязательств раскрытия/уведомлений) перед публикацией релиза.
- По результатам сравнительного аудита **N06A** ([`docs/technology-reuse.md`](technology-reuse.md)): **0 новых сторонних зависимостей** добавлено в `requirements.txt` / `requirements.lock` и **0 файлов стороннего исходного кода (`PORT`)** заимствовано для этапов `N07–N11`.

## Ключевые лицензионные обязательства (сводка)

| Компонент | Версия | Лицензия | Назначение и примечание |
|---|---|---|---|
| `PyQt6` | `6.12.1` | `GPL-3.0-only` | GUI-оболочка; распространение собранного бинарника требует соблюдения условий GPLv3 |
| `PyQt6-Qt6` | `6.12.1` | `LGPL v3` | Qt6 runtime-библиотеки |
| `PyQt6_sip` | `13.13.1` | `BSD-2-Clause` | Связующий слой SIP |
| `paramiko` | `5.1.0` | `LGPL-2.1` | SSH/SFTP-клиент (используется в N05/N10 поверх `RejectPolicy`) |
| `cryptography` | `50.0.2` | `Apache-2.0 OR BSD-3-Clause` | Шифрование Fernet, DPAPI-ключи и `Ed25519`-подписи |
| `mcp`, `mcp-types` | `2.3.0` | `MIT` | Официальный MCP Python SDK (N09 Gateway и Downstream Server) |
| `uvicorn`, `starlette`, `httpx2`, `httpcore2`, `sse-starlette`, `psutil` | см. таблицу ниже | `BSD-3-Clause` | HTTP-стек, клиенты и системные метрики (N07/N08) |
| `pydantic`, `anyio`, `PyJWT`, `jsonschema`, `truststore` | см. таблицу ниже | `MIT` | Валидация схем, async, JWT и системные TLS-хранилища ОС |
| `pywin32` (Windows) | `312` | `PSF` | Интеграция Win32 (Job Objects, SID DACL) |
| `cloudflared` (`cloudflared-windows-amd64.exe`) | `2026.11.2` | `Apache-2.0` | Проверяется по SHA-256 (`555b46c8...`) и подписи `Cloudflare` |

## Полный перечень проверенных runtime-компонентов (`38/38`, `tools/check_licenses.py`)

| # | Компонент | Версия (`requirements.lock` / manifest) | Лицензия (по метаданным) | Источник / категория |
|---|---|---|---|---|
| 1 | `annotated-types` | `0.8.0` | `MIT` | PyPI (`pydantic`) |
| 2 | `anyio` | `4.16.0` | `MIT` | PyPI (`mcp` / `starlette`) |
| 3 | `attrs` | `26.1.0` | `MIT` | PyPI (`jsonschema`) |
| 4 | `bcrypt` | `5.0.0` | `Apache-2.0` | PyPI (`paramiko`) |
| 5 | `cffi` | `2.1.1` | `MIT-0` | PyPI (`cryptography` / `pynacl`) |
| 6 | `click` | `8.5.1` | `BSD-3-Clause` | PyPI (`uvicorn`) |
| 7 | `cryptography` | `50.0.2` | `Apache-2.0 OR BSD-3-Clause` | PyPI (ядро / `paramiko`) |
| 8 | `h11` | `0.16.0` | `MIT` | PyPI (`uvicorn` / `httpcore2`) |
| 9 | `httpcore2` | `2.16.2` | `BSD-3-Clause` | PyPI (`httpx2`) |
| 10 | `httpx2` | `2.16.2` | `BSD-3-Clause` | PyPI (`mcp`) |
| 11 | `idna` | `3.20` | `BSD-3-Clause` | PyPI (`anyio` / `httpx2`) |
| 12 | `invoke` | `3.0.3` | `BSD-2-Clause` | PyPI (`paramiko`) |
| 13 | `jsonschema` | `4.26.0` | `MIT` | PyPI (`mcp`) |
| 14 | `jsonschema-specifications` | `2025.9.1` | `MIT` | PyPI (`jsonschema`) |
| 15 | `mcp` | `2.3.0` | `MIT` | PyPI (ядро MCP) |
| 16 | `mcp-types` | `2.3.0` | `MIT` | PyPI (`mcp`) |
| 17 | `opentelemetry-api` | `1.45.2` | `Apache-2.0` | PyPI (`mcp`) |
| 18 | `paramiko` | `5.1.0` | `LGPL-2.1` | PyPI (SSH/SFTP) |
| 19 | `psutil` | `7.2.2` | `BSD-3-Clause` | PyPI (процессы/сеть/метрики) |
| 20 | `pycparser` | `3.12` | `BSD-3-Clause` | PyPI (`cffi`) |
| 21 | `pydantic` | `2.14.4` | `MIT` | PyPI (модели / `mcp`) |
| 22 | `pydantic_core` | `2.50.5` | `MIT` | PyPI (`pydantic`) |
| 23 | `PyJWT` | `2.15.1` | `MIT` | PyPI (`mcp`) |
| 24 | `PyNaCl` | `1.6.2` | `Apache-2.0` | PyPI (`paramiko`) |
| 25 | `PyQt6` | `6.12.1` | `GPL-3.0-only` | PyPI (GUI) |
| 26 | `PyQt6-Qt6` | `6.12.1` | `LGPL v3` | PyPI (`PyQt6`) |
| 27 | `PyQt6_sip` | `13.13.1` | `BSD-2-Clause` | PyPI (`PyQt6`) |
| 28 | `python-multipart` | `0.0.34` | `Apache-2.0` | PyPI (`mcp` / `starlette`) |
| 29 | `pywin32` | `312` (`sys_platform == "win32"`) | `PSF` | PyPI (Windows API) |
| 30 | `referencing` | `0.37.0` | `MIT` | PyPI (`jsonschema`) |
| 31 | `rpds-py` | `2026.9.1` | `MIT` | PyPI (`referencing`) |
| 32 | `sse-starlette` | `3.7.1` | `BSD-3-Clause` | PyPI (`mcp`) |
| 33 | `starlette` | `1.10.0` | `BSD-3-Clause` | PyPI (HTTP/ASGI) |
| 34 | `truststore` | `0.10.5` | `MIT` | PyPI (системный TLS) |
| 35 | `typing-inspection` | `0.4.5` | `MIT` | PyPI (`pydantic`) |
| 36 | `typing_extensions` | `4.16.0` | `PSF-2.0` | PyPI (`pydantic` / `mcp`) |
| 37 | `uvicorn` | `0.54.0` | `BSD-3-Clause` | PyPI (ASGI-сервер) |
| 38 | `cloudflared` | `2026.11.2` | `Apache-2.0` | GitHub Releases (`cloudflare/cloudflared`, `packaging/cloudflared.json`) |
