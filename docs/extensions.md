# Расширения и SDK (v0.9.7 — Extensions)

## Архитектура и границы изоляции

- Каждое расширение запускается в **отдельном дочернем процессе ОС** с минимально очищенным окружением (`PYTHONPATH`, `MCP_EXTENSION_ID`, `MCP_EXTENSION_DATA_DIR`), собственным рабочим каталогом `data/<id>` и обменом по **newline-delimited JSON-RPC 2.0 (stdio)**.
- В собранном Windows-приложении `MCPApp.exe` запуск идёт через `MCPApp.exe --run-extension <entrypoint.py>` (без окна консоли `CREATE_NO_WINDOW`).
- **Честная граница изоляции:** отдельный процесс защищает ядро MCP-app от падений расширения, утечки токенов OAuth ядра и несанкционированных секретов других расширений, но **не является OS-песочницей** против вредоносного кода, запущенного под тем же пользователем Windows/POSIX. Поэтому автоустановки из недоверенных источников запрещены.

## Проверка пакетов (Ed25519 / SHA-256)

1. При установке/обновлении из `.zip` проверяются:
   - запрет path traversal (`..`), абсолютных путей, UNC/дисковых префиксов и symlink-записей;
   - лимиты на число файлов (`<= 200`) и распакованный размер (`<= 25 MB`);
   - валидность `manifest.json` и совместимость `api_version` с SDK (`1.0 .. 1.3`);
   - доверие (fail-closed): либо **Ed25519-подпись** (`CHECKSUMS.sha256` + `SIGNATURE.ed25519`) от ключа из `trusted_keys.json` (неполный набор файлов подписи не деградирует к SHA-256), либо явный **SHA-256 пин** + подтверждение владельца.
2. **Stage A2.3 UI установки (`InstallZipDialog`)**:
   - Drag-and-drop область (`ZipDropZone`) и кнопка выбора файла без фиктивных метаданных до выбора архива;
   - in-memory read-only предпросмотр (`inspect_extension_zip` / `ExtensionManager.inspect_zip` без распаковки в runtime и импорта модулей): иконка, название, версия, число инструментов, описание, статус структуры, статус Ed25519, вычисленный SHA-256 с копированием, поле независимого ожидаемого SHA-256 для неподписанных пакетов, бейджи разрешений и чекбокс подтверждения источника;
   - проверка неизменности ZIP-файла перед установкой (`install_zip`) и автоматическое открытие `ExtensionPermissionsDialog` (v2 deny-by-default: `allowlist`, пустые `allowed_clients`/`approved_tools`, `enabled=False`) после установки; отмена настройки прав оставляет расширение установленным без выданных прав и автозапуска.
3. Перед обновлением (`update_zip`) текущая версия копируется в `backups/<id>/<version>`, а каталог `data/<id>` сохраняется при отключении, обновлении и откате (`rollback`).

## Минимальный пример SDK (`extensions_official/starter_template`)

```python
from backend.extensions.sdk import ExtensionApp

app = ExtensionApp("my_extension", "1.0.0")

@app.tool("hello", description="Simple health check")
def hello(name: str = "world") -> dict:
    return {"greeting": f"Hello, {name}", "data_dir": str(app.data_dir)}

if __name__ == "__main__":
    raise SystemExit(app.run_stdio())
```

## Официальные расширения

- `system_monitor` (`extensions_official/system_monitor`): метрики CPU/RAM/диска и топ процессов через `psutil`.
- `git_manager` (`extensions_official/git_manager`): безопасный read-only статус и журнал Git с подавлением hooks (`core.hooksPath=`, `core.fsmonitor=false`).
- `docker_manager` (`extensions_official/docker_manager`): честная проверка наличия Docker CLI/daemon и список контейнеров.
- `browser_automation` (`extensions_official/browser_automation`): проверка `http`/`https` URL, отдельные профили браузера внутри `data/browser_automation/profiles/`.
- CAD (`SolidWorks`, `КОМПАС-3D`, `Mathcad`) и `Database Manager` в базовую поставку не входят (опциональны при наличии локального API/лицензии; SolidWorks поддерживается через Gateway preset).

## OAuth and unified v3 policy (MCP App 1.2.4)

- `allowed_clients`: Client Access dialog; empty means no remote clients. New installations do not automatically authorize clients.
- `disabled_tools`: global tool switches, enforced for all callers including owner and Full Access. New installations have no global disables, but client access is not granted.
- `granted_permissions`: separate capabilities. Safe/Allowlist/Full Access, OAuth scopes, min_profile, emergency stop and SDK 1.3 caller_context remain enforced; Safe is blocked.
- Conservative v1/v2/unknown migration preserves denials; disabled tools persist across update/rollback even if temporarily absent. New tools on update with authorized clients are disabled until owner review.
- `extension_list` / `extension_info` filter remote inventory. `extension_call_tool` rechecks authorization before IPC. SDK 1.3 policy changes stop contextual workers; legacy SDK lifecycle is preserved. Separate process is not an OS sandbox.
- Allowlist permits `extension_list`, `extension_info`, `extension_call_tool`, `extension_logs` subject to policy; Full Access additionally permits `extension_enable`, `extension_disable`. Safe is blocked. Integration tests use isolated data.

## SDK 1.3: доверенный контекст вызывающего клиента, секреты и lifecycle

- **Режим opt-in:** `api_version: "1.3"` в `manifest.json` и `ExtensionApp(..., api_version="1.3")`. При несовпадении версии в ответе `initialize` рабочий процесс немедленно останавливается. Контракт SDK 1.0–1.2 сохранён без изменений формы IPC.
- **Доверенный контекст (`app.caller_context`):** перед каждым вызовом инструмента Core передаёт доверенный объект с полями `client_id`, `profile` и `scope`, отделённый от пользовательских `arguments` и перепроверяемый перед IPC. `scope` — SHA-256 от namespace (привязка к OAuth issuer/resource или `local`) и `client_id`. Расширение обязано изолировать сессии, задачи, результаты, историю и точки восстановления по `scope` и не доверять `client_id` из аргументов инструмента.
- **Lifecycle, отзыв и Job Objects:** при изменении прав или секретов расширения, отзыве OAuth-клиента, изменении эффективного профиля (для удалённых и локальных вызовов), истечении или отзыве временного повышения прав, запрете `extension_call_tool` и аварийной остановке Core останавливает соответствующие opt-in workers (включая периодическую проверку сохранённых политик и неблокирующую остановку во время активного RPC). Изменения секретов из отдельного GUI-процесса отслеживаются по SHA-256 содержимого зашифрованного хранилища (`<root>/secrets`), причём GUI-менеджер не запускает дублирующий worker, если процесс расширения в нём не активен; перезапуск при обновлении секретов действует как для SDK 1.3, так и для legacy SDK 1.0–1.2 при следующем старте/вызове. Рабочие процессы запускаются в анонимных Windows Job Object (`kill_on_close=True`), что исключает коллизии имён между отдельными менеджерами и тестовыми экземплярами.
- **Секреты расширений:** ключи из `manifest.secret_keys` настраиваются владельцем локально в разделе **Расширения → Секреты…** через зашифрованный `SecretStore` (DPAPI) и передаются только в `initialize` процесса расширения. Удалённые MCP-инструменты для чтения или изменения секретов отсутствуют.
- **Обновление legacy v1:** если legacy-расширение с `policy_version=1` и пустым `allowed_clients` снижает `min_profile` с `full` либо добавляет новые инструменты при `update_zip`, политика fail-closed переводится в явный `allowlist` (`policy_version=2`) без автоматического разрешения новых вызовов.
- **Честная граница изоляции:** отдельный процесс и Windows Job Object не являются OS-песочницей против вредоносного кода или нативных инструментов под тем же пользователем ОС.
