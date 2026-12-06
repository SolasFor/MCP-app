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

## Метаданные, provenance и целостность версий (`N11`)

- **Строгие метаданные каталога:** `ExtensionManifest` проверяет `category` (`^[a-z0-9][a-z0-9_-]{0,31}$`), `publisher` (`<= 120` символов без управляющих/NUL-символов), строгие типы массивов и версионирование SemVer (`parse_semver` / `compare_semver`). Все официальные манифесты в `extensions_official/` заполнены категорией и издателем.
- **Достоверный источник доверия (`ExtensionVersionProvenance`):** каждая установленная версия хранит зафиксированный `source_kind` (`bundled_official`, `signed_zip`, `pinned_zip`), `verification_method`, `signer_key_id`, `package_sha256` и `manifest_official_claimed`. Свойство `InstalledExtension.is_trusted_official` истинно **только** для `bundled_official` + `manifest.official=True`. Неподписанный или даже подписанный ZIP с `manifest.official=true` никогда не помечается как официальный из поставки (`publisher_verified=False`).
- **Обновление, anti-downgrade, отзыв ключей и откат:** `update_zip` отвергает версии `<= current` (anti-downgrade), сбрасывает `official` при установке из ZIP, сохраняет пофайловые SHA-256 контрольные суммы бэкапа (`backup_file_digests`) в `previous_provenance` и атомарно откатывает состояние при ошибке записи. `rollback` проверяет целостность бэкапа через `verify_directory_digests` **до** активации, не допускает восстановления ранее отозванных прав и восстанавливает `previous_provenance` именно откатываемой версии.
- **Политика отозванных ключей (`revoked_keys`):** отзыв ключа фиксируется постоянно в `trusted_keys.json` (`revoked_keys`) с блокировкой повторного доверия тому же `key_id`. Для **уже установленных** расширений, подписанных отозванным ключом: немедленно останавливаются запущенные воркеры (включая legacy SDK при `reconcile_contextual_workers` / `revoke_trusted_key`), блокируются запуск, `enable`, `call_tool`, `get_ui` и видимость/вызов для OAuth-клиентов, а `rollback` на предыдущую версию с отозванным ключом (проверяются и `previous_provenance`, и `SIGNATURE.ed25519` в бэкапе) **жёстко запрещён** (`PermissionError`). Установленные файлы и пользовательский каталог `data/<id>` при этом **никогда не удаляются автоматически** — владелец видит статус `Ключ отозван` и может обновить расширение доверенным пакетом (`update_zip`) либо удалить его вручную (`uninstall`).
- **Межпроцессная согласованность и целостность реестра:** все операции чтения-проверки-записи `ExtensionStore` и `ExtensionManager` защищены файловыми межпроцессными блокировками `.registry.lock` / `.trusted_keys.lock` (`cross_process_lock`), монотонным номером `revision` и обязательной проверкой `expected_stamp` до модификации во всех методах `ExtensionManager` и действиях `ExtensionsPage` (включая `toggle`, `Client Access`, переключатели инструментов/прав, `update`, `rollback`, `uninstall`). Шифрованные ZIP-записи, дубликаты путей по регистру, symlink/reparse-цели, повреждённые `registry.json`/`trusted_keys.json` (`last_load_error`/`last_keys_error`) и устаревшие диалоги (`ExtensionConfigConflictError`) отклоняются fail-closed с сохранением данных и работоспособности предыдущей версии. При повреждённом, нечитаемом, symlink/reparse или неподдерживаемом `trusted_keys.json` чтения доверия (`key_trust_snapshot`, `trusted_keys`, `revoked_keys`, `is_key_revoked`), операции жизненного цикла и пакетов (`enable`, `call_tool`, `get_ui`, `rollback`, `install_zip`, `install_official`, `update_zip`, `inspect_zip`), удалённое OAuth-обнаружение и `reconcile_contextual_workers` (немедленно останавливая активные воркеры) срабатывают fail-closed (`ExtensionTrustStoreError`) без автоматической перезаписи файла и без удаления `data/<id>`, сохраняя диагностику владельца (`trust_store_error`, `last_keys_error`) и безопасное восстановление (`disable`, `uninstall`, исправление файла); точный исторический формат `b9cc5ef2` (`{"version": 1, "keys": {...}}` без `revision`/`revoked_keys`) безопасно и атомарно мигрируется под `.trusted_keys.lock` в `{"version": 1, "revision": 1, "keys": {...}, "revoked_keys": {}}` с сохранением доверенных ключей, тогда как неполный/повреждённый новый формат отклоняется fail-closed. В `ExtensionsPage` отображаются категория, статус издателя/проверки/отзыва ключа, SHA-256, предупреждение при самопровозглашённом `manifest.official` и точная формулировка *«Изоляция процесса (не OS sandbox)»*.
