# Стабильность и безопасность (MCP-app v0.8.6)

Этап 1 закладывает общую инфраструктуру процессов, хранилища секретов, контроля прав
и устойчивости соединений без переписывания приложения целиком.

## Платформенная абстракция (`app/platform/`)

- `app/platform/base.py` определяет интерфейс `PlatformAdapter` и модели
  `ProcessIdentity`, `ProcessJobHandle`, `TerminationReport`.
- `app/platform/windows.py` реализует Job Objects (`KILL_ON_JOB_CLOSE`, опционально
  `BREAKAWAY_OK`), проверку принадлежности процессов по `create_time` (защита от
  PID reuse), DPAPI (`CryptProtectData`), Windows Credential Manager (`CredWriteW` /
  `CredReadW` / `CredDeleteW`), ACL через `icacls`, а также определение OEM/ANSI кодировок.
- `app/platform/posix.py` обеспечивает совместимость на Linux/macOS CI с правами
  `0700`/`0600` (без OS keychain — документировано как ограничение dev/CI-окружения).

## ProcessRunner и ограниченный потоковый вывод (`backend/process_runner.py`, `backend/output_stream.py`)

- **Единый исполнитель:** `oauth_windows_command`, `run_local_command` и
  `ManagedServers` работают через `ProcessRunner` без всплывающего окна консоли
  (`CREATE_NO_WINDOW`).
- **Жизненный цикл:**
  - `controlled` (по умолчанию): отдельный Windows Job Object + проверка
    `ProcessIdentity` + завершение всего дерева дочерних процессов при timeout,
    отмене или остановке.
  - `independent`: для явно независимых GUI-программ (`CREATE_NEW_PROCESS_GROUP |
    CREATE_BREAKAWAY_FROM_JOB`) без kill-on-close владения.
- **Параллельное чтение и квоты:**
  - `stdout` и `stderr` читаются параллельно (`asyncio.gather`) в ограниченный
    кольцевой буфер памяти (`64 KiB` head+tail на поток) и дисковый spool
    (`2 MiB` на запуск, `20 MiB` всего, до 100 файлов, TTL 1 час) с безопасной
    постраничной выборкой (`offset`/`limit`) и декодированием UTF-8 / OEM / ANSI.
- **Квоты и отмена SSH:** ограничены одновременные запросы (`MCP_MAX_IN_FLIGHT`,
  по умолчанию 32), команды (`MCP_MAX_CONCURRENT_COMMANDS`, по умолчанию 8) и
  SSH-вызовы (`MCP_MAX_CONCURRENT_SSH`, по умолчанию 4) в отдельном
  `ThreadPoolExecutor`. Отмена одного SSH-запроса закрывает его транспорт и
  не блокирует остальные вызовы.

### Зафиксированные замеры при большом выводе (Windows 11, Python 3.13)

Тест: дочерний процесс одновременно записал `11 141 460` байт в `stdout` и
`11 141 460` байт в `stderr` (~21.2 MiB суммарно):

- Возвращено в ответе инструмента: по `8 050` символов `stdout` и `stderr` (с маркером обрезки).
- Пиковая трассируемая память Python (`tracemalloc`): `730 350` байт (~713 KiB).
- Занято на диске в spool с учётом квот: `4 194 304` байт (4.0 MiB: по 2 MiB на поток).
- Длительность выполнения: `328` мс, утечки памяти/диска и блокировки каналов отсутствуют.

## Хранилище секретов, миграции и санитизация (`app/core/secret_store.py`, `app/core/redaction.py`)

- `SecretStore` шифрует токен владельца, ключ именованного туннеля (`domain.json`)
  и учётные данные прокси (`proxy.json`) через Fernet + Windows DPAPI (с поддержкой
  Credential Manager). Прежние открытые файлы переносятся прозрачно при чтении.
- `OAuthStore` (версия схемы `2`) выполняет атомарные транзакционные миграции,
  поддерживает индивидуальные белые списки, временные разрешения, флаг аварийной
  остановки и экспорт резервной копии без секретов (`export_redacted_backup`).
- `sanitize_child_env` удаляет `MCP_*`, `MCP_SECRET_TOKEN`, `TUNNEL_TOKEN` и
  прочие внутренние секреты из окружения дочерних команд и управляемых серверов.
- `SecretRedactor` и `RedactingLogFilter` очищают журналы и экспортируемые отчёты
  диагностики.

## Права доступа и аварийная остановка (`backend/tool_registry.py`)

- `ToolRegistry` проверяет права в `tools/list`, при входе в `tools/call` и
  **повторно после ожидания в очереди** непосредственно перед запуском процесса.
- Поддерживаются три профиля (`safe`, `allowlist`, `full`), индивидуальные белые
  списки на клиента и временные разрешения со сроком действия.
- Кнопка **«Аварийная остановка»** немедленно блокирует новые OAuth-вызовы и
  останавливает контролируемые процессы и активные SSH-сессии.

## Реальные ограничения (честное раскрытие)

1. **Полный доступ (`full`) не является Windows sandbox.** Команды исполняются с
   правами текущей учётной записи Windows/SSH; отдельные разрешения инструментов и
   DPAPI не изолируют произвольный код от имени того же пользователя.
2. **Независимые/внешние процессы:** при аварийной остановке процессы,
   запущенные в режиме `independent` или отделившиеся ранее через произвольный
   shell, не гарантируются к автоматическому завершению и честно перечисляются
   в отчёте `unstoppable_processes`.
3. **Подпись Authenticode:** публичного сертификата издателя пока нет;
   автоустановка обновлений остаётся отключённой до подписания доверенным сертификатом.

## Центр безопасности (N06: `backend/security_center.py`, `backend/security_audit.py`)

- **Единый источник фактических прав (`SecurityCenterService` + `backend/tool_permissions.py`):**
  расчёт эффективных прав для каждого AI-клиента, доступных MCP-инструментов,
  индивидуальных/временных разрешений и политики **Computer Use** (`DesktopSettings` +
  `desktop_mode` в `ExecutionApprovals`) выполняется единым кодом с runtime-проверками
  `tools/list` и `authorize_call` — без параллельного хранилища прав.
  Условный доступ (`conditional`, например в режиме `safe` с узкими разрешениями)
  отображается явно и не маскируется под безусловный доступ.
- **Read-only обновление UI и optimistic concurrency (`policy_revision`):**
  фоновый опрос вкладки «Безопасность» (`SecuritySnapshotWorker`) и загрузка
  `ClientsPage`/`SecurityPage` используют строго `read_only=True` конструкторы
  (`OAuthStore`, `ExecutionApprovals`, `WorkspaceStore`, `ServerStore`, `RemoteDeviceStore`)
  и не выполняют запись на диск и не модифицируют права. Любая мутация через
  owner-only Local Admin API (`/api/v1/security/snapshot`, `clients/{id}/policy`,
  `clients/{id}/grants`, `clients/{id}/revoke`, `desktop-policy`, `emergency`)
  проверяет `expected_revision == policy_revision` (иначе `HTTP 409 Conflict`).
- **Live revoke и аварийная остановка:**
  отзыв доступа клиента (`revoke_client`) или изменение политики немедленно вступает
  в силу в runtime (`RuntimeOAuthProvider.revoke_client`, пересинхронизация
  `ExecutionApprovals`, отмена активных задач клиента, закрытие upstream gateway handles),
  блокируя последующие вызовы; управление аварийной остановкой (`emergency`) использует
  существующий механизм остановки/возобновления без отдельной кнопки остановки Computer Use
  (выключение права Computer Use блокирует следующие вызовы `desktop.*`).
- **Ограниченный журнал событий безопасности (`SecurityAuditStore`):**
  пишет санитизированные (`SecretRedactor`) события в ротируемый JSONL-файл
  `security_events.jsonl` с bounded-ограничением и контролем целостности повреждённых строк;
  время последней активности клиента (`last_seen`) фиксируется только по подтверждённым
  событиям авторизации и реального вызова инструментов.
- **Неизменность инвариантов N02–N05:** `PRODUCTION_TRUST_ROOTS = ()` и
  `PRODUCTION_PUBLISHER_THUMBPRINTS = ()` остаются пустыми; непубликуемые admin-маршруты
  доступны только на loopback с owner-токеном.


## N07 — единый bounded recovery lifecycle

Подробный [контракт состояний, ownership и лимитов](connection-manager.md) реализован
в существующем `ServiceManager`, без отдельного supervisor/библиотек. Один общий бюджет
из 5 retries, monotonic backoff+jitter, reset только после stable health >60 с или явного
Retry. Network/sleep/clock hints не обнуляют бюджет. Stop/emergency/exit/provider switch
инвалидируют generation, отменяют probes/timers и не допускают stale spawn.

Health разделён на local/provider/public/auth, ответы и CLI output ограничены 64 KiB;
TLS обязателен, redirect refused, credentials/cookies на public probes не отправляются.
Три устойчивых отрицательных local/provider измерения отличают живой нездоровый процесс
от здорового PID. Ошибка public DNS/timeout сама по себе не убивает daemon.

`ManagedProcess` сохраняет PID+create_time при spawn; RouteOwnershipStore без creation
 time не доказывает владение. Tailscale проверяет точные host/path/proxy target перед
Stop и никогда не удаляет foreign/replaced route. Recovery не выполняет login/up,
не меняет DNS/ACL и не восстанавливает отсутствующий Funnel route созданием нового.
Same-origin OAuth ciphertext и owner token сохраняются; changed origin не переносит
clients/tokens/approval и не очищает другие issuer scopes. История: 200 событий/7 дней,
redaction и удаление URL до записи, refresh read-only.

Доказательства: `test_n07_recovery`, `test_n07_provider_security`,
`test_n07_connection_recovery` (включая реальное падение принадлежащего loopback backend,
TLS refusal, bounded HTTP и Stop/cancel), полные gates и frozen smoke — в PROGRESS.md.
Внешние providers/физический sleep-network smoke: NOT_RUN. N02 signing/trust/crypto
rollback и GPL/LGPL release gates остаются BLOCKED; полномочия full не являются sandbox.
