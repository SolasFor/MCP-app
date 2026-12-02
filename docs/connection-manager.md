# MCP-app Connection Manager — N07 (версия 1.1.0)

Четыре публичных UI-провайдера: Cloudflare Quick, Cloudflare Named, ngrok Agent v3 и Tailscale Funnel. Local only остаётся внутренним режимом headless/Admin/тестов. Внешний доступ не отключает OAuth. Публичные MCP schemas/маршруты и 11 разделов навигации N06B сохранены.

## Восстановление и намерение владельца

`ServiceManager` — единственный координатор. Желаемое состояние (`_want_running`, выбранный provider, существующий `Settings.auto_restart`) отделено от состояния процессов, local health, provider readiness, public reachability и проверки защищённого entrypoint. Значение `auto_restart=True` сохраняет прежний default; оно **не включает** `start_services_on_launch` и не запускает ранее остановленный профиль. Переключатели в Connections и Settings управляют одной настройкой, сохранение атомарное.

| Состояние | Основание / переход |
|---|---|
| stopped | Stop завершён, принадлежащих процессов/операции провайдера нет |
| starting | Явный Start → асинхронный preflight → запуск выбранного provider/backend |
| healthy | Свежий local `/health=200`, готовый provider и проверенный public endpoint; защищённый `/mcp=401` означает ожидаемый отказ без credentials, а не отказ сервера |
| unknown / degraded | Нет публичного измерения / оно неуспешно или устарело; живой PID сам по себе не является готовностью |
| offline | Debounced snapshot интерфейсов подтверждает отсутствие поднятого интерфейса с IP; ошибка перечисления = unknown, не offline |
| backoff | Выделена одна попытка общего бюджета, показаны n/max и monotonic deadline |
| recovering | Перезапускается только требующий восстановления принадлежащий компонент |
| exhausted | Бюджет исчерпан: автоматических запусков больше нет; нужен явный Retry либо устойчивое измеренное восстановление |
| blocked | Ошибка конфигурации, отсутствующий CLI, auth/TLS/redirect/ownership; действие владельца, без fallback |
| stopping | Stop/exit/emergency/switch инвалидировали generation; ожидается завершение owned ресурсов |

### Бюджеты, debounce и отмена

- Один общий `RecoveryBudget` для backend/provider; до **5** повторов. `BackoffPolicy`: база **2 с**, экспоненциальное удвоение, **±25% jitter**, верхняя граница **60 с**. После исчерпания circuit остаётся открытым, без фонового автосброса (безопасный неограниченный cooldown до Retry/подтверждённого stable health).
- Stable reset — более **60 с** непрерывной измеренной готовности всего соединения. События sleep/clock/network не сбрасывают ни бюджет, ни deadline.
- Network fingerprint — только локальные `psutil` IP-интерфейсы; опрос **5 с**, debounce **5 с**. Wall/monotonic gap — только hint для повторной проверки: NTP-скачок сам по себе не перезапускает процессы. Grace/coalescing **5 с**.
- Local/provider health — каждые **2 с** (public probe — **10 с**, auth probe — **60 с** без дублирующего GET при совпадении путей). Начальный **startup grace period 30 с** для туннеля (`TUNNEL_STARTUP_GRACE_MS`) защищает процесс при первичном подключении от преждевременного перезапуска (`QProcess::kill()`, exit code `62097`). Деградация требует **2** последовательных неудач (`HEALTH_DEGRADE_THRESHOLD`), а перезапуск — **3** (`HEALTH_RESTART_THRESHOLD`); единичный DNS/network blip не вызывает перезапуск и не переводит UI в «Переподключение…». При самовосстановлении туннеля отложенный retry timer отменяется и устаревший `_restart()` отменяется без `kill()`.
- `ServiceManager.component_states` разделяет фактическое состояние `backend`, `tunnel` и `mcp_transport`, а `recovery_phase` (`unknown` мапится в `Overall.STARTING`, а не в `DEGRADED`) синхронизирует sidebar и Home при изменениях и восстановлении окна из трея. Backend startup deadline **20 с**; Quick URL deadline **60 с**.
- Шумные транзиентные сообщения `cloudflared` (DNS resolver timeout, client disconnected, edge connection closed, context deadline exceeded при работающем туннеле) агрегируются для терминала через `TunnelLogDisplayFilter` без скрытия TLS/auth/origin-ошибок; полная redacted-строка всегда сохраняется в `tunnel.log` (и не эскалируется в `errors.log` для штатного DNS timeout).
- Один retry `QTimer`, одна выполняющаяся provider/preflight operation; отмена через `threading.Event` и `_run_id`. Stop, shutdown, emergency и switch отменяют timers/replies и делают queued результаты неактуальными. Callback не может повторно запустить остановленный профиль. Подготовка ngrok, Tailscale CLI и preflight выполняются вне GUI-потока.
- Backend-only restart не перезапускает туннель. Provider-only restart не останавливает здоровый backend, кроме необходимого обновления OAuth resource при действительно новом origin. Пользовательские SSH/VPN, независимые managed servers и задачи не используются как recovery targets.

## Ограниченные и безопасные пробы

`HealthMonitor` использует Qt networking, не отправляет Bearer/owner token/cookies. Local probes идут только на loopback; public probes — только на canonical HTTPS origin текущего выбранного соединения. Userinfo/query/fragment/wildcard/неоднозначный host отклоняются. Никаких сторонних IP-сервисов, изменения DNS/hosts/firewall или произвольных health URLs.

- Local `/health` и Cloudflare `/ready`: inactivity + общий deadline **1500 мс**.
- Public `/health` и защищённый `/mcp`: общий deadline **5000 мс**, интервал **10 с**, stale после **30 с**. Для Tailscale используется уже утверждённый MCP mount, без нового `/health` route.
- Ответы ограничены **64 KiB**, redirects не следуются, TLS verification не отключается. DNS/connect/timeout/HTTP/auth/TLS классифицируются отдельно. Auth probe подтверждает доступность защищённого entrypoint, **не** успешную авторизацию реального AI-клиента.
- Внешняя ошибка сама по себе не является основанием убивать работающий daemon: UI показывает unknown/degraded, без restart storm. Нормальный SSE cancel — не потеря сети.

## Контракт provider и ownership

| Провайдер | Recovery / ограничения |
|---|---|
| Cloudflare Named | Только существующие hostname/tunnel/config/SecretStore credentials. Не создаёт DNS/tunnel и не меняет ingress. Тот же origin сохраняет OAuth |
| Cloudflare Quick | Существующий daemon может переподключиться сам; при разрешённом recovery перезапуск может выдать другой URL. Старый runtime URL очищается сразу при exit; новый origin вызывает явное предупреждение и backend restart |
| ngrok | Только выбранная конфигурация; bounded loopback agent API (без proxy/redirect), выбор endpoint с соответствующей local upstream целью. Новый динамический origin предупреждается; auth failure блокирует recovery |
| Tailscale Funnel | Recovery **только проверяет** записанный owned route и daemon; никогда не создаёт отсутствующий route. Явный Start использует существующий provider lifecycle. Перед Stop проверяются точные host/path/proxy target и Funnel flag; foreign/replaced/неоднозначный route не удаляется. Не выполняются login/up/reset, ACL и чужие routes не меняются |
| Local only | Только loopback backend, никаких внешних probes или tunnel start |

`ManagedProcess` захватывает `ProcessIdentity` при OS spawn; дерево завершается только после проверки сохранённого PID+create_time. `QProcess` владеет исходным process handle. `RouteOwnershipStore` без creation time не доказывает владение. Совпадение порта Tailscale не доказывает владение route. Между проверкой и операцией Tailscale CLI нет транзакционной server-side CAS: внешние конкурентные изменения сетевой конфигурации не поддерживаются; при обнаруженной неоднозначности — fail closed.

## OAuth и изменение адреса

Новый Quick/ngrok origin — новый issuer, а не прозрачный reconnect AI-клиента. UI: **«Адрес изменился — обновите подключение AI-клиента и при необходимости авторизуйтесь заново»**. Старые clients, access/refresh families, approvals и encrypted policy rows не копируются и не удаляются из других issuer scopes при создании нового provider instance. Старый токен отвергается новым issuer; на том же origin данные сохраняются (в тестах проверяются ciphertext/байты SQLite и owner token). Незавершённые consent/code остаются process-local.

## Connections UI и история

Активный provider сверху, безопасный URL/copy, компактный статус, uptime/latency/failures только при измерении. Unknown/stale не заменяются нулём. Recovery toggle, Retry/Stop, последняя причина, номер попытки/следующая задержка. Остальные providers доступны через компактные строки и Configure/Diagnose/Instructions. Refresh/retranslate/theme — read-only.

`%APPDATA%/MCPApp/tunnels/connection-history.json`: максимум **200** событий, retention **7 дней**, ограниченное чтение **256 KiB**, атомарная замена. Время/provider/event/result/reason; причины redacted до persistence/UI, URL целиком удаляются из истории. Retention применяется при чтении и следующей записи; GUI refresh не пишет файл. Ошибка записи истории не выдаётся за успешную запись.

## Проверки и ограничения

- `tests/unit/test_n07_{recovery,provider_security}.py`: бюджет/fake clock, debounce/unknown, origin, redaction/retention, issuer isolation, Tailscale foreign/replaced route.
- `tests/integration/test_n07_connection_recovery.py`: реальные loopback health, TLS refusal/redirect/size/cancel, fake process races, Stop/emergency/switch, реальный owned backend crash/restart и сохранность токена.
- `tools/capture_n07_connections.py`: явно демонстрационные состояния без `ServiceManager`/credentials/network, RU/EN, 3 темы, 5 DPI, 2 viewport. [Dark RU](screenshots/n07-connections-dark-ru.png), [Light EN](screenshots/n07-connections-light-en.png).
- `tools/smoke_n07_frozen.py`: изолированный EXE version/selftest/headless, health 200, unauthenticated MCP 401, повторный старт с неизменным owner token.
- Live Cloudflare/ngrok/Tailscale, физический sleep/resume/network-switch и независимая приёмка владельца — **NOT_RUN**, не заменяются mocks или demo screenshots. N02 trust/signing/rollback и GPL/LGPL release gates остаются **BLOCKED**. Merge/release и N08 не выполнялись.

Связанные документы: [OAuth persistence](oauth-persistence.md), [Quick OAuth](oauth-quick-tunnel.md), [свой домен](custom-domain.md), [прокси](proxy.md), [стабильность](stability-security.md), [PROGRESS](../ROADMAP.md).
