# Визуальные референсы MCP App — N07A–N07D

**Статус:** проектирование; ожидается отдельное утверждение владельца. Это не новая GUI и не реализация приложения. Все значения демонстрационные, включая имена клиентов, IP, версии расширений, статистику, права и состояния. HTML/CSS/JS — только локальные документационные материалы: не переносить веб-стек в PyQt6.

## Как просмотреть

Открыть [index.html](index.html) локально в браузере. Можно выбирать 11 разделов, переключать Dark/Light, фильтры, вкладки и категории настроек. Кнопки действия лишь демонстрируют интерфейс, не вызывают MCP, сеть или команды. Для компактного вида уменьшить окно до 800×540. Снимки ниже фиксируют одинаковое содержимое в 1366×768 и 800×540; дополнительные варианты настроек и прав вынесены отдельно.

| Экран | 1366×768 | 800×540 |
|---|---|---|
| Главная | [Dark](screens/01-home-dark-desktop.png) · [Light](screens/01-home-light-desktop.png) | [Dark](screens/01-home-dark-compact.png) · [Light](screens/01-home-light-compact.png) |
| Подключение | [Dark](screens/02-connections-dark-desktop.png) · [Light](screens/02-connections-light-desktop.png) | [Dark](screens/02-connections-dark-compact.png) · [Light](screens/02-connections-light-compact.png) |
| AI-клиенты | [Dark](screens/03-clients-dark-desktop.png) · [Light](screens/03-clients-light-desktop.png) | [Dark](screens/03-clients-dark-compact.png) · [Light](screens/03-clients-light-compact.png) |
| Устройства | [Dark](screens/04-devices-dark-desktop.png) · [Light](screens/04-devices-light-desktop.png) | [Dark](screens/04-devices-dark-compact.png) · [Light](screens/04-devices-light-compact.png) |
| Workspaces | [Dark](screens/05-workspaces-dark-desktop.png) · [Light](screens/05-workspaces-light-desktop.png) | [Dark](screens/05-workspaces-dark-compact.png) · [Light](screens/05-workspaces-light-compact.png) |
| MCP Gateway | [Dark](screens/06-gateway-dark-desktop.png) · [Light](screens/06-gateway-light-desktop.png) | [Dark](screens/06-gateway-dark-compact.png) · [Light](screens/06-gateway-light-compact.png) |
| Расширения | [Dark](screens/07-extensions-dark-desktop.png) · [Light](screens/07-extensions-light-desktop.png) | [Dark](screens/07-extensions-dark-compact.png) · [Light](screens/07-extensions-light-compact.png) |
| Задачи | [Dark](screens/08-tasks-dark-desktop.png) · [Light](screens/08-tasks-light-desktop.png) | [Dark](screens/08-tasks-dark-compact.png) · [Light](screens/08-tasks-light-compact.png) |
| Безопасность | [Dark](screens/09-security-dark-desktop.png) · [Light](screens/09-security-light-desktop.png) | [Dark](screens/09-security-dark-compact.png) · [Light](screens/09-security-light-compact.png) |
| Журналы | [Dark](screens/10-logs-dark-desktop.png) · [Light](screens/10-logs-light-desktop.png) | [Dark](screens/10-logs-dark-compact.png) · [Light](screens/10-logs-light-compact.png) |
| Настройки | [Dark](screens/11-settings-dark-desktop.png) · [Light](screens/11-settings-light-desktop.png) | [Dark](screens/11-settings-dark-compact.png) · [Light](screens/11-settings-light-compact.png) |

Дополнительно: [Резервные копии](screens/11-settings-backups-dark.png), [Обновления](screens/11-settings-updates-dark.png), [Права клиента](screens/09-security-client-rights-light.png).

## Общая компоновка

- Навигация: Обзор (Главная, Подключение); Управление (AI-клиенты, Устройства, Workspaces, MCP Gateway, Расширения, Задачи); Система (Безопасность, Журналы, Настройки). Сохранить идентификаторы страниц, Ctrl+K и работающие shortcuts. Не добавлять отдельные вкладки «Серверы» или «Автоматизация».
- Системная нативная рамка Windows, адаптивная боковая панель 184/52 px, содержимое по сетке 8 px. На уровне страницы заголовок и действия, поиск/фильтры, список и инспектор. При 800×540 — компактная навигация, вертикальная прокрутка рабочей области, никакой горизонтальной прокрутки всей страницы.
- Основные действия доступны сразу; остальные в контекстном меню с иконкой и подписью. Кнопки 25–36 px, поля 36 px, радиусы 5–8 px. Не использовать вложенные карточки, тени/градиенты, пульсацию и декоративные анимации. Цвет — дополнительный сигнал, текст статуса обязателен. Ошибка, ожидание, отсутствие данных и отключённые действия различимы.
- Dark/Light берут токены из docs/DESIGN.md; System следует ОС. RU/EN — проверить обе реальные локализации в Qt, включая длинные подписи; макеты преимущественно RU. Все изображения — браузерные макеты, а не доказательство Qt/DPI-проверок. Для N07B–D обязательны отдельные реальные Qt-снимки и тесты на 100/125/150/175/200% DPI, клавиатуру, focus, длинные значения.
- В инспекторе показывать сведения только о выбранном объекте. Ни один refresh/select не запускает процесс и не меняет права. Мутирующие действия требуют существующей авторизации/подтверждения, незнакомые возможности fail-closed.

## Что сохраняется и что изменяется

| Вкладка | Содержание и граница |
|---|---|
| Главная | Краткие показатели состояния и ссылки; реальные CPU/RAM/latency/запросы только N08, не подменять демонстрационными данными. |
| Подключение | Активный provider отдельно от выбора, адрес/copy, состояния backend/provider/public/OAuth, retry и bounded history N07. Не менять маршруты или credentials автоматически. |
| AI-клиенты | OAuth, issuer, статус, переход к effective rights, revoke с подтверждением; не показывать секреты. |
| Устройства | Список локальных/удалённых, проверенный SSH host-key, настройки; реальные сервисы, метрики, SFTP — N10. |
| Workspaces | Проекты и внутренний раздел серверов, включая непривязанные профили; сохранить управление процессами/файлами/Git по существующим правам. |
| MCP Gateway | Внешние MCP, список tools, существующее включение/отключение, диагностика; расширенные client scopes и импорт — N09. Без Playground. |
| Расширения | Установленные пакеты, состояние, настройки, права; проверенный каталог/обновления расширений — N11. |
| Задачи | Только TaskManager: очередь, активные/завершённые, вывод/результаты/артефакты, существующие cancel/restart/cleanup. Без scheduler. |
| Безопасность | Глобальные и клиентские политики, Safe/Allowlist/Full Access, Computer Use, аварийная остановка, аудит. UI не меняет реальную модель прав. |
| Журналы | События, источник/уровень, поиск, инспектор, существующие действия просмотра/копирования; сохранить security audit/redaction, убрать бывшую панель мониторинга. |
| Настройки | Основные, Внешний вид, Компоненты, Журналирование, Резервные копии, Обновления, О приложении. Сервер/provider — в Подключении; права — в Безопасности. Бэкапы без новых возможностей; signed updater и блокирующие gates N02 без ослабления. |

## Этапы после N07

1. **N07A:** убрать остаточные пользовательские функции автоматизации — расписания и их запуск/историю, старую панель monitoring и Playground. Остановить автоматический scheduler; сохранить существующие данные и формат хранения без удаления, до удаления API провести инвентаризацию и обеспечить понятный совместимый отказ для legacy callers. Не удалить TaskManager, обновления, бэкапы, audit, общие collector/health primitives, которые нужны действующим компонентам и N08. Не возобновлять N12.
2. **N07B:** общие PyQt6-компоненты, tokens, navigation и responsive list/detail.
3. **N07C:** Главная, Подключение, Настройки, Журналы.
4. **N07D:** AI-клиенты, Устройства, Workspaces, Gateway, Расширения, Задачи, Безопасность.
5. **N08–N11:** функциональное развитие на принятой основе, не реализовывать его в UI-этапах. N13 — полная регрессия, лицензии и release readiness.

Каждый этап — отдельная ветка/PR, независимое ревью, зелёный CI. Не менять существующие MCP-инструменты вне согласованного scope N07A; никакой потери токенов/ACL/профилей или отключения security gates. Все новые пользовательские действия в макете — предложения по размещению; при реализации сверить реальные capability и API. Не начинать реализацию до явного разрешения владельца.
