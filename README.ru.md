# AnimeShield

[English](README.md) | **Русский**

> ⚠️ **100% AI-generated slop:** Этот код полностью спроектирован, написан и отрефакторен ИИ-агентами под руководством Supreme Femboy. Используйте на свой страх и риск.

---

Нативный клиент Xray-core (Linux, с поддержкой Windows), написанный на Rust и `iced` `0.14.0` (`wgpu`, Wayland + X11, безрамочное прозрачное окно) в стиле матового стекла Tokyo Night. Включает фоновый демон в системном трее, встроенное ядро Xray (`xray v26.12.22` + `geoip.dat` + `geosite.dat`), конструктор правил маршрутизации в духе Throne/NekoRay, 27 встроенных тем-обоев и прямой замер пинга в обход активного VPN-туннеля.

Закрытие окна завершает только графический интерфейс: значок в трее и активный VPN-туннель продолжают работать в фоне, а повторный запуск `animeshield` мгновенно открывает или поднимает окно.

![AnimeShield — Туннель](assets/preview/tunnel.jpg)

## Скриншоты

| Тема «Лунная сакура» | Логи (маскировка IP включена) |
|---|---|
| ![Лунная сакура](assets/preview/tunnel-sakura.jpg) | ![Логи](assets/preview/logs.jpg) |

| Маршруты | Конструктор правил |
|---|---|
| ![Маршруты](assets/preview/routing.jpg) | ![Конструктор правил](assets/preview/routing-modal.jpg) |

| Настройки — Общие | Настройки — Xray и сеть | Настройки — Фон и стекло |
|---|---|---|
| ![Настройки Общие](assets/preview/settings-general.jpg) | ![Настройки Xray](assets/preview/settings-xray.jpg) | ![Настройки Фон и стекло](assets/preview/settings-appearance.jpg) |

## Возможности

- **Фоновый трей и окно по требованию.** Закрытие окна не разрывает соединение (`ksni` StatusNotifierItem); повторный запуск открывает или фокусирует окно как на Wayland, так и на X11.
- **Поддержка протоколов и подписок.** Импорт `vless://` (REALITY, TLS, XHTTP, WebSocket, gRPC), `vmess://`, `trojan://`, `ss://` (SIP002 и legacy), а также `hy2://` / `hysteria2://` / `hysteria://` (обфускация `salamander` через `finalmask`, `pinSHA256`, BBR), плюс подписки `https://`, `http://`, `sub://`, base64 и Xray JSON.
- **Виджет трафика подписки.** Автоматически парсит `upload`, `download` и `total` из HTTP-заголовка `subscription-userinfo` и комментариев `#subscription-userinfo:`. Для безлимитных тарифов скрывает полосу прогресса и показывает `<использовано> / ∞`.
- **Режимы TUN, System Proxy и Manual.**
  - **TUN** (`animeshield0`): перехватывает системный трафик (`0.0.0.0/1` и `128.0.0.0/1`) с настраиваемым MTU и FakeDNS. При первом запуске через `pkexec` устанавливает правило Polkit, чтобы пароль не запрашивался повторно.
  - **System Proxy**: настраивает системный прокси GNOME (`gsettings`) без прав суперпользователя.
  - **Manual**: открывает локальные порты `SOCKS5` (`:10808`) и `HTTP` (`:10809`) без изменения системных настроек.
- **Гибкая маршрутизация и конструктор правил.** Выбор `Final` (`PROXY` / `DIRECT`), `domainStrategy` (`AsIs` по умолчанию, `IPIfNonMatch`, `IPOnDemand`) с защитой пула FakeDNS и визуальный редактор правил (домены, процессы из `/proc`, IP/CIDR, порты, сеть, протокол, `inboundTag`).
- **Прямой пинг и управление узлами.** Пинг автоматически обходит активный TUN и FakeDNS, измеряя реальную задержку до сервера. Настраиваемые пороги жёлтого/красного цвета (мс), отображение `н/д` для недоступных узлов и скрытие ненужных серверов.
- **Локализация (JSON).** Встроенные английский (`assets/locales/en.json`) и русский (`assets/locales/ru.json`) языки с автоопределением системной локали (`LC_ALL`/`LC_MESSAGES`/`LANG`) и переключением на лету в **Настройки → Общие**. Чтобы добавить свой язык, достаточно положить `<lang>.json` (с полем `"_name"`) в `~/.config/animeshield/locales/`.
- **Интерфейс Tokyo Night Frosted Glass.** Аппаратный блюр фона (`GlassPanel` на `wgpu`), прозрачность панелей, затемнение, Cover/Contain, 27 встроенных тем-обоев и drag-and-drop своих изображений, скругление углов (`0–24 px`), настройка кнопки подключения (форма, размер, перетаскивание, закрепление позиции), сворачиваемый сайдбар, скрываемая карточка узла, масштаб (`75–150%`), маскировка IP, кэшированные векторные иконки и флаги, автоподключение при старте и шифрование подписок (`AES-256-GCM` через OS keyring или локальный `.master.key`).

## Установка и быстрый старт

### Готовые сборки из релизов (рекомендуется)

Скачайте последнюю версию со страницы [GitHub Releases](https://github.com/SupremeFemboy/animeshield/releases/latest):

| Платформа / дистрибутив | Пакет | Команда установки |
|---|---|---|
| Arch Linux | `animeshield-<ver>-1-x86_64.pkg.tar.zst` | `sudo pacman -U animeshield-*.pkg.tar.zst` |
| Debian / Ubuntu | `animeshield_<ver>_amd64.deb` | `sudo apt install ./animeshield_*_amd64.deb` |
| Fedora / openSUSE / RHEL | `animeshield-<ver>-1.x86_64.rpm` | `sudo dnf install ./animeshield-*.rpm` |
| Windows (x86_64) | `animeshield-windows-x86_64.exe` | Запустите исполняемый файл напрямую |

### Сборка из исходников — Arch Linux (`PKGBUILD`)

```bash
git clone https://github.com/SupremeFemboy/animeshield
cd animeshield
makepkg -si
```

Устанавливаемые файлы:
- `/usr/bin/animeshield`
- `/usr/share/applications/animeshield.desktop`
- `/usr/share/icons/hicolor/scalable/apps/animeshield.svg`
- `/usr/share/doc/animeshield/README.md`

### Запуск

Запустите **AnimeShield** из меню приложений или выполните `animeshield` в терминале.

---

## Техническая информация

### Архитектура

Построен по модели **headless-демон + GUI по требованию**: запуск `animeshield` поднимает фоновый демон (`daemon.sock`), который управляет процессом `xray`, треем, автоподключением и обновлением трафика, а `animeshield --gui` запускается по мере необходимости.

```text
src/
├── main.rs          # маршрутизация headless-демона / --gui, настройка glibc-аллокатора, встроенные шрифты, iced::application
├── daemon.rs        # IPC через Unix-сокет (daemon.sock) / Windows TCP, жизненный цикл xray/трея, автоподключение, трафик
├── app.rs           # GUI на iced 0.14 в стиле матового стекла Tokyo Night (--gui клиент), воркеры, декодирование обоев
├── glass.rs         # кастомный виджет GlassPanel: срез размытых обоев + тонировка, рамка и свечение
├── marquee.rs       # кастомный виджет MarqueeText для плавной бегущей строки в списке узлов
├── tooltip.rs       # кастомный виджет StillTooltip для подсказок через 1.3с неподвижности курсора
├── icons.rs         # кэшированные векторные иконки и флаги на Canvas
├── icon.rs          # процедурная SDF-иконка окна (RGBA) и трея (ARGB)
├── theme.rs         # палитра Tokyo Night и стили виджетов iced
├── themes.rs        # 27 встроенных тем-обоев и их превью (include_bytes!)
├── crypto.rs        # шифрование подписок AES-256-GCM через OS keyring или локальный .master.key
├── xray.rs          # синхронизация ядра по SHA-256, pkexec TUN helper, генератор config.json, GOMEMLIMIT/GOGC, прямой пинг и парсеры
├── tray.rs          # контроллер трея ksni StatusNotifierItem (Linux) / tray-icon + muda (Windows)
├── model.rs         # модели узлов, протоколов (VLESS/VMess/Trojan/SS/Hysteria2), правил и автоскейла монитора
└── storage.rs       # атомарное хранение в XDG (settings.cfg, nodes.json, routing.json, subscriptions.json, bg_cache.bin, bg_blur.bin)
```

### Конфигурация

Файлы хранятся согласно спецификации XDG Base Directory (`$XDG_CONFIG_HOME/animeshield`, по умолчанию `~/.config/animeshield`):

| Файл | Назначение |
|---|---|
| `settings.cfg` | Настройки внешнего вида, блюра, стиля кнопки подключения, портов, DNS, TUN MTU/имени, порогов пинга, скрытых узлов и автоподключения |
| `nodes.json` | Импортированные пользовательские узлы и узлы подписки |
| `routing.json` | Пользовательские правила маршрутизации (`domain`, `ip`, `process`, `port`, `network`, `protocol`, `inboundTag`) |
| `subscriptions.json` | Сохранённые подписки (зашифрованы AES-256-GCM) |
| `.master.key` | Локальный резервный ключ шифрования, если OS keyring недоступен |
| `config.json` | Сгенерированный рабочий конфиг для Xray-core |
| `background.img` | Исходный файл активных обоев |
| `bg_cache.bin` | Кэш резкой, миниатюрной и размытой текстур фонового изображения |
| `bg_blur.bin` | Кэш последнего размытия миниатюры обоев |
| `proxy.env` | Переменные окружения локального прокси для режима System Proxy |
| `daemon.lock` | Lock-файл единственного экземпляра headless-демона |
| `daemon.sock` | Unix-сокет для пробуждения окна и обмена состоянием с `--gui` (`daemon.endpoint` на Windows) |

### Запуск из терминала

```bash
# Запуск фонового демона с треем и GUI (или открытие/фокус уже запущенного)
animeshield

# Внутренний режим окна (вызывается демоном автоматически)
animeshield --gui
```

### Сборка из исходников

```bash
git clone https://github.com/SupremeFemboy/animeshield
cd animeshield
cargo build --release
./target/release/animeshield
```

### Технические примечания и ограничения

- **Встроенное ядро:** Бинарник `xray` (`v26.12.22`), `geoip.dat` и `geosite.dat` вшиты внутрь через `include_bytes!` и сверяются по SHA-256 с `~/.config/animeshield/` при старте. Завершение дочернего `xray` гарантируется через `PR_SET_PDEATHSIG`, закрытие `stdin`-пайпа и обработчики `SIGTERM`/`SIGINT`/`SIGHUP`.
- **Права для TUN:** В Linux используется `pkexec` (`polkit`), однократно устанавливающий root-копию `xray` и geo-баз в `/usr/local/lib/animeshield/`, helper `/usr/local/bin/animeshield-xray-tun` (`v8`) и правило `/etc/polkit-1/rules.d/49-animeshield-xray.rules`. Для безопасной валидации `config.json` используется `jq` (рекомендуется, быстрее и легче) или `python3` как запасной вариант; при завершении helper принудительно удаляет интерфейс и маршруты TUN. Режимы System Proxy (`gsettings`) и Manual (`SOCKS5 :10808` / `HTTP :10809`) работают без прав суперпользователя.
- **Прямой пинг:** Обход TUN использует непривилегированный `SO_BINDTODEVICE` на физическом интерфейсе маршрута по умолчанию и прямой UDP DNS-запрос (поддерживается на ядрах Linux >= 5.7).
- **KeepAlive и FakeDNS:** Прокси-аутбаунды используют `tcpKeepAliveInterval: 15` против сброса неактивных TCP-сессий на NAT; пул FakeDNS (`198.18.0.0/15`) явно направляется в `proxy` до `geoip:private`, чтобы стратегии `IPIfNonMatch`/`IPOnDemand` не уводили FakeDNS-адреса в `direct`.
