# MTProxy AutoSwitch

`MTProxy AutoSwitch` - приложение для Telegram, которое поднимает локальный proxy и автоматически подбирает рабочий маршрут. Подключение делается только в Telegram через локальную ссылку. Системный VPN, TUN и общий proxy для всей ОС не включаются.

В приложении три режима работы:

- `Подбор прокси` - сбор, проверка и автоматический выбор лучшего MTProto proxy.
- `sing-box` - локальный SOCKS5 для Telegram через VPN-конфиги из подписок.
- `Локальный прокси` - встроенный TG WebSocket/MTProto proxy на локальном порту.

Одновременно работает только выбранный режим. При переключении режима предыдущий runtime останавливается.

## Подбор прокси

Основной режим приложения. Он собирает MTProto proxy из WEB-источников и Telegram-источников, проверяет их, сохраняет рабочие списки и держит локальный MTProto frontend:

```text
127.0.0.1:1443
```

Telegram подключается к локальному proxy, а приложение само переключает upstream на лучший рабочий сервер.

Что делает режим:

- собирает MTProto proxy из сайтов и Telegram-источников;
- удаляет дубли;
- проверяет ping, стабильность и доступность Telegram;
- выбирает upstream по стратегии `Round robin`, `Consistent hash`, `Sticky session` или ручному выбору;
- сохраняет рабочие и отклоненные proxy в папку `list`;
- в фоне следит за качеством активного upstream.

Health-check:

- ping `< 200 ms` - ничего не делает;
- ping `200-259 ms` - быстро перепроверяет уже найденные рабочие proxy и переключается на лучший;
- ping `>= 260 ms` - запускает полный refresh с cooldown;
- если активный upstream не отвечает - запускает полный refresh с cooldown.

Telegram-источники через Telegram API в авто-режиме парсятся не чаще одного раза в сутки. Найденные там proxy сохраняются отдельно:

```text
list/tg_parsed_proxy.txt
```

WEB-источники продолжают проверяться при обновлении как обычно.

## sing-box

Режим для VPN-подписок. Приложение берет конфиги из подписок, проверяет их на доступность Telegram и запускает локальный SOCKS5:

```text
127.0.0.1:10808
```

Telegram подключается по ссылке:

```text
tg://socks?server=127.0.0.1&port=10808
```

Поддерживаются:

- `vless://`
- `vmess://`
- `trojan://`
- `hysteria://`
- `hy2://`

VLESS/VMess/Trojan запускаются через `xray`, Hysteria/Hysteria2 - через `sing-box`. Бинарники `xray` и `sing-box` должны поставляться вместе с приложением.

Что делает режим:

- скачивает подписки;
- декодирует base64 и raw line lists;
- парсит `vless`, `vmess`, `trojan`, `hysteria`, `hy2`;
- удаляет дубли по protocol, host, port и credential;
- проверяет ноды через временный local SOCKS;
- выбирает лучший accepted сервер;
- запускает постоянный local SOCKS только для Telegram.

Health-check:

- ping `< 200 ms` - ничего не делает;
- ping `200-259 ms` - быстрая проверка уже найденных accepted серверов без обновления подписок;
- ping `>= 260 ms` - полное обновление подписок;
- если активная нода не отвечает - полный refresh с cooldown.

## Локальный прокси

Режим локального TG WebSocket/MTProto proxy. Эта часть основана на проекте Flowseal:

```text
https://github.com/Flowseal/tg-ws-proxy
```

В основной код перенесена нужная runtime-логика, поэтому приложение не зависит от исходной папки Flowseal во время работы.

По умолчанию локальный proxy слушает:

```text
127.0.0.1:1443
```

Прокси для авторизации и парса Telegram-источников по умолчанию:

```text
tg://proxy?server=127.0.0.1&port=1443&secret=00000000000000000000000000000000
```

Режим поддерживает:

- MTProto handshake parsing;
- WebSocket bridge;
- Fake TLS secret;
- Cloudflare proxy fallback;
- DC IP routing;
- локальную статистику и логирование.

## Настройки

### Общие

- `Запускать вместе с Windows` - добавляет приложение в автозапуск.
- `Запускать свернутым` - открывает приложение сразу в трее.
- `Проверять обновления при запуске` - проверяет наличие нового релиза.
- `Тема` - светлая, темная или авто.
- `При закрытии окна` - закрывать приложение, сворачивать в трей или спрашивать.
- `GitHub hosts` - строки hosts для доступа приложения к GitHub, raw.githubusercontent.com и release-assets.
- `Telegram hosts` - строки hosts для Telegram-сервисов, которые использует приложение.

### Маршрутизация

- `Режим приложения` - выбранный активный режим. Синхронизирован с главным экраном.
- `Стратегия выбора upstream` - как выбирать рабочий сервер из списка.
- `Manual upstream` - ручной выбор конкретного сервера из списка.

### Источники

- `WEB-источники` - сайты и публичные страницы, откуда приложение собирает MTProto proxy.
- `Telegram-источники` - каналы, группы и ветки, которые парсятся через Telegram API после авторизации.
- `Прокси для авторизации` - proxy, через который выполняется вход в Telegram и парс Telegram-источников.
- `Deep media check` - дополнительная проверка Telegram media/CDN через аккаунт.
- `sing-box подписки` - подписки с `vless`, `vmess`, `trojan`, `hysteria`, `hy2`.

## Файлы результата

- `list/proxy_list.txt` - рабочие MTProto proxy.
- `list/all_list.txt` - все найденные MTProto proxy.
- `list/rejected_list.txt` - отклоненные MTProto proxy.
- `list/tg_parsed_proxy.txt` - proxy, найденные через Telegram API.
- `list/report.json` - подробный отчет по проверке.
- `list/source_audit.txt` - статистика по источникам.
- `list/xray_working.json` - рабочие nodes для режима `sing-box`.
- `list/xray_rejected.json` - отклоненные nodes для режима `sing-box`.

## Частые проблемы

### Telegram бесконечно пишет "соединение"

1. Убедитесь, что выбранный режим запущен.
2. Нажмите `Обновить`.
3. В режиме `Подбор прокси` откройте список proxy и выберите другой upstream.
4. В режиме `sing-box` выберите другой node или запустите полное обновление.
5. Проверьте локальный адрес в Telegram.

Для `Подбор прокси` и `Локальный прокси`:

```text
127.0.0.1:1443
```

Для `sing-box`:

```text
127.0.0.1:10808
```

### Не работает sing-box

Проверьте:

- в сборке есть `xray.exe` и `sing-box.exe`;
- порт `10808` не занят другим приложением;
- подписки доступны;
- в списке nodes есть accepted серверы;
- активный node не показывает высокий ping или нулевую скорость.

### После закрытия приложения остался SOCKS5

Новые версии при выходе останавливают дерево процесса `xray/sing-box` и чистят старые зависшие core-процессы при следующем запуске. Если процесс остался от старой версии, перезапустите приложение и закройте его через `Выход`.

### Telegram-каналы не парсятся

Проверьте:

- выполнена авторизация Telegram;
- включены Telegram-источники;
- включен `Прокси для авторизации`;
- локальный proxy `127.0.0.1:1443` работает;
- аккаунт имеет доступ к приватному каналу, группе или ветке.

### Не работает обновление приложения

В некоторых регионах GitHub может открываться нестабильно. Откройте `Настройки` -> `Общие` и используйте блок `GitHub hosts`.

## Где хранятся данные

Windows:

- приложение: `%LOCALAPPDATA%\Programs\MTProxy AutoSwitch`
- пользовательские данные: `%APPDATA%\MTProxyAutoSwitch`

macOS:

- приложение: `/Applications/MTProxyAutoSwitch.app`
- пользовательские данные: `~/Library/Application Support/MTProxyAutoSwitch`

Это позволяет обновлять приложение без потери настроек, Telegram-сессии и сохраненных списков.

## Сборка

Требования:

- Python 3.11+
- зависимости из `requirements.txt`

Установка зависимостей:

```bash
pip install -r requirements.txt
```

Windows build:

```bat
build_release.bat
```

macOS build:

```bash
chmod +x build_release_macos.sh
./build_release_macos.sh
```

## Ссылки

- Flowseal tg-ws-proxy: `https://github.com/Flowseal/tg-ws-proxy`
- Xray-core: `https://github.com/XTLS/Xray-core`
- sing-box: `https://github.com/SagerNet/sing-box`
- Telegram автора: `https://github.com/pengvench/MTProxyAutoSwitch`
