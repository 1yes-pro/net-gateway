# Журнал изменений

## 1.4.0 – 2026-12-15

Новые встроенные плагины туннелей (`fortinet`, `checkpoint`, `ssh`), out-of-band push MFA (`kind: push`),
per-tunnel внутренний DNS (`dns: [...]`), цепочки туннелей (`via:`) и политики Cedar на все туннельные и SSH-соединения.
- Встроенный плагин `fortinet` (`netgw/tunnel_plugins/fortinet.py`): Fortinet SSL VPN через
  `openconnect --protocol=fortinet` с отказоустойчивым списком `gateways: [host:port, ...]`, `credentials_env`,
  userspace `--script-tun` / `tun`-режимом, per-tunnel `dns: [...]` и интеграцией MFA (включая `push`).
- Встроенный плагин `checkpoint` (`netgw/tunnel_plugins/checkpoint.py`): Check Point SSL VPN (SNX) с настраиваемым
  бэкендом (`snx-rs` / `snx` / `custom`), `credentials_env`, per-tunnel `dns: ["10.10.10.10"]` и опциональным MFA.
- Встроенный плагин `ssh` (`netgw/tunnel_plugins/ssh.py`): управляемый SSH-бастион/jump внутри `net-gateway` —
  приложения и агенты не держат приватные ключи и не ходят на TCP/22. Поддерживает прямые jump-соединения и цепочки
  `via: <туннель>` (например, SSH-бастион поверх Check Point VPN к внутренней БД `haproxy-internal:5001`),
  `key_env` / `profile_env` / `credentials_env`, `ProxyCommand`, `-D` / `-L` и строгую проверку `known_hosts`.
- Провайдер out-of-band push MFA (`PushMfaProvider`, `kind: push` в `netgw/tunnel_plugins/mfa.py`): для «Контур.Коннект»
  и аналогов — при переподключении отправляет уведомление / «Решение» (`mode: "push_notify"`, `deciders`, `prompt`,
  `token_env`) и возвращает управление, чтобы VPN-клиент дождался подтверждения на телефоне до `timeout_s` (по
  умолчанию 180 с).
- Per-tunnel DNS (`dns: [...]`) с чистым stdlib RFC 1035 резолвером и топологический запуск/остановка цепочек `via:`.
- Политики Cedar на каждом туннельном и SSH-подключении (`CONNECT vpn:<туннель>/...`, HTTP через туннель и локальные
  TCP-пробросы `ports:`): новое действие `Action::"tunnel"` и сущность `Tunnel` в схеме `netgw/cedar.py`, поддержка
  `mode: monitor` (`would_deny` в журнале) и `mode: enforce` (отказ `403` / закрытие сокета + событие аудита).

## 1.3.0 – 2026-12-15

Плагинные туннели во внутренние сети заказчика (VPN + MFA + Relay).
- Расширяемая система плагинов туннелей (`netgw/tunnel_plugins/`, интерфейс `TunnelPlugin`, динамическая загрузка
  `plugin: "module:Class"` и `tunnel_plugins_dir`).
- Встроенные плагины: `wireguard` (unprivileged `userspace` по умолчанию и `kernel`), `openvpn` (с поддержкой
  `--management` CRV1/SCRV1 MFA), `relay` (исходящий мост `python -m netgw relay-agent` для сетей без входящего VPN).
- Модуль MFA (`netgw/tunnel_plugins/mfa.py`): RFC 6238 TOTP (`kind: totp`), интерактивное MFA через «Решения» 1Yes
  (`kind: decision`, `session_ttl`, проактивная переавторизация) и `kind: webhook`.
- Поддержка `vpn:<туннель>/хост:порт` в `network:` блоков (строгое сужение `allow` туннеля), TCP-проброс `ports:`,
  повышение `data_class` сессии и control API (`GET /_tunnels`, `POST /_tunnels/<name>/mfa`, `start|stop|restart`).
- Обновлены `docs/tunnels.md`, `gateway.example.yaml`, `README.md` и `scripts/build-image.sh` (упаковка подкаталогов
  `netgw/tunnel_plugins/`).

## 1.2.0 – 2026-11-30

Правила Cedar для запросов к моделям (Agentic Enterprise, spec/policy).
- Секция `cedar` (`mode`, `file` или `policies`): правила компании на языке Cedar, проверка по схеме при загрузке.
  Схема – spec/policy плюс провайдер моделей `Model` и действие `infer`; `python -m netgw cedar-schema`.
- Решение после маршрута по классам: запрет – переадресация к следующему разрешённому провайдеру класса, таких нет –
  403 с правилами, которые сработали; в `monitor` – `would_reroute` / `would_deny` с правилами в журнале.
- Базовые правила: приостановленный агент – ничего; черновик – только обычные данные; агент на компьютере
  сотрудника – без персональных данных и зарплаты.
- Новые заголовки от платформы: `X-Netgw-Untrusted` (недоверенный вход; нет – считается `1`) и
  `X-Netgw-Agent-Status`. Таблица заголовков – в README.
- `cedarpy` 4.12.2 (Apache-2.0) – в образе по sha256 из `VENDOR`. Без секции `cedar` шлюз работает на стандартной
  библиотеке, как раньше.

## 1.1.0 – 2026-11-29

Классы данных и маршрут к моделям (Agentic Enterprise, глава 10).
- `classes` – классы по возрастанию строгости (по умолчанию public, commercial, personal, salary); у провайдера
  моделей – `location` (cloud | contour | device) и, если нужно, своя модель (`model`).
- Класс запроса – самый строгий из метки сессии (`X-Netgw-Data-Class`), заявленного агентом
  (`X-Netgw-Declared-Class`), находок фильтра (`routing.raise`) и словаря компании (`routing.dictionary`).
- `routing.routes` – какие провайдеры видят какой класс. Неразрешённый провайдер – запрос переводится к
  разрешённому, разрешённых нет – отказ 403 с причиной. Ключ места из облака – только провайдеру `key: client`.
- Сигнал стюарду `class_signal`, если фильтр нашёл больше, чем метка сессии. Режим маршрута `routing.mode`.
- Живая проверка в Kubernetes с LiteLLM 1.111.0: запрос со СНИЛС переведён на модель в контуре, запрос со словом из
  словаря зарплаты без разрешённой модели – отказ 403, обычный – к облачному провайдеру.
- YAML `off` в `dlp.actions` (читается как false) – это «выключено».

## 1.0.0 – 2026-11-29

Первая версия.
- Прокси выхода: список адресов (общий и на клиента), токены клиентов (HMAC), проверка SNI, внутренние сети закрыты
  всегда (против SSRF и DNS rebinding), предел выгрузки в час, открытый HTTP с DLP, режимы monitor / enforce, смена
  конфигурации без перезапуска.
- DLP: секреты (ключи облаков и сервисов, токены, JWT, закрытые ключи), карта (Луна), СНИЛС и ИНН (контрольные
  суммы), паспорт РФ (по контексту), грифы; block / mask / alert / off, свои правила, исключения.
- LiteLLM v1.111.0 (образ по отпечатку, подпись cosign): guardrail DLP на каждый запрос к модели, снятие параметров
  подключения клиента, ключ провайдера от облака или из окружения, без журналов содержимого; LiteLLM только на
  127.0.0.1 за входом шлюза; выход LiteLLM – через прокси шлюза к провайдерам.
- Журнал JSON: stdout, HTTP (NDJSON), syslog; отпечатки вместо значений; метрики Prometheus; API проверки /v1/scan.
- Живая проверка в Kubernetes (ограничения пода restricted): запрос с ключом AWS – 400 с причиной; номер карты скрыт и
  запрос ушёл провайдеру через прокси с проверкой SNI; /ui, /docs, /openapi.json – 404; попытка LiteLLM скачать карту
  цен с GitHub запрещена шлюзом (теперь выключена настройкой).
