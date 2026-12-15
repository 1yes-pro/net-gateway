# Туннели во внутренние сети заказчика (плагины VPN, SSH, MFA и Relay)

> Статус: **реализовано (v1.4.0).** Шлюз поддерживает подключаемые плагины туннелей (`wireguard`, `openvpn`,
> `fortinet`, `checkpoint`, `ssh`, `relay` и сторонние адаптеры через `TunnelPlugin`), MFA (`totp`, 1Yes «Решения»,
> `push` / «Контур.Коннект», `webhook`), per-tunnel DNS (`dns: [...]`), цепочки `via:`, адреса
> `vpn:<туннель>/<хост>:<порт>` в списках блоков, TCP-проброс `ports:`, политики Cedar (`Action::"tunnel"`) и
> повышение класса данных сессии (`data_class`).

## Зачем

Агентам и приложениям организации часто нужны системы, которые не смотрят в интернет: 1С в офисе, база данных
(PostgreSQL, MSSQL, Redis), Camunda, внутренний API. Поднимать VPN внутри каждого контейнера или на ручной ВМ
нельзя и неудобно: контейнеры приложений работают без привилегий, ключи VPN не должны попадать к авторам блоков
и агентам, а при корпоративном MFA ручной переподъём ВМ ломает автоматизацию.

Поэтому туннель – часть **сетевого шлюза**:
- секреты профилей и ключи MFA хранятся только в окружении шлюза (`Secret` Kubernetes);
- доступ к системам за туннелем выдаётся точечно блокам через `vpn:<туннель>/<хост>:<порт>` (блок может только
  сузить список `allow` туннеля, никогда не расширить);
- класс данных сессии клиента автоматически поднимается до `data_class` туннеля, и правила Cedar / маршруты к
  моделям сразу это учитывают;
- весь трафик (HTTPS через `CONNECT`, HTTP с DLP и TCP через `ports:`) попадает в аудит SIEM.

## Архитектура

```
агент / приложение ──► шлюз :3128 (CONNECT 1c.corp.local:443) ──► плагин туннеля ──► 1c.corp.local:443
                    ├─► шлюз :15433 (TCP-порт ng-<орг>:15433)  ──► плагин туннеля ──► sql.corp.local:1433
                    └─► шлюз :8080 (запрос к модели)           ──► X-Netgw-Data-Class повышен до data_class туннеля

шлюз :8081 (/_tunnels/<имя>/mfa) ◄── 1Yes «Решения» / внешний провайдер MFA
```

Каждый туннель работает через единый интерфейс `TunnelPlugin` (`netgw/tunnel_plugins/base.py`):
`validate_config` → `start` → `health` / `status` → `dial(host, port)` → `stop`, плюс хуки MFA
(`needs_mfa`, `request_mfa`, `submit_mfa`).

## Встроенные плагины

| `kind` | Когда использовать | Режимы и особенности |
|---|---|---|
| `wireguard` | Обычный корпоративный WireGuard VPN (с MFA или без) | `mode: userspace` (по умолчанию, без `NET_ADMIN`: через `wireproxy` или sidecar `options.socks_addr`) и `mode: kernel` (`wg-quick` в привилегированном контейнере). Профиль читается из `profile_env` (INI или Base64), проверяется при старте. |
| `openvpn` | Корпоративный OpenVPN, включая VPN с MFA (TOTP / challenge-response / push) | Профиль `.ovpn` из `profile_env`, логин/пароль из `credentials_env` (`user\npass` или `user:pass`). Интегрирован с OpenVPN `--management` (`CRV1` dynamic challenge, `SCRV1` static challenge, `append`). Запрещает опасные директивы профиля (`up`, `down`, `script-security >= 2`, `plugin`). Поддерживает `options.socks_addr` для sidecar-режима. |
| `fortinet` | Fortinet SSL VPN (включая отказоустойчивые шлюзы и push MFA наподобие «Контур.Коннект») | Работает поверх `openconnect --protocol=fortinet` с поддержкой failover-списка `gateways: [host:port, ...]` (или одиночного `gateway`), `credentials_env`, userspace-режима `--script-tun` (или `tun` / `options.socks_addr`), `dns: [...]`, `--servercert` и всех видов MFA (включая `kind: push`). |
| `checkpoint` | Check Point SSL VPN (SNX), корпоративные сети с внутренним DNS | Поддерживает `gateway` (например, `mfgvpn.melonfashion.ru`), `credentials_env`, настраиваемый `backend` (`snx-rs` / `snx` / `custom` / `options.socks_addr`), per-tunnel внутренний `dns: ["10.10.10.10"]` и опциональный MFA. |
| `ssh` | Управляемый SSH-бастион / jump-host (напрямую без VPN или цепочкой `via:` поверх корпоративного VPN) | Приложения и агенты **никогда** не хранят приватные SSH-ключи и не ходят на TCP/22. Ключ (`key_env` / `profile_env`) и `credentials_env` (user/passphrase/known_hosts) живут только в Secret шлюза (временные файлы `0600`). Поддерживает `-D` SOCKS5, локальные `-L` / `ports:`, `ProxyCommand`, цепочку `via: <туннель>` и строгую проверку `known_hosts` (`StrictHostKeyChecking=yes`). |
| `relay` | Заказчик запрещает входящий VPN, либо вход возможен только изнутри периметра (браузерный SSO, аппаратный токен) | Лёгкий edge-коннектор (`python -m netgw relay-agent`) держит **исходящее** аутентифицированное TCP/TLS-соединение к шлюзу (`options.listen`, `token_env`). Шлюз мультиплексирует `dial(host, port)` через активную сессию без входящих портов в сеть заказчика. |

Сторонний VPN/MFA-клиент (Cisco AnyConnect, GlobalProtect, корпоративный прокси и т. п.) подключается
без форка `net-gateway` через `plugin: "pkg.mod:Class"` или каталог `tunnel_plugins_dir` (см. ниже).

### Зависимости рантайм-бинарников в образе

Базовый образ шлюза (`BASE_IMAGE` — подписанный cosign образ LiteLLM с Python 3.13) содержит только Python stdlib,
LiteLLM и `cedarpy` (проверенный по sha256 в `VENDOR`). Для каждого плагина требуются:

| Плагин | Что нужно в рантайме | Как подключить без изменения `BASE_IMAGE` |
|---|---|---|
| `relay`, `totp` / `push` / `decision` MFA, per-tunnel `dns` | Только Python stdlib (есть в образе) | Работает из коробки |
| `ssh` | `ssh` (`openssh-client`) | Sidecar с `options.socks_addr` или контейнер туннеля с `openssh-client` |
| `fortinet` | `openconnect` (+ `ocproxy` для `--script-tun`) | Sidecar `openconnect` (`options.socks_addr`) или контейнер туннеля с `openconnect` |
| `checkpoint` | `snx-rs` / `snx` (или кастомный бинарник) | Sidecar (`options.socks_addr`) или контейнер туннеля с `snx-rs` / `snx` |
| `wireguard` | `wireproxy` (userspace) или `wg-quick` (kernel) | Sidecar `wireproxy` (`options.socks_addr`) или контейнер туннеля |
| `openvpn` | `openvpn` | Sidecar `openvpn` (`options.socks_addr`) или контейнер туннеля |

## Режимы MFA (`tunnels.<имя>.mfa`)

Блок `mfa:` можно добавить к **любому** туннелю (`openvpn`, `wireguard`, `relay` или стороннему плагину):

### 1. `kind: totp` (автоматический RFC 6238, без внешних зависимостей)

Шлюз сам вычисляет 6- или 8-значный код TOTP на стандартной библиотеке Python (`hmac` + `hashlib`) из секрета в
`secret_env` (Base32). Секрет и вычисленный код никогда не попадают в логи и API.

```yaml
mfa:
  kind: totp
  secret_env: NETGW_TUNNEL_BANK_TOTP   # Base32-секрет из Secret Kubernetes
  digits: 6                            # 6..10 (по умолчанию 6)
  period: 30                           # шаг в секундах (по умолчанию 30)
  algorithm: sha1                      # sha1 | sha256 | sha512
  challenge_mode: dynamic              # для openvpn: dynamic (CRV1) | static (SCRV1) | append (пароль+код)
  session_ttl: 8h                      # срок жизни сессии (число в секундах или 30m / 8h / 1d)
```

### 2. `kind: decision` (интерактивное MFA через 1Yes «Решения» / `1yes-human`)

Когда у заказчика одноразовый код приходит в SMS / приложение / на токен или требуется push-подтверждение:
1. При старте (или при попытке соединения) туннель переходит в состояние `pending_mfa` и отправляет POST-запрос на
   `decision_url` с полями `tunnel`, `challenge_id`, `mode` (`code` или `push`), `deciders`, `route` (`any | all | chain`),
   `due`, `reason` и `callback_path` (`/_tunnels/<имя>/mfa`).
2. Ответственный сотрудник (например, инженер внедрения или администратор заказчика) вводит код или нажимает
   «Одобрить» в «Решениях» 1Yes.
3. Платформа передаёт ответ на `POST /_tunnels/<имя>/mfa` (или шлюз сам забирает его по `poll_url`).
4. Туннель переходит в `connected` на время `session_ttl` (например, `8h`).
5. За `reauth_before_s` до истечения `session_ttl` (например, за `5m`) шлюз **заранее** создаёт новое «Решение»,
   не разрывая текущую сессию. Если сессия истекла или VPN сбросил авторизацию – новые соединения получают `503`
   (`mfa-required`), и инициируется переавторизация.

```yaml
mfa:
  kind: decision
  mode: code                           # code (ввод OTP) | push (подтверждение approve/reject)
  decision_url: https://cloud.1yes.pro/api/v1/decisions
  token_env: NETGW_DECISION_TOKEN      # Bearer-токен для decision_url (опционально)
  deciders: [mikhail@acme.ru]          # кто получает запрос в «Решениях»
  route: any                           # any | all | chain
  due: 10m                             # сколько ждать ответа
  session_ttl: 8h                      # длительность сессии
  reauth_before_s: 5m                  # за сколько до конца запросить продление заранее
  # poll_url: https://cloud.1yes.pro/api/v1/decisions/{decision_id}   # если без callback
```

### 3. `kind: push` (`PushMfaProvider` — out-of-band push MFA, например «Контур.Коннект»)

Когда корпоративный VPN-шлюз сам отправляет push-уведомление в мобильное приложение сотрудника (например,
«Контур.Коннект» на телефоне) и ждёт нажатия «Одобрить», **без ввода одноразового кода обратно в шлюз**:
1. При подключении или переподключении туннеля шлюз отправляет уведомление / «Решение» 1Yes на `decision_url`
   с `mode: "push_notify"`, списком ответственных (`deciders`), текстом (`prompt`) и `timeout_s` (по умолчанию `180` с).
2. `PushMfaProvider` сразу возвращает управление без ожидания OTP-кода, чтобы VPN-клиент (`openconnect`)
   дождался подтверждения на телефоне в пределах `timeout_s`.
3. Как только VPN-сессия установилась, туннель фиксирует подтверждение MFA (`authenticated`) на `session_ttl`
   и переходит в `connected`.

```yaml
mfa:
  kind: push
  mode: push_notify
  decision_url: https://cloud.1yes.pro/api/v1/decisions
  token_env: NETGW_DECISION_TOKEN
  deciders: [vpn-owner@gloria-jeans.ru]
  prompt: "Подтвердите push в Контур.Коннект для переподключения VPN-туннеля"
  timeout_s: 180
  session_ttl: 8h
```

### 4. `kind: webhook` (внешний MFA-провайдер)

Аналогичен `decision`, но отправляет challenge на произвольный `webhook_url` (`token_env` – Bearer-токен). Если
webhook сразу отвечает `{"approved": true}` или `{"code": "..."}`, авторизация завершается синхронно; иначе ответ
передаётся позже на `POST /_tunnels/<имя>/mfa`.

## Per-tunnel внутренний DNS (`dns: [...]`), цепочки (`via:`) и политики Cedar

- **`dns: ["10.10.10.10"]`** – собственный список внутренних DNS-серверов для конкретного туннеля (поддерживаются
  `ip` и `ip:port`, чистый stdlib RFC 1035 резолвер без внешних зависимостей).
- **`via: "<имя_туннеля>"`** – цепочка туннелей (например, `ssh` поверх `checkpoint` или `fortinet`). Шлюз
  проверяет отсутствие циклов при загрузке, поднимает родительский туннель раньше дочернего (и останавливает в
  обратном порядке), а для `kind: ssh` автоматически создаёт локальный loopback-мост через `parent.dial(...)`.
- **Политики Cedar (`Action::"tunnel"`)** – если в `gateway.yaml` задана секция `cedar:`, движок Cedar
  проверяет **каждое** подключение через туннель (`CONNECT vpn:<туннель>/host:port`, HTTP через туннель и каждый
  локальный TCP-проброс `ports:`):
  - `principal`: `Agent::"<клиент>"` (для `ports:` – `client` из описания порта или `port:<номер>`);
  - `action`: `Action::"tunnel"`;
  - `resource`: `Tunnel::"<имя_туннеля>"` (атрибуты `kind`, `dataClass`);
  - `context`: `tunnel`, `tunnelKind`, `dest` (`host:port`), `dataClass`, `via` (опционально), `portForward`,
    `untrusted`, `agent`.
  - В `mode: monitor` запрет только пишется в журнал (`decision: "would_deny", rule: "cedar", rules: [...]`),
    в `mode: enforce` – прокси отдаёт `403`, локальный порт сразу закрывает сокет и пишет `decision: "deny", rule: "cedar"`.

## Адреса в блоках (`vpn:<туннель>/<хост>:<порт>`) и строгое сужение

Блок объявляет нужные внутренние адреса в секции `egress.clients.blocks.<блок>.network` (или `.allow`):

```yaml
egress:
  clients:
    blocks:
      billing:
        network:
          - api.telegram.org                       # обычный выход в интернет
          - vpn:office/1c.corp.local:443           # HTTPS через туннель office
          - vpn:office/10.20.1.5:443               # IP внутри CIDR 10.20.0.0/16:443
```

Правила проверки при загрузке конфигурации (`python -m netgw check`):
- туннель `<туннель>` обязан существовать в секции `tunnels:`;
- цель блока обязана быть подмножеством `tunnels.<туннель>.allow` (по хосту, wildcard, CIDR и порту).
  **Блок может только сужать список туннеля, но никогда не расширять его** – попытка указать чужой хост, другой порт,
  более широкий wildcard или суперсеть отклоняется `ConfigError`;
- блок, не объявивший `vpn:<туннель>/...`, не может обращаться в этот туннель;
- агент ходит на `https://1c.corp.local/...` через обычный `HTTPS_PROXY` (без правок в коде агента) или явно через
  `CONNECT vpn:office/1c.corp.local:443` / заголовок `X-Netgw-Tunnel: office`.

## TCP-проброс для баз данных и не-HTTP протоколов (`ports:`)

Для PostgreSQL, MSSQL, 1С (бинарный протокол), Redis, Camunda и любых других TCP-сервисов укажите `ports:`:

```yaml
tunnels:
  office:
    kind: wireguard
    profile_env: NETGW_TUNNEL_OFFICE
    allow:
      - sql.corp.local:1433
      - pg.corp.local:5432
    data_class: internal
    ports:
      15433: sql.corp.local:1433       # ng-<орг>:15433 → туннель office → sql.corp.local:1433
      15432: pg.corp.local:5432        # ng-<орг>:15432 → туннель office → pg.corp.local:5432
```

Каждая цель в `ports:` проверяется на вхождение в `tunnels.<имя>.allow`. При подключении шлюз проверяет готовность
туннеля и состояние MFA, пробрасывает TCP-поток, применяет `idle_timeout_s` и пишет события `tunnel_port`
(`phase: open` / `close`, `bytes_up`, `bytes_down`, `data_class`) в аудит.

## Служебный API управления туннелями и MFA (порт `8081`)

Все эндпоинты (кроме `/healthz` и `/metrics`) требуют заголовок `Authorization: Bearer $NETGW_API_TOKEN`.
Пути `/_tunnels/*` также доступны под префиксом `/v1/tunnels/*`.

| Метод и путь | Назначение |
|---|---|
| `GET /_tunnels` | Состояние всех туннелей, зарегистрированные плагины и повышенные `data_class` сессий |
| `GET /_tunnels/<name>` | Подробное состояние конкретного туннеля и результат `health()` (`healthy: true/false`) |
| `POST /_tunnels/<name>/mfa` | Передать ответ MFA: `{"code": "123456", "challenge_id": "...", "decider": "mikhail@acme.ru"}` или `{"approved": true}` / `{"approved": false, "reason": "..."}` |
| `POST /_tunnels/<name>/mfa/request` | Вручную запросить переавторизацию MFA (`{"reason": "manual"}`) |
| `POST /_tunnels/<name>/start` \| `stop` \| `restart` | Управление жизненным циклом туннеля |
| `GET /v1/policy` | Действующая политика шлюза, включая безопасную сводку секции `tunnels` (без секретов) |
| `GET /metrics` | Метрики Prometheus: `netgw_tunnel_up`, `netgw_tunnel_connections_active`, `netgw_tunnel_connections_total` |

## Безопасность, классы данных и аудит

- **Секреты не попадают в журнал и API.** Приватные ключи WireGuard, сертификаты `.ovpn`, пароли, TOTP-секреты,
  токены relay и одноразовые коды MFA никогда не логируются и не возвращаются через `/_tunnels` или `/v1/policy`.
- **Повышение класса данных сессии.** Как только блок обратился к туннелю с `data_class: internal` (или `personal`),
  шлюз запоминает это для сессии клиента. На входе к моделям (`Front`, порт `8080`) шлюз автоматически поднимает
  `X-Netgw-Data-Class` и добавляет `vpn:<туннель>:<data_class>` в `X-Netgw-Data-Sources` – так маршрутизация по
  классам и правила Cedar гарантированно не отправят данные из внутреннего контура в облачную модель.
- **SNI, DLP и лимиты.** Для HTTPS через туннель по-прежнему проверяются SNI (имя в ClientHello должно совпадать
  с адресом CONNECT) и лимит `upload_mb_per_hour`; для открытого HTTP (если разрешён) работает полный DLP-фильтр.
- **События аудита (JSON для SIEM):**
  - `kind: "tunnel"` – поля `tunnel`, `plugin`, `mfa_state`, `data_class`, `client`, `dest`, `sni`, `decision`, `rule`, `bytes_up`, `bytes_down`, `ms`;
  - `kind: "tunnel_port"` – TCP-пробросы (`listen_port`, `dest`, `tunnel`, `plugin`, `mfa_state`, `data_class`, `bytes_up`, `bytes_down`);
  - `kind: "tunnel_mfa"` – запросы, подтверждения, отказы и истечение MFA (`mfa_kind`, `mfa_state`, `challenge_id`, `decision_id`, `decider`);
  - `kind: "vpn"` – старт, остановка, подключение/отключение relay-агента и ошибки плагина.

## Готовые примеры конфигураций

### Пример 1. Обычный WireGuard (userspace) для 1С и MSSQL

```yaml
v: 1
org: acme
mode: enforce

tunnels:
  office:
    kind: wireguard
    mode: userspace                      # без привилегий NET_ADMIN
    profile_env: NETGW_TUNNEL_OFFICE     # INI-профиль WireGuard (или Base64) в Secret
    allow:
      - 1c.corp.local:443
      - sql.corp.local:1433
      - 10.20.0.0/16:443
    data_class: internal
    ports:
      15433: sql.corp.local:1433         # приложения подключаются к ng-acme:15433

egress:
  clients:
    blocks:
      billing:
        network:
          - vpn:office/1c.corp.local:443
```

### Пример 2. Заказчик с OpenVPN + интерактивным MFA через 1Yes «Решения»

```yaml
v: 1
org: client-x
mode: enforce

tunnels:
  corp-vpn:
    kind: openvpn
    profile_env: NETGW_TUNNEL_CORP_OVPN
    credentials_env: NETGW_TUNNEL_CORP_CREDS   # user\npassword в Secret
    allow:
      - erp.client-x.local:443
      - pg.client-x.local:5432
    data_class: personal
    ports:
      15432: pg.client-x.local:5432
    mfa:
      kind: decision
      mode: code
      challenge_mode: dynamic                  # CRV1 dynamic challenge (или static / append)
      decision_url: https://cloud.1yes.pro/api/v1/decisions
      token_env: NETGW_DECISION_TOKEN
      deciders: [mikhail@acme.ru, it-admin@client-x.ru]
      route: any
      due: 10m
      session_ttl: 8h
      reauth_before_s: 10m

egress:
  clients:
    blocks:
      erp-sync:
        network:
          - vpn:corp-vpn/erp.client-x.local:443
```

### Пример 3. Заказчик без входящего VPN (`kind: relay`)

На стороне шлюза:
```yaml
tunnels:
  edge-bank:
    kind: relay
    token_env: NETGW_RELAY_EDGE_BANK
    allow:
      - 1c.bank.local:443
      - db.bank.local:5432
    data_class: personal
    ports:
      15432: db.bank.local:5432
    options:
      listen: 0.0.0.0:9443
      tls_cert: /etc/netgw/tls/relay.crt
      tls_key: /etc/netgw/tls/relay.key
```

Внутри сети заказчика (только исходящий порт `9443` наружу, входящих портов нет):
```bash
export NETGW_RELAY_TOKEN="<тот же секрет, что в NETGW_RELAY_EDGE_BANK>"
python -m netgw relay-agent gw.1yes.pro:9443 edge-bank --tls \
  --agent-id office-edge-1 \
  --allow 1c.bank.local:443,db.bank.local:5432
```

### Пример 4. Fortinet SSL VPN (`openconnect`) + out-of-band push MFA («Контур.Коннект»)

```yaml
v: 1
org: gj
mode: enforce

tunnels:
  gj-vpn:
    kind: fortinet
    mode: userspace                           # openconnect --protocol=fortinet --script-tun
    gateways:                                 # автоматический failover по порядку
      - vpn1.gloria-jeans.ru:443
      - vpn2.gloria-jeans.ru:443
    credentials_env: NETGW_GJ_FORTI_CREDS     # user\npassword в Secret шлюза
    dns: ["10.50.0.10", "10.50.0.11"]
    allow:
      - erp.gj.internal:443
      - dwh.gj.internal:5432
    data_class: personal
    ports:
      15432: dwh.gj.internal:5432
    mfa:
      kind: push
      mode: push_notify
      decision_url: https://cloud.1yes.pro/api/v1/decisions
      token_env: NETGW_DECISION_TOKEN
      deciders: [vpn-owner@gloria-jeans.ru]
      prompt: "Нажмите «Одобрить» в Контур.Коннект для переподключения VPN gj-vpn"
      timeout_s: 180
      session_ttl: 8h

egress:
  clients:
    blocks:
      erp-agent:
        network:
          - vpn:gj-vpn/erp.gj.internal:443
```

### Пример 5. Check Point SNX + внутренний DNS + цепочка SSH-бастиона к БД + Cedar

Агенты и приложения никогда не получают SSH-ключ и не подключаются напрямую на TCP/22. Они ходят на локальный
порт шлюза `:5432` (или `CONNECT vpn:mfg-db/...`), а шлюз проверяет политику Cedar и маршрутизирует соединение
`app → net-gateway (:5432, Cedar) → ssh (mfg-db) → checkpoint (mfg-vpn, DNS 10.10.10.10) → haproxy-internal:5001`:

```yaml
v: 1
org: mfg
mode: enforce

cedar:
  mode: enforce
  policies: |
    // Доступ к SSH-туннелю к продовой БД – только для разрешённых клиентов
    @id("mfg.ssh-db-only-analytics")
    forbid (principal, action == Action::"tunnel", resource == Tunnel::"mfg-db")
    when { principal != Agent::"analytics" };

    // Приостановленные и черновые агенты не могут ходить в personal-туннели
    @id("mfg.no-draft-personal-tunnel")
    forbid (principal, action == Action::"tunnel", resource)
    when { context.agent.status == "draft" && context.dataClass == "personal" };

tunnels:
  mfg-vpn:
    kind: checkpoint
    gateway: mfgvpn.melonfashion.ru
    backend: snx-rs                           # snx-rs | snx | custom
    credentials_env: NETGW_MFG_SNX_CREDS      # user\npassword в Secret
    dns: ["10.10.10.10"]                      # внутренний корпоративный DNS
    allow:
      - bastion.mfg.internal:22
      - api.mfg.internal:443
    data_class: personal

  mfg-db:
    kind: ssh
    via: mfg-vpn                              # цепочка поверх Check Point VPN
    host: bastion.mfg.internal:22
    user: svc-netgw
    key_env: NETGW_MFG_SSH_KEY                # приватный SSH-ключ только в Secret шлюза
    known_hosts_env: NETGW_MFG_KNOWN_HOSTS    # включает StrictHostKeyChecking=yes
    allow:
      - haproxy-internal.mfg.local:5001
    data_class: personal
    ports:
      5432:
        target: haproxy-internal.mfg.local:5001
        client: analytics                     # идентификатор клиента для правил Cedar

egress:
  clients:
    blocks:
      analytics:
        network:
          - vpn:mfg-vpn/api.mfg.internal:443
          - vpn:mfg-db/haproxy-internal.mfg.local:5001
```

### Пример 6. Прямой SSH jump-host (для заказчиков без VPN)

```yaml
tunnels:
  client-jump:
    kind: ssh
    host: jump.client.ru:2222
    credentials_env: NETGW_JUMP_CREDS         # JSON {"user":"svc","passphrase":"...","known_hosts":"..."}
    key_env: NETGW_JUMP_SSH_KEY
    allow:
      - pg-prod.internal:5432
      - 1c.internal:443
    data_class: commercial
    ports:
      15432: pg-prod.internal:5432
```

## Свои плагины (`TunnelPlugin`)

Чтобы подключить проприетарный VPN-клиент заказчика (Cisco AnyConnect, GlobalProtect и т. п.) без форка
репозитория:

1. Напишите класс-наследник `netgw.tunnel_plugins.TunnelPlugin`:
   ```python
   import asyncio
   from netgw.tunnel_plugins import TunnelPlugin, TunnelState, dial_socks5, register_plugin

   class AnyConnectPlugin(TunnelPlugin):
       kind = "anyconnect"

       @classmethod
       def validate_config(cls, cfg: dict) -> None:
           if not (cfg.get("options") or {}).get("socks_addr"):
               raise ValueError("anyconnect: укажите options.socks_addr")

       async def start(self) -> None:
           self.state = TunnelState.CONNECTED

       async def stop(self) -> None:
           self.state = TunnelState.STOPPED

       async def dial(self, host: str, port: int, timeout: float = 15.0):
           sh, sp = self.cfg["options"]["socks_addr"].rsplit(":", 1)
           return await dial_socks5(sh, int(sp), host, port, timeout=timeout)

   register_plugin("anyconnect", AnyConnectPlugin)
   ```
2. Подключите плагин одним из двух способов:
   - положите файл в каталог и укажите `tunnel_plugins_dir: /etc/netgw/plugins` (или переменную `NETGW_TUNNEL_PLUGINS_DIR`),
     затем используйте `kind: anyconnect`;
   - либо укажите напрямую в описании туннеля `plugin: "my_pkg.anyc:AnyConnectPlugin"` (или `plugin: "/etc/netgw/plugins/anyc.py:AnyConnectPlugin"`).
3. Секция `mfa:` (`totp` / `decision` / `push` / `webhook`), `dns:`, `via:`, проверка `allow`, сужение `vpn:` в блоках,
   TCP `ports:`, политики Cedar, аудит и повышение `data_class` работают для стороннего плагина автоматически.

## Для локального варианта (сервер у заказчика)

Если шлюз развёрнут внутри сети заказчика, туннель не обязателен: внутренние адреса открываются через
`egress.internal_allow` и те же списки блоков.
