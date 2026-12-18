# Почта для проектов: опциональный send-only релей (`roles/mail`)

Документ фиксирует устройство исходящей транзакционной почты (коды подтверждения, сброс пароля, приглашения, заявки с форм) для проектов под управлением `infra`.

> **Важно про границы (`DECISIONS.md`):** полноценный почтовый сервер с входящей почтой, ящиками, IMAP/POP3, веб-клиентом и антиспамом (Dovecot, Rspamd, Roundcube) в `infra` **не ставится**. Входящая почта домена остаётся у почтового провайдера (VK WorkSpace, Яндекс 360, Timeweb и т.п.). Роль `roles/mail` решает только задачу **исходящей транзакционной почты (send-only)**.

---

## 1. Зачем нужна локальная отправка с сервера

По умолчанию для транзакционных писем можно использовать внешний SMTP-провайдер (Yandex Cloud Postbox, Unisender Go, почту домена). Роль `roles/mail` нужна, когда:

1. **Почта домена закрыла внешний SMTP** (например, бесплатный тариф отключил пароли приложений), а входящая почта на домене продолжает работать.
2. **Несколько проектов на сервере** — хочется иметь единую точку отправки с локальной очередью, DKIM-подписью, мониторингом зависших писем и выдачей настроек одной командой (`project-mail-env`), как у Postgres (`project-db-env`).

---

## 2. Архитектура роли `roles/mail`

1. **Опциональность (выключена по умолчанию).**
   - Без `mail.enabled: true` в `/etc/infra/server.yml` ничего не ставится и память не тратится.
   - При выключении ранее включённой почты (`mail.enabled: false` или удаление блока `mail:`) `apply` останавливает и отключает `postfix`/`opendkim` и убирает правило UFW для `587`, сохраняя ключи `/etc/opendkim/keys`.
2. **Только отправка (send-only), без входящего порта `25`.**
   - В `master.cf` сервис `smtp inet` (входящий порт `25`) **отключён физически** — работает только исходящий клиент `smtp unix`. Сервер не принимает почту из интернета и не может стать открытым релеем даже при ошибке файрвола.
   - В `main.cf` задано `mydestination = localhost` (без `$myhostname`/`$mydomain`) и `local_transport = error:local delivery is disabled` — письма на адреса собственного домена (например, если `PTR` и `hostname` = корневой домен `example.ru`) уходят на внешний MX, а не доставляются локально.
   - `inet_protocols = ipv4` — страховка от отправки по IPv6 без PTRv6.
   - Приём от контейнеров — только на порту `587` (`submission`) с обязательной SASL-аутентификацией (`mynetworks = 127.0.0.0/8`):
     - если на сервере только `rootless`-проекты с почтой, Postfix слушает только `127.0.0.1` и `10.199.0.1` (`infra0`, с systemd-зависимостью `After=infra-rootless-net.service`), на публичном IP сокета нет;
     - если есть обычные (rootful) проекты с почтой, Postfix слушает IPv4, а UFW разрешает `587/tcp` только с `172.20.0.0/16` (`comment: infra-mail`).
   - Исходящие соединения Postfix → внешние MX шифруются (`smtp_tls_security_level = may`); внутри хоста на `587` от контейнера к `10.199.0.1`/`172.20.N.1` TLS не требуется (`EMAIL_USE_TLS=False`), чтобы клиенты не падали на проверке сертификата для приватного IP.
3. **Изоляция проектов и защита dev.**
   - Авторизация через лёгкий Cyrus SASL (`auxprop: sasldb`, `/etc/postfix/sasl/sasldb2`, права `0640 root:postfix`), без Dovecot и без демона `saslauthd`.
   - Для каждого проекта с блоком `mail:` роль `secrets` создаёт отдельный пароль `mail_password_<проект>` в `/etc/infra/secrets.yml`.
   - `smtpd_sender_login_maps` + `reject_sender_login_mismatch` не дают проекту отправлять письма с чужого домена.
   - Dev-проект без блока `mail:` не имеет SASL-логина и физически не может отправить письма реальным пользователям.
   - Rate-limit через `anvil` (`smtpd_client_message_rate_limit`, по умолчанию `60` писем/мин). Для `rootless`-проектов лимит общий (все приходят с `10.199.0.1`).
4. **Подпись DKIM через OpenDKIM.**
   - Для каждого уникального домена генерируется 2048-битный RSA-ключ с отдельным селектором (по умолчанию `infra._domainkey.<домен>`), который не конфликтует с DKIM почтового провайдера (`mailru._domainkey`, `mail._domainkey` и т.д.).
   - Приватные ключи лежат в `/etc/opendkim/keys/<домен>/<селектор>.private` (`0600`, `opendkim:opendkim`) и автоматически попадают в ночной `system`-снимок `/etc` (`backup.sh`).
   - `milter_default_action = tempfail`: при сбое OpenDKIM письма временно остаются в очереди до восстановления службы, а не улетают неподписанными в спам.
5. **Выдача настроек в `.env` проекта — `project-mail-env`.**
   - По образцу `project-db-env` (`nofollow`, проверка владельца папки проекта, сохранение прав и ACL, атомарная замена `mv -fT`) записывает в `/srv/projects/<проект>/web/.env`:
     - `EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend`
     - `EMAIL_HOST=<10.199.0.1 для rootless или 172.20.<net>.1>`
     - `EMAIL_PORT=587`
     - `EMAIL_HOST_USER=<проект>`
     - `EMAIL_HOST_PASSWORD=<mail_password_<проект> из /etc/infra/secrets.yml>`
     - `EMAIL_USE_TLS=False`
     - `EMAIL_USE_SSL=False`
     - `DEFAULT_FROM_EMAIL=<mail.from проекта>`
   - Поддерживает приставку, например `sudo project-mail-env shop_dev DEV_`.

> Режим внешнего smarthost (`relay`) в первую версию намеренно не включён ради простоты (`DECISIONS.md`) — при появлении сервера с закрытым исходящим портом 25 его можно добавить расширением `mail:`.

---

## 3. Конфигурация в `/etc/infra/server.yml`

```yaml
mail:
  enabled: true
  hostname: example.ru      # HELO/EHLO — должен совпадать с PTR и A-записью на IP сервера
  dkim_selector: infra      # по умолчанию infra; не пересекается с селектором почтового провайдера
  rate_limit_per_min: 60    # по умолчанию 60

projects:
  shop:
    net: 12
    # ...
    mail:
      from: noreply@example.ru
      domains: [example.ru] # опционально: если не указано, берётся домен из from
```

Пароли `mail_password_<проект>` создаются ролью `secrets` в `/etc/infra/secrets.yml`.

---

## 4. Требования к хостеру и DNS

Без этих записей крупные почтовики (Mail.ru, Яндекс, Gmail) будут отклонять письма или класть их в спам.

| Где | Тип | Имя | Значение (пример) | Зачем |
|---|---|---|---|---|
| DNS домена | `A` | `@` или `mail` (`hostname`) | `203.0.113.10` | Имя почтового узла (HELO/EHLO) |
| Панель хостера VDS | `PTR` | `203.0.113.10` | `example.ru` (или `mail.example.ru`) | Обратная зона (FCrDNS: `PTR → A` совпадают) |
| DNS домена | `TXT` | `@` (`example.ru`) | `v=spf1 ip4:203.0.113.10 include:_spf.mail.ru ~all` | Разрешает отправку и с VDS, и с почтового провайдера |
| DNS домена | `TXT` | `infra._domainkey` | выдаёт `sudo infra-mail dns` | Подпись DKIM |
| DNS домена | `TXT` | `_dmarc` | `v=DMARC1; p=quarantine; pct=100; adkim=r; aspf=r` | Политика проверки SPF+DKIM |

> **Нюанс про SPF:** если в текущей SPF-записи домена стоит `redirect=_spf.mail.ru`, его **нужно заменить на `include:_spf.mail.ru ~all`**, потому что по RFC 7208 модификатор `redirect=` игнорируется при наличии других механизмов (`ip4:...`).

> **MX-запись домена не меняется** — входящая почта продолжает приходить в текущий почтовый сервис.

---

## 5. Команды управления, диагностика и мониторинг

После `sudo infra edit` и `sudo infra apply`:

```bash
sudo infra-mail dns                         # готовые DNS-записи (PTR, A, SPF, DKIM, DMARC)
sudo infra-mail check                       # службы, порты 25/587, исходящий 25, FCrDNS, SPF/DKIM/DMARC, DNSBL, очередь
sudo project-mail-env <проект>              # записать EMAIL_* и DEFAULT_FROM_EMAIL в .env проекта
sudo project-compose <проект> up -d --force-recreate
sudo infra-mail test <проект> test@yandex.ru  # тестовое письмо через локальный 587
sudo infra-mail queue                       # очередь Postfix (flush — повторить доставку)
```

Все эти действия также доступны в меню `sudo infra` (пункт «Почта» в главном меню и «Доступ к почте / Сменить пароль почты» в подменю проекта), а краткий статус показан в `sudo infra status`.

### Автоматический мониторинг (`health-check.sh`)
При `mail.enabled: true` каждые 10 минут проверяются:
- активность служб `postfix` и `opendkim` (и `infra-mail-inbound` при `mail.inbound.enabled: true`);
- отложенная очередь `/var/spool/postfix/deferred` (тревога при `> 20` писем или письмах старше 30 минут; адреса и темы писем в Telegram не попадают);
- без `mail.inbound`: отсутствие слушателя на порту `25` и открытых снаружи правил UFW на `25`/`587`;
- при `mail.inbound.enabled: true`: активность порта `25` и локального моста `127.0.0.1:10025`, а также закрытость порта `587` в UFW снаружи.

---

## 6. Опциональный приём входящей почты в HTTP webhook (`mail.inbound`)

По умолчанию выключен (`mail.inbound.enabled: false`). Позволяет принимать входящие письма на порту `25` для любых доменов/поддоменов и нескольких проектов на одном сервере **без почтовых ящиков, IMAP и хранения писем на диске**: принял → проверил SPF/DKIM → отправил сырое `.eml` в HTTP webhook нужного маршрута → удалил. Исходящая почта (`587`, OpenDKIM) при этом не затрагивается.

### Как это работает
1. **Postfix (`smtp inet`, порт `25`)** принимает соединение с **STARTTLS** (сертификат Let's Encrypt для `tls_host` автоматически выгружается из Traefik `acme.json` скриптом `infra-mail-sync-tls` и обновляется по `infra-mail-sync-tls.path`; до настройки DNS используется временный self-signed).
2. **Защита на входе (без open relay):**
   - `relay_domains` и `relay_recipient_maps` (`pcre:/etc/postfix/inbound_recipients`) отбивают все неразрешённые домены и адреса сразу на этапе `RCPT TO` (`550`), до передачи тела письма;
   - `disable_vrfy_command = yes`, проверка HELO/отправителя, `reject_unauth_pipelining`, `anvil`-лимиты соединений/писем с одного IP, лимит ошибок на сессию (`smtpd_hard_error_limit = 5`), лимит `maxproc = 20` и лимит размера письма (`max_message_mb`, по умолчанию `20` МБ);
   - если установлен CrowdSec, подключается коллекция `crowdsecurity/postfix` и источник `/etc/crowdsec/acquis.d/postfix.yaml` для автобана атакующих в файрволе.
3. **Before-queue мост `infra-mail-inbound` (`127.0.0.1:10025`):**
   - работает от непривилегированного пользователя `infra-mail-inbound` без доступа к `/etc/infra/secrets.yml` (читает только `/etc/infra-mail/inbound.json` и `/etc/infra-mail/inbound-secrets.json`, `0640 root:infra-mail-inbound`);
   - получает реальный IP и HELO отправителя от Postfix через `XFORWARD`, проверяет **SPF** (`python3-spf`) и **DKIM** (`python3-dkim`);
   - синхронно отправляет `POST <url>` с `Content-Type: message/rfc822` (сырое `.eml` в теле) и заголовками:
     - `X-Email-Webhook-Secret` — секрет маршрута (`mail_inbound_secret_<name>` из `/etc/infra/secrets.yml`);
     - `X-Envelope-From` и `X-Envelope-To` — SMTP-адреса отправителя и получателя;
     - `X-Email-Spf` и `X-Email-Dkim` — результаты проверки (`pass`, `fail`, `softfail`, `neutral`, `none`, `temperror`, `permerror`);
   - транслирует HTTP-код обратно в SMTP: `2xx` → `250 OK` (письмо не сохраняется на диск), `4xx` → `550`, `5xx`/таймаут → `451` (внешний почтовик повторит доставку позже, без backscatter-баунсов).

### Конфигурация в `/etc/infra/server.yml`

```yaml
mail:
  enabled: true
  hostname: example.ru
  inbound:
    enabled: true
    tls_host: in.example.ru         # опционально: домен сертификата STARTTLS (по умолчанию 1-й домен routes)
    max_message_mb: 20              # 1..50 (по умолчанию 20)
    rate_limit_per_min: 30          # 1..1000 писем/мин с одного IP (по умолчанию 30)
    webhook_timeout_sec: 25         # 5..60 с (по умолчанию 25)
    routes:
      - name: app_prod              # секрет mail_inbound_secret_app_prod создаётся автоматически
        to: in@in.example.ru        # принимает in@ и in+*@ (при plus: true, по умолчанию true); или *@in.example.ru
        url: https://back.example.ru/api/email/webhook
        project: app_back           # опционально: для выдачи секрета через project-mail-inbound-env
      - name: app_dev
        to: dev@in.example.ru
        url: https://back-dev.example.ru/api/email/webhook
        project: app_back_dev
```

### Команды для входящей почты

```bash
sudo infra-mail dns                                      # покажет A и MX для поддомена/доменов inbound
sudo infra-mail check                                    # проверит службы, порт 25, UFW, STARTTLS-сертификат и MX/A
sudo project-mail-inbound-env <проект> [маршрут] [VAR]   # запишет EMAIL_WEBHOOK_SECRET в .env проекта
sudo infra-mail inbound-test <маршрут> [от_кого@domain]  # прогонит тестовое письмо через Postfix :25 → webhook
sudo journalctl -u infra-mail-inbound -n 30 --no-pager   # журнал доставок (без тел писем и без секретов)
```
