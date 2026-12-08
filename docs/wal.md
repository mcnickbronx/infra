# WAL-архивирование Postgres (PITR через pgBackRest в S3)

Опциональная роль `roles/wal`. По умолчанию выключена (`pg_wal: {}`) — на сервере ничего не ставится.

Нужна, когда базы вырастают выше ~5–10 ГБ (частый `pg_dump` начинает заметно грузить диск) или
требуется восстановление базы **на точную секунду (PITR)** с минимальной нагрузкой на Postgres.

## Как это устроено

- **Только изменения (WAL):** Postgres отправляет готовые 16 МБ сегменты журнала транзакций
  (`archive_command = '/usr/local/bin/infra-wal-archive %p'`) напрямую в S3 с zstd-сжатием и
  шифрованием AES-256 (`pg_wal_cipher_pass` в `/etc/infra/secrets.yml`). Таблицы базы при этом не читаются.
- **Базовые копии:** таймер `infra-wal-backup.timer` (по умолчанию в `03:30`) делает `full` по
  воскресеньям и `diff` (только изменённые страницы) в остальные дни. Второй локальный диск не нужен.
- **Защита от взлома сервера (S3 Object Lock):** используется тот же принцип, что у `restic`:
  - бакет S3 с версионированием, Object Lock COMPLIANCE на 30 дней и Lifecycle (прятать через 45 дней, удалять через 31 день);
  - у ключей сервера нет права `DeleteObject`, в `pgbackrest.conf` выставлено `repo1-retention-full=999999` (сервер в S3 ничего не удаляет);
  - раз в `rotate_days` (по умолчанию 14 дней, строго меньше 30 дней Object Lock) создаётся новая папка `<prefix>/<YYYY-MM-DD>` со свежим `full`-бэкапом; активный период хранится в `/var/lib/infra-wal/current-period`, переключение происходит атомарно до старта `full` — без дыр в истории WAL.
- **Мониторинг при падении S3:** если S3 недоступен, WAL остаются в `pg_wal` (ничего не теряется),
  а `health-check.sh` сразу шлёт уведомление в Telegram при ошибке отправки WAL, росте `pg_wal`
  выше порога или ошибке/просрочке базового бэкапа.

## Включение

Если на сервере уже настроен `restic_s3_repository_base` (и ключи `s3_access_key` / `s3_secret_key`
в `/etc/infra/secrets.yml`), достаточно добавить две строки в `/etc/infra/server.yml`:

```yaml
pg_wal:
  enabled: true
```

WAL-архив пойдёт в тот же бакет S3 по отдельному пути `<server_name>/pg-wal/<период>` (не пересекается с `restic`).

Можно задать отдельный бакет, ключи (`pg_wal_s3_access_key` / `pg_wal_s3_secret_key` в `secrets.yml`) и тонкие параметры:

```yaml
pg_wal:
  enabled: true
  s3_endpoint: "s3.example.org"
  s3_bucket: "my-pg-wal-bucket"
  s3_region: "us-east-1"
  s3_uri_style: "path"          # path (Timeweb, Yandex, MinIO) или host
  s3_key_prefix: "vds-shop/pg-wal"
  rotate_days: 14               # 1..20 (меньше 30 дней Object Lock)
  archive_timeout: 300          # принудительный сброс WAL раз в N секунд (60..3600)
  backup_time: "03:30"          # расписание базового бэкапа (ЧЧ:ММ)
  process_max: 2                # потоков сжатия/загрузки (1..8)
  wal_lag_alert_minutes: 30     # тревога, если WAL не обновлялся дольше N мин (0 — выкл.)
  wal_queue_alert_mb: 1024      # тревога при росте pg_wal выше N МБ (0 — выкл.)
  backup_max_age_hours: 36      # тревога при отсутствии свежего full/diff
```

Применение и первый запуск:

```bash
sudo infra apply                # установит pgbackrest, создаст pg_wal_cipher_pass и перезапустит Postgres (2–3 с)
sudo infra-wal backup --full    # первый полный бэкап, не дожидаясь 03:30
sudo infra-wal check            # проверка связи с S3, шифрования и архивирования WAL
sudo infra-wal status           # сводка: период, бэкапы, очередь pg_wal, pg_stat_archiver
```

> **Важно:** сразу сохраните `pg_wal_cipher_pass` из `/etc/infra/secrets.yml` в менеджер паролей —
> без него WAL-бэкапы из S3 не расшифровать.

## Восстановление на точную секунду (PITR)

### 1. Откатить одну базу (или вытащить удалённые строки), не трогая боевой Postgres

WAL работает на уровне всего кластера, поэтому для одного проекта кластер разворачивается
во **временный изолированный экземпляр** на `127.0.0.1:5433` (с `archive_mode = off`, боевой на `5432` продолжает работать):

```bash
sudo infra-wal info             # посмотреть доступные периоды и диапазон времени бэкапов
sudo infra-wal restore-temp \
  --target "2026-12-08 14:23:10+03" \
  --dir /var/tmp/pg-pitr \
  --port 5433

# Снять дамп нужного проекта из временного кластера (или подключиться psql -p 5433):
sudo -u postgres pg_dump -p 5433 -Fc shop > /tmp/shop-pitr.pgdump

# Остановить и удалить временный кластер:
sudo infra-wal restore-temp-stop --dir /var/tmp/pg-pitr
```

Дальше остановите проект (`sudo project-compose shop down`), очистите базу (`sudo project-db-empty shop`),
залейте `/tmp/shop-pitr.pgdump` через `pg_restore` (как в `ADMIN.md`, «Восстановление и перенос») и запустите проект.

> Если свободного места на боевом сервере меньше размера кластера, ту же процедуру можно
> выполнить на временной VDS (установить `pgbackrest`, перенести `/etc/pgbackrest/pgbackrest.conf`
> и выполнить `restore`).

### 2. Выключение

Поставьте `pg_wal.enabled: false` (или уберите блок `pg_wal:`) и выполните `sudo infra apply`.
Движок остановит `infra-wal-backup.timer`, уберёт `95-wal.conf` и перезапустит Postgres.
Копии в S3 и `pg_wal_cipher_pass` в `secrets.yml` останутся нетронутыми.
