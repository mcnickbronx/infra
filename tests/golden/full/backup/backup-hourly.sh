#!/usr/bin/env bash
# Управляется Ansible. Частые снимки — проектам с backup.db_every / backup.files_every
# (или прежними backup_hourly / backup_every) в server.yml, тем же project-backup, что и ночью,
# в локальный репозиторий (уровень 1):
#   • совпали минуты базы и файлов (или у проекта нет базы) — один полный снимок;
#   • только база — project-backup --db-only (тег db-only);
#   • только файлы — project-backup --files-only (тег files-only).
# Отсчёт от :05 часа через каждые N минут (15 — :05, :20, :35, :50). Таймер срабатывает
# с шагом самого частого проекта, остальные ждут своей минуты.
# Сразу после снимков — копия в S3 (backup-s3-copy): с потерей сервера теряется не больше
# интервала. Локальное хранение чистит ночной бэкап (keep_recent + 48h по одному в час).
# Неудача — в $STATE/failed, о ней сообщает health-check. В журнал событий — только когда снимки
# перестали получаться и когда снова получились: десятки строк в сутки там не нужны.
#   backup-hourly.sh        — проекты, чья минута настала (так запускает таймер)
#   backup-hourly.sh --all  — все проекты с частыми снимками, сейчас
set -Eeuo pipefail

ALL=""
[ "${1:-}" != --all ] || ALL=1

STATE=/var/lib/backup-hourly
install -d -m 0700 "$STATE"

# Ночной бэкап снимает все проекты сам — пока он идёт, частые снимки пропускаются.
# Ночной, наоборот, дожидается конца частых (та же блокировка в backup.sh)
exec 9>/run/restic-backup.lock
flock -n 9 || { echo "идёт другой бэкап — пропуск"; exit 0; }

set -a; source /etc/restic/env; set +a

# Диск почти полон — не дописываем (о диске сообщает health-check, ночной бэкап тоже остановится)
USED=$(df --output=pcent "$RESTIC_REPOSITORY" | tail -1 | tr -dc 0-9)
if [ "$USED" -ge 90 ]; then
  echo "диск с $RESTIC_REPOSITORY заполнен на $USED% — снимки пропущены"
  exit 0
fi

# Проект снимается, если от :05 прошло кратное его интервалу число минут. Запуск мог опоздать
# (прошлый ещё шёл) — пока не дольше шага таймера, это та же минута. Шаг делит любой интервал
# (1, 5, 15, 30, 60), поэтому минута каждого проекта попадает на срабатывание таймера.
# BACKUP_HOURLY_MINUTE — задать минуту вместо текущей (сценарии тестов)
STEP=5
MINUTE=$((10#${BACKUP_HOURLY_MINUTE:-$(date +%M)}))

failed=()
taken=0
while read -r name db db_every files_every; do
  due_db=0
  due_files=0
  if [ "$db_every" -gt 0 ] && { [ -n "$ALL" ] || [ $(( (MINUTE + 55) % db_every )) -lt "$STEP" ]; }; then
    due_db=1
  fi
  if [ "$files_every" -gt 0 ] && { [ -n "$ALL" ] || [ $(( (MINUTE + 55) % files_every )) -lt "$STEP" ]; }; then
    due_files=1
  fi
  [ "$due_db" = 1 ] || [ "$due_files" = 1 ] || continue

  if [ "$due_db" = 1 ] && [ "$due_files" = 1 ]; then
    echo "=== $name (база и файлы)"
    /usr/local/bin/project-backup "$name" || failed+=("$name")
  elif [ "$due_db" = 1 ]; then
    echo "=== $name (база, каждые $db_every мин)"
    /usr/local/bin/project-backup --db-only "$name" || failed+=("$name")
  elif [ "$db" = postgres ]; then
    echo "=== $name (файлы, каждые $files_every мин)"
    /usr/local/bin/project-backup --files-only "$name" || failed+=("$name")
  else
    # У проекта нет базы — снимок файлов и есть его полный снимок
    echo "=== $name (файлы, каждые $files_every мин)"
    /usr/local/bin/project-backup "$name" || failed+=("$name")
  fi
  taken=$((taken + 1))
done < <(jq -r '.[] | select(.db_every != null or .files_every != null)
                | "\(.name) \(.db // "none") \(.db_every // 0) \(.files_every // 0)"' /etc/restic/projects.json)

# Сразу в S3 — всё, чего там ещё нет; не удалось — следующий запуск доложит пропущенное
if [ "$taken" -gt 0 ]; then
  /usr/local/bin/backup-s3-copy || failed+=("S3")
fi

if [ "${#failed[@]}" -gt 0 ]; then
  [ -s "$STATE/failed" ] || infra-log "частые снимки: ошибка — ${failed[*]} (journalctl -u backup-hourly)"
  echo "$(date '+%F %H:%M') ${failed[*]}" > "$STATE/failed"
  exit 1
fi
if [ -s "$STATE/failed" ]; then
  infra-log "частые снимки: снова получаются"
  rm -f "$STATE/failed"
fi
[ "$taken" -eq 0 ] || touch "$STATE/last-ok"
