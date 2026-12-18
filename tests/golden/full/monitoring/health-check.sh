#!/usr/bin/env bash
# Управляется Ansible (роль monitoring). Проверки сервера: каждая — функция check_*, их список —
# в конце файла. О проблеме проверка сообщает через problem "что" ["подробности"]: текст уходит
# в уведомление как есть, поэтому в нём — и что делать.
#   health-check.sh            — показать проблемы (вручную, tests/); ничего не отправляет
#   health-check.sh --notify   — каждые 10 минут (health-check.timer): в Telegram (infra-notify) —
#                                только что появилось и что прошло; пинг monitor_healthcheck_url
#   health-check.sh --summary  — раз в день (health-check-summary.timer): сводка в Telegram —
#                                всё в порядке или список проблем; диски, нагрузка, память,
#                                ошибки сайтов и баны CrowdSec за сутки, бэкап, напоминание
#                                об обновлении (если update.yml не запускали больше недели).
#                                Нет утренней сводки — сервер лежит
# Та же проблема с другими числами (диск 85% → 86%) — не новая: сравнивается «что» без цифр.
# Выросла до критичной — новая: в тексте появляется «КРИТИЧНО».
set -uo pipefail

MODE=${1:-}
case $MODE in ""|--notify|--summary) ;; *) echo "Использование: health-check.sh [--notify | --summary]" >&2; exit 2 ;; esac
SERVER=full
HC_URL="https://hc.fixture.test/monitor"
DISK_LIMIT=80
DISK_CRITICAL=90    # с этого заполнения ночной бэкап не пишется
MEM_LIMIT=10
PROJECT_MEM_LIMIT=85
SITE_5XX_LIMIT=10
PG_CONN_LIMIT=80
PG_IDLE_TX_MIN=5
CGROUP_ROOT=${HEALTH_CGROUP_ROOT:-/sys/fs/cgroup}
BACKUP_REPO=/var/backups/restic
ACME=/srv/infra/traefik/acme/acme.json
TRAEFIK_LOGS=${HEALTH_TRAEFIK_LOGS:-/srv/infra/traefik/logs}   # журнал запросов Traefik: ошибки сайтов за сутки (--summary)
PROJECTS=" api_one api_two blog crm lab shop static "     # проекты сервера; пробелы по краям — для поиска " имя "
UPDATE_CMD="sudo infra update"
UPDATE_STAMP=${HEALTH_UPDATE_STAMP:-/var/lib/update-last-run}  # отметка последнего update.yml (напоминание в --summary)
EVENTS=/var/log/infra.log                      # журнал событий: итог ночного бэкапа
HOURLY="shop crm lab"   # проекты с частыми снимками (backup_hourly)
HOURLY_LATE=60   # минут без удачных частых снимков — тревога
STATE=${HEALTH_STATE_DIR:-/var/lib/health-check}/problems   # о чём уже сообщили (--notify)
FAILED=${STATE%/*}/notify-failed               # не удалось отправить — повтор не раньше чем через час
RESOLVE_MIN=${HEALTH_RESOLVE_MINUTES:-30}      # «прошло» — когда проблемы нет столько минут
ROOTLESS_MAP=${HEALTH_ROOTLESS_MAP:-/usr/local/etc/infra-rootless.json}   # сокеты проектов без root
PROC_LOADAVG=${HEALTH_PROC_LOADAVG:-/proc/loadavg}
PROC_MEMINFO=${HEALTH_PROC_MEMINFO:-/proc/meminfo}
# IPv4 сервера: сайты проверяются запросом на него, как к своим доменам ходят проекты без root, — через
# Traefik и проект (TLS, роутер, бэкенд). Файрвол (запрос идёт через lo) и CrowdSec (IP сервера не банится)
# он не проходит: бан посетителей так не виден. Нет IPv4 — 127.0.0.1
SERVER_IP=192.0.2.1
# Страницы другого сервера (watch_sites в server.yml; формат проверил preflight): check_watch_sites
WATCH_SITES=(https://shop.other.test/ https://back.shop.other.test/api/health)
MAIL_ENABLED=true
MAIL_INBOUND_ENABLED=true
MAIL_INBOUND_PORT=10025
MAIL_DEFERRED_DIR=${HEALTH_MAIL_DEFERRED_DIR:-/var/spool/postfix/deferred}
TUNNEL_ENABLED=true
TUNNEL_PORTS=(13128 18080)
PG_WAL_ENABLED=true
PG_WAL_STATE_DIR=${HEALTH_PG_WAL_STATE_DIR:-/var/lib/infra-wal}
PG_WAL_DIR=${HEALTH_PG_WAL_DIR:-/var/lib/postgresql/17/main/pg_wal}
PG_WAL_LAG_MIN=30
PG_WAL_QUEUE_MB=1024
PG_WAL_MAX_AGE_H=36

PROBLEMS=""
BACKUP_EVENT=""    # один итог для проверки и утренней сводки
# problem "что" ["подробности"]: «что» без цифр — ключ проблемы для --notify
problem() { PROBLEMS+="$1"$'\t'"${2:-}"$'\n'; }

# Проект по рабочей папке compose: /srv/projects/shop/web → shop; не из папки проекта — пусто
project_of() {
  case $1 in /srv/projects/*) local d=${1#/srv/projects/}; echo "${d%%/*}" ;; esac
}

# ---------- Система ----------

# Диски заполнены больше порога — и кто занял место (проекты, локальные бэкапы, Docker)
check_disk() {
  local use mount full=() big d
  while read -r use mount; do
    if [ "${use%\%}" -ge "$DISK_CRITICAL" ]; then
      full+=("КРИТИЧНО: диск $mount заполнен на $use — ночной бэкап уже не пишется")
    elif [ "${use%\%}" -ge "$DISK_LIMIT" ]; then
      full+=("Диск $mount заполнен на $use (порог $DISK_LIMIT%)")
    fi
  done < <(df --output=pcent,target -x tmpfs -x devtmpfs -x overlay -x squashfs | tail -n +2)
  [ ${#full[@]} -gt 0 ] || return 0
  big=$(du -sxh /srv/projects/* "$BACKUP_REPO" /var/lib/docker 2>/dev/null | sort -rh | head -5 \
        | awk '{printf "%s %s, ", $2, $1}')
  for d in "${full[@]}"; do
    problem "$d" "Больше всего места: ${big%, }"
  done
}

# Безопасное сокращение команды контейнера (по аргументу на строку — Path и Args из docker inspect)
# для Telegram: без шеллов с -c, без флагов и их значений (где бывают токены/пароли), без URL,
# адресов IPv4 и длинных строк. До 3 безопасных слов, не длиннее 48 знаков
safe_container_cmd() {
  local line base skip=0 out="" count=0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if [ "$count" -eq 0 ]; then
      base=${line##*/}
      [[ $base =~ ^[A-Za-z0-9._+-]{1,32}$ ]] || return 0
      out=$base
      count=1
      case $base in sh|bash|dash|ash|zsh) break ;; esac
      continue
    fi
    if [ "$skip" -eq 1 ]; then
      skip=0
      continue
    fi
    case $line in
      -c|-e|--eval|--command) break ;;
      -*) [[ $line == *=* ]] || skip=1; continue ;;
    esac
    case $line in
      *://*|*@*|*=*|*:*|*..*|*[[:space:]]*) continue ;;
    esac
    [[ $line == /* ]] && line=${line##*/}
    [[ $line =~ ^[A-Za-z0-9._/-]{1,32}$ ]] || continue
    [[ $line =~ ^[0-9]+(\.[0-9]+){3}$ ]] && continue
    out+=" $line"
    count=$((count + 1))
    [ "$count" -lt 3 ] || break
  done
  printf '%s\n' "${out:0:48}"
}

# Нагрузка за 15 минут выше числа ядер — сервер перегружен (майнер, зависший процесс,
# фоновая задача); вдвое выше — КРИТИЧНО. Опрашивает системный и все rootless Docker
# (с таймаутом на сокет), хост-процессы (только comm) и даёт контекст свободной памяти
# и корневого диска. Детали — одной строкой (таб/перевод строки ломают разбор notify_changes)
check_cpu() {
  local load15 cores what="Сервер перегружен" sock stats all_stats="" active_stats=""
  local cname cpu mem_use status cmd extra containers="" procs mem_free disk_root details=""
  read -r _ _ load15 _ < "$PROC_LOADAVG"
  cores=$(nproc)
  LC_ALL=C awk -v l="$load15" -v c="$cores" 'BEGIN { exit !(l > c) }' || return 0
  if LC_ALL=C awk -v l="$load15" -v c="$cores" 'BEGIN { exit !(l > 2 * c) }'; then
    what="КРИТИЧНО: сервер перегружен"
  fi

  # Контейнеры из системного Docker и всех rootless-групп; битый или зависший сокет не вешает проверку
  while IFS= read -r sock; do
    stats=$(
      if [ -n "$sock" ]; then export DOCKER_HOST="$sock"; else unset DOCKER_HOST; fi
      timeout 8 docker stats --no-stream --format $'{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}' 2>/dev/null || true
    )
    [ -n "$stats" ] || continue
    while IFS=$'\t' read -r cname cpu mem_use; do
      [ -n "$cname" ] || continue
      all_stats+="${cpu%\%}"$'\t'"$sock"$'\t'"$cname"$'\t'"$cpu"$'\t'"$mem_use"$'\n'
    done <<<"$stats"
  done < <(printf '\n'; jq -r '[.[].sock] | unique[]' "$ROOTLESS_MAP" 2>/dev/null || true)

  if [ -n "$all_stats" ]; then
    active_stats=$(printf '%s' "$all_stats" | LC_ALL=C awk -F'\t' '$1 + 0 >= 1' | LC_ALL=C sort -t$'\t' -k1,1rn | head -3)
    while IFS=$'\t' read -r _ sock cname cpu mem_use; do
      [ -n "$cname" ] || continue
      extra=""
      mem_use=${mem_use// /}
      status=$(
        if [ -n "$sock" ]; then export DOCKER_HOST="$sock"; else unset DOCKER_HOST; fi
        timeout 5 docker ps --filter "name=^/${cname}$" --format '{{.Status}}' 2>/dev/null | head -1 || true
      )
      cmd=$(
        if [ -n "$sock" ]; then export DOCKER_HOST="$sock"; else unset DOCKER_HOST; fi
        timeout 5 docker inspect --format $'{{.Path}}\n{{range .Args}}{{.}}\n{{end}}' "$cname" 2>/dev/null \
          | safe_container_cmd || true
      )
      [ -n "$mem_use" ] && [ "$mem_use" != "--/--" ] && extra+="$mem_use"
      [ -n "$status" ] && extra+="${extra:+, }$status"
      [ -n "$cmd" ] && extra+="${extra:+, }$cmd"
      containers+="$cname $cpu${extra:+ ($extra)}, "
    done <<<"$active_stats"
  fi

  procs=$(ps -eo pcpu=,comm= 2>/dev/null \
          | LC_ALL=C awk '$2 != "ps" && $1 + 0 >= 1 { printf "%.1f %s\n", $1 + 0, $2 }' \
          | LC_ALL=C sort -k1,1rn | head -3 | awk '{ printf "%s %s%%, ", $2, $1 }')
  # Если активных (>1% CPU) сейчас нет (пик спал до проверки), показать топ-3 контейнеров как есть
  if [ -z "$containers" ] && [ -z "$procs" ] && [ -n "$all_stats" ]; then
    while IFS=$'\t' read -r _ _ cname cpu _; do
      [ -n "$cname" ] || continue
      containers+="$cname $cpu, "
    done < <(printf '%s' "$all_stats" | LC_ALL=C sort -t$'\t' -k1,1rn | head -3)
  fi

  mem_free=$(LC_ALL=C awk '/^MemTotal:/ { t = $2 } /^MemAvailable:/ { a = $2 } END { if (t > 0) printf "%.1f из %.1f ГБ", a / 1048576, t / 1048576 }' "$PROC_MEMINFO" 2>/dev/null || true)
  disk_root=$(df -h --output=pcent,avail / 2>/dev/null | awk 'NR == 2 { gsub(/ /, "", $1); printf "%s (свободно %s)", $1, $2 }' || true)

  [ -n "$containers" ] && details+="Контейнеры: ${containers%, }"
  [ -n "$procs" ] && details+="${details:+ · }Процессы: ${procs%, }"
  [ -n "$mem_free" ] && details+="${details:+ · }Память: свободно $mem_free"
  [ -n "$disk_root" ] && details+="${details:+ · }Диск /: занят на $disk_root"
  details=$(printf '%s' "$details" | tr '\t\r\n' '   ')
  problem "$what: нагрузка $load15 при $cores CPU" "$details"
}

# Свободной памяти (MemAvailable) меньше порога — скоро начнут убивать процессы
check_free_memory() {
  local total avail top
  read -r total avail < <(awk '/^MemTotal:/ { t = $2 } /^MemAvailable:/ { a = $2 } END { print t, a }' /proc/meminfo)
  [ $((avail * 100 / total)) -lt "$MEM_LIMIT" ] || return 0
  top=$(ps -eo rss=,comm= --sort=-rss | head -3 | awk '{printf "%s %d МБ, ", $2, $1 / 1024}')
  problem "Мало свободной памяти: $((avail / 1024)) из $((total / 1024)) МБ (порог $MEM_LIMIT%)" "Больше всех: ${top%, }"
}

# Процессы, убитые за час из-за лимита памяти (контейнер упирается в лимит или утечка)
check_memory() {
  local oom
  oom=$(journalctl -k --since "1 hour ago" -q --no-pager 2>/dev/null \
        | grep -o 'Killed process [0-9]* ([^)]*)' | sed 's/.*(\(.*\))$/\1/' | sort | uniq -c \
        | awk '{printf "%s ×%s, ", $2, $1}')
  if [ -n "$oom" ]; then
    problem "Нехватка памяти, убиты процессы: ${oom%, }. Поднимите лимит памяти сервиса или ищите утечку"
  fi
}

# Форматирование байтов в МБ/ГБ без GNU numfmt (для уведомлений и тестов)
fmt_bytes() {
  LC_ALL=C awk -v b="$1" 'BEGIN {
    if (b >= 1073741824) printf "%.1f ГБ", b / 1073741824
    else printf "%d МБ", int((b + 524288) / 1048576)
  }'
}

# Лимит памяти каждого проекта (proj-<проект>.slice: системный или systemd пользователя для rootless).
# Из MemoryCurrent вычитается inactive_file из memory.stat (очищаемый файловый кэш), чтобы чтение
# больших файлов и бэкапов не давало ложных тревог
check_project_memory() {
  [ "$PROJECT_MEM_LIMIT" -gt 0 ] || return 0
  local p user out k v cur max cg inact used pct cur_h max_h
  for p in $PROJECTS; do
    user=$(jq -r --arg p "$p" '.[$p].user // ""' "$ROOTLESS_MAP" 2>/dev/null || true)
    if [ -n "$user" ]; then
      out=$(timeout 5 systemctl --user -M "$user@" show "proj-$p.slice" \
        -p MemoryCurrent -p MemoryMax -p ControlGroup 2>/dev/null || true)
    else
      out=$(timeout 5 systemctl show "proj-$p.slice" \
        -p MemoryCurrent -p MemoryMax -p ControlGroup 2>/dev/null || true)
    fi
    cur=""; max=""; cg=""
    while IFS='=' read -r k v; do
      case $k in
        MemoryCurrent) cur=$v ;;
        MemoryMax) max=$v ;;
        ControlGroup) cg=$v ;;
      esac
    done <<<"$out"
    [[ $cur =~ ^[0-9]+$ && $max =~ ^[0-9]+$ && $max -gt 0 ]] || continue
    used=$cur
    if [ -n "$cg" ] && [ -r "$CGROUP_ROOT$cg/memory.stat" ]; then
      inact=$(awk '$1 == "inactive_file" { print $2; exit }' "$CGROUP_ROOT$cg/memory.stat" 2>/dev/null || true)
      if [[ $inact =~ ^[0-9]+$ ]]; then
        used=$(( cur > inact ? cur - inact : 0 ))
      fi
    fi
    pct=$(( used * 100 / max ))
    if [ "$pct" -ge "$PROJECT_MEM_LIMIT" ]; then
      cur_h=$(fmt_bytes "$used")
      max_h=$(fmt_bytes "$max")
      problem "Проект $p упирается в лимит памяти: ${pct}%" \
        "Занято $cur_h из $max_h (порог ${PROJECT_MEM_LIMIT}%). Проверить: sudo infra errors $p; поднять лимит — memory в /etc/infra/server.yml"
    fi
  done
}

# Проверки PostgreSQL: подключения к лимитам ролей/сервера и зависшие транзакции (idle in transaction).
# В уведомления попадают только имена ролей/баз и числа — без текстов SQL-запросов
check_postgres() {
  [ "$PG_CONN_LIMIT" -gt 0 ] || [ "$PG_IDLE_TX_MIN" -gt 0 ] || return 0
  command -v psql >/dev/null 2>&1 || return 0
  local rows name used lim pct names details user db cnt mins
  if [ "$PG_CONN_LIMIT" -gt 0 ]; then
    rows=$(timeout 10 runuser -u postgres -- psql -X -q -tA -F $'\t' -d postgres -c "
      WITH roles AS (
        SELECT r.rolname AS name, count(a.pid)::int AS used, r.rolconnlimit AS lim
        FROM pg_roles r LEFT JOIN pg_stat_activity a ON a.usename = r.rolname
        WHERE r.rolcanlogin AND r.rolconnlimit > 0
        GROUP BY r.rolname, r.rolconnlimit
      ),
      total AS (
        SELECT 'всего' AS name, count(*)::int AS used, current_setting('max_connections')::int AS lim
        FROM pg_stat_activity
      )
      SELECT name, used, lim, (used * 100 / lim) AS pct
      FROM (SELECT * FROM roles UNION ALL SELECT * FROM total) t
      WHERE lim > 0 AND used * 100 >= lim * $PG_CONN_LIMIT
      ORDER BY pct DESC, name;
    " 2>/dev/null) || return 0
    names=""; details=""
    while IFS=$'\t' read -r name used lim pct; do
      [ -n "$name" ] || continue
      names+="$name, "
      details+="$name: $used/$lim (${pct}%), "
    done <<<"$rows"
    if [ -n "$names" ]; then
      problem "Postgres: заканчиваются подключения (${names%, })" \
        "${details%, } (порог ${PG_CONN_LIMIT}%). Проверить: sudo infra errors; увеличить — db_conn_limit в /etc/infra/server.yml"
    fi
  fi
  if [ "$PG_IDLE_TX_MIN" -gt 0 ]; then
    rows=$(timeout 10 runuser -u postgres -- psql -X -q -tA -F $'\t' -d postgres -c "
      SELECT coalesce(usename, '?'), coalesce(datname, '?'), count(*)::int,
             max(extract(epoch FROM now() - xact_start)::int / 60)
      FROM pg_stat_activity
      WHERE state LIKE 'idle in transaction%'
        AND xact_start IS NOT NULL
        AND now() - xact_start >= make_interval(mins => $PG_IDLE_TX_MIN)
      GROUP BY usename, datname
      ORDER BY 4 DESC, 1, 2;
    " 2>/dev/null) || return 0
    names=""; details=""
    while IFS=$'\t' read -r user db cnt mins; do
      [ -n "$user" ] || continue
      names+="$user ($db), "
      details+="$user/$db: $cnt шт., до ${mins} мин, "
    done <<<"$rows"
    if [ -n "$names" ]; then
      problem "Postgres: зависшие транзакции (${names%, })" \
        "idle in transaction дольше ${PG_IDLE_TX_MIN} мин: ${details%, }. Проверить: sudo infra errors"
    fi
  fi
}

check_failed_units() {
  local units
  units=$(systemctl --failed --no-legend --plain | awk '{print $1}' | xargs)
  if [ -n "$units" ]; then
    problem "Упавшие сервисы: $units"
  fi
}

# Имена, которыми движок пользуется на каждом сервере: Let's Encrypt (сертификаты), Docker Hub (образы),
# Telegram (уведомления). Разрешилось хоть одно — DNS работает; ни одно — тревога (до 15 с, только когда
# DNS лежит). Уведомление о ней может не уйти — Telegram тоже по имени: его видно в sudo infra status,
# а в Telegram оно придёт, когда DNS вернётся (повтор раз в час)
DNS_NAMES="acme-v02.api.letsencrypt.org registry-1.docker.io api.telegram.org"
check_dns() {
  local name
  for name in $DNS_NAMES; do
    timeout 5 getent ahosts "$name" >/dev/null && return 0
  done
  problem "DNS сервера не отвечает: не разрешается ни одно из имён Let's Encrypt, Docker Hub, Telegram — встанут apt, выкладка, сертификаты и уведомления" \
    "Не разрешаются: $DNS_NAMES. Проверить: resolvectl status; хостер не пропускает публичные DNS — dns_servers в server.yml (ADMIN.md, «Остальное»)"
}

# SSH открыт мимо белого списка: разрешение в ufw на порт 22 (или на все порты) без пометки белого
# списка (ansible-wl) или ссылки доступа (infra-access) — например, ufw allow OpenSSH из образа
# хостера. Движок такие правила не трогает (удаляет только свои), а белый список с ними ничего не закрывает
check_ssh_open() {
  local rules
  rules=$(ufw show added 2>/dev/null | sed -n 's/^ufw allow //p' | grep -vE "comment '(ansible-wl|infra-access)" |
    sed -E "s/ comment '.*//" |
    grep -E "^(22|22/tcp|OpenSSH|ssh)$|(^| )port ([0-9,]*,)?22(,|$| )|^((in|on [^ ]+|from [^ ]+|to [^ ]+|proto [^ ]+) ?)*$" |
    paste -sd ';' - | sed 's/;/; /g')
  if [ -n "$rules" ]; then
    problem "SSH открыт мимо белого списка, правила ufw: $rules. Убрать: sudo ufw delete allow <правило> (свои адреса — admin_ips и ips людей в server.yml)"
  fi
}

# Проекты без root (rootless: true): Docker пользователя <проект>-run и маршруты Traefik к его
# контейнерам (project-traefik@<проект>) работают. Упавший Docker пользователя в «упавших службах»
# не виден — это служба его systemd, а не системного
check_rootless() {
  local p u down=""
  for p in $(jq -r 'keys[]' /usr/local/etc/infra-rootless.json 2>/dev/null); do
    u=$(jq -r --arg p "$p" '.[$p].user' /usr/local/etc/infra-rootless.json)
    systemctl --user -M "$u@" is-active -q infra-docker 2>/dev/null || down+="$p (Docker), "
    systemctl is-active -q "project-traefik@$p" || down+="$p (маршруты Traefik), "
  done
  if [ -n "$down" ]; then
    problem "Проекты без root не работают: ${down%, }. sudo systemctl --user -M <проект>-run@ status infra-docker; sudo systemctl status project-traefik@<проект>"
  fi
}

# Почта (роль mail): службы postfix/opendkim (и infra-mail-inbound при mail.inbound),
# очередь deferred и контроль открытых портов 25/587. Адреса и темы писем в Telegram не попадают
check_mail() {
  [ "$MAIL_ENABLED" = true ] || return 0
  local down="" deferred=0 old=0 open25 bad_ufw
  systemctl is-active -q postfix 2>/dev/null || down+="postfix, "
  systemctl is-active -q opendkim 2>/dev/null || down+="opendkim, "
  if [ "${MAIL_INBOUND_ENABLED:-false}" = true ]; then
    systemctl is-active -q infra-mail-inbound 2>/dev/null || down+="infra-mail-inbound, "
  fi
  if [ -n "$down" ]; then
    problem "Службы почты не работают: ${down%, }" "sudo infra-mail check; sudo journalctl -u postfix -u opendkim -u infra-mail-inbound -n 30"
  fi
  if [ -d "$MAIL_DEFERRED_DIR" ]; then
    deferred=$(find "$MAIL_DEFERRED_DIR" -type f 2>/dev/null | wc -l | tr -d ' ')
    old=$(find "$MAIL_DEFERRED_DIR" -type f -mmin +30 2>/dev/null | wc -l | tr -d ' ')
    if [ "$deferred" -gt 20 ] || [ "$old" -gt 0 ]; then
      problem "Зависла очередь почты: отложено $deferred писем (старше 30 мин: $old)" "sudo infra-mail queue; sudo journalctl -u postfix -n 40"
    fi
  fi
  open25=$(ss -lntH '( sport = :25 )' 2>/dev/null | awk 'NF { print $4 }' | xargs)
  if [ "${MAIL_INBOUND_ENABLED:-false}" = true ]; then
    if [ -z "$open25" ]; then
      problem "Входящая почта: порт 25 не слушается" "sudo infra-mail check; sudo infra apply --tags mail"
    fi
    if ! ss -lntH "( sport = :${MAIL_INBOUND_PORT:-10025} )" 2>/dev/null | grep -q .; then
      problem "Входящая почта: локальный мост infra-mail-inbound не слушает порт ${MAIL_INBOUND_PORT:-10025}" "sudo journalctl -u infra-mail-inbound -n 30"
    fi
    bad_ufw=$(ufw show added 2>/dev/null | awk '
      /^ufw allow / {
        sub(/^ufw allow /, "")
        if ($0 ~ /from (172\.20\.0\.0\/16|127\.)/) next
        if ($0 ~ /(^| )587(\/tcp)?( |$)/ || $0 ~ /(^| )port ([0-9,]*,)?587(,| |$)/) {
          out = (out ? out "; " : "") $0
        }
      }
      END { print out }')
    if [ -n "$bad_ufw" ]; then
      problem "Почтовый порт 587 открыт в ufw снаружи: $bad_ufw" "Убрать: sudo ufw delete allow <правило>"
    fi
  else
    if [ -n "$open25" ]; then
      problem "Порт 25 открыт на приём ($open25) — send-only релей должен его закрывать" "sudo infra apply --tags mail"
    fi
    bad_ufw=$(ufw show added 2>/dev/null | awk '
      /^ufw allow / {
        sub(/^ufw allow /, "")
        if ($0 ~ /from (172\.20\.0\.0\/16|127\.)/) next
        if ($0 ~ /(^| )(25|587)(\/tcp)?( |$)/ || $0 ~ /(^| )port ([0-9,]*,)?(25|587)(,| |$)/) {
          out = (out ? out "; " : "") $0
        }
      }
      END { print out }')
    if [ -n "$bad_ufw" ]; then
      problem "Почтовые порты 25/587 открыты в ufw снаружи: $bad_ufw" "Убрать: sudo ufw delete allow <правило>"
    fi
  fi
}

# Исходящий SSH-туннель (опционально, роль tunnel): активность службы infra-tunnel,
# наличие слушателей на локальных портах и отсутствие открытых снаружи правил UFW.
check_tunnel() {
  [ "$TUNNEL_ENABLED" = true ] || return 0
  local missing="" p regex="" bad_ufw
  if ! systemctl is-active -q infra-tunnel 2>/dev/null; then
    problem "Служба туннеля infra-tunnel не работает" "sudo infra-tunnel check; sudo journalctl -u infra-tunnel -n 30"
  fi
  for p in "${TUNNEL_PORTS[@]}"; do
    ss -lntH "( sport = :$p )" 2>/dev/null | grep -q . || missing+="$p, "
    regex+="${regex:+|}$p"
  done
  if [ -n "$missing" ]; then
    problem "Порты туннеля не слушаются: ${missing%, }" "sudo infra-tunnel check; sudo systemctl restart infra-tunnel"
  fi
  if [ -n "$regex" ]; then
    bad_ufw=$(ufw show added 2>/dev/null | awk -v re="$regex" '
      /^ufw allow / {
        sub(/^ufw allow /, "")
        if ($0 ~ /from (172\.20\.0\.0\/16|127\.)/) next
        if ($0 ~ ("(^| )(" re ")(/tcp)?( |$)") || $0 ~ ("(^| )port ([0-9,]*,)?(" re ")(,| |$)")) {
          out = (out ? out "; " : "") $0
        }
      }
      END { print out }')
    if [ -n "$bad_ufw" ]; then
      problem "Порты туннеля открыты в ufw снаружи: $bad_ufw" "Убрать: sudo ufw delete allow <правило>"
    fi
  fi
}

# ---------- Контейнеры ----------

check_restarting() {
  local names
  names=$(docker ps --filter status=restarting --format '{{.Names}}' 2>/dev/null | xargs)
  if [ -n "$names" ]; then
    problem "Контейнеры перезапускаются по кругу: $names"
  fi
}

# Работают, но не проходят свою проверку здоровья (healthcheck в compose): Traefik к таким не ведёт,
# сайт на них не открывается, а Docker сам их не перезапускает. «Запускается» (starting) — не
# тревога: так идут выкладка и первые секунды после запуска. Только running: упавшему Docker тоже
# ставит unhealthy, а перезапускающиеся — в check_restarting
check_unhealthy() {
  local names
  names=$(docker ps --filter health=unhealthy --filter status=running --format '{{.Names}}' 2>/dev/null | xargs)
  if [ -n "$names" ]; then
    problem "Контейнеры нездоровы (не проходят свой healthcheck): $names" \
      "Traefik к ним не ведёт — сайт на них не открывается. Почему: sudo project-compose <проект> logs --tail 50 <сервис>; перезапустить — sudo project-compose <проект> restart <сервис>"
  fi
}

# Упали и лежат (restart: no, исчерпан on-failure, убиты за нехватку памяти). Не считаются:
# остановленные вручную (docker stop, compose stop — коды 0, 130, 137, 143) и разовые
# (docker compose run). Уведомление повторяется, пока контейнер не поднят или не удалён.
check_crashed() {
  local cname code oom oneoff why crashed=""
  while IFS='|' read -r cname code oom oneoff; do
    [ "$oneoff" = True ] && continue
    if [ "$oom" = true ]; then
      why="нехватка памяти"
    else
      case $code in 0|130|137|143) continue ;; esac
      why="код $code"
    fi
    crashed+="${cname#/} ($why), "
  done < <(docker ps -aq --filter status=exited 2>/dev/null | xargs -r docker inspect --format \
    '{{.Name}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{index .Config.Labels "com.docker.compose.oneoff"}}' 2>/dev/null)
  if [ -n "$crashed" ]; then
    problem "Контейнеры упали и не перезапускаются: ${crashed%, }. Логи: sudo docker logs <имя>; поднять — sudo project-compose <проект> up -d, не нужен — sudo docker rm <имя>"
  fi
}

# Порты на 0.0.0.0 / [::] Docker открывает в интернет мимо ufw. По умолчанию порты
# публикуются на 127.0.0.1 (daemon.json), так бывает только при явном 0.0.0.0:.
check_open_ports() {
  local open
  open=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null \
    | awk '{ n = $1; for (i = 2; i <= NF; i++) if ($i ~ /^(0\.0\.0\.0|\[::\]|::):[0-9]+(-[0-9]+)?->/) { sub(/,$/, "", $i); printf "%s %s, ", n, $i } }')
  if [ -n "$open" ]; then
    problem "Порты открыты в интернет в обход файрвола: ${open%, }. Уберите 0.0.0.0 из ports: (сайты — через Traefik)"
  fi
}

# Контейнеры из папок проектов. Имя compose-проекта (name: в compose.yml) должно совпадать
# с папкой: по нему бэкап находит тома проекта, а slice — лимиты. Без name: проект называется
# «web», и его тома молча не попадают в бэкап. Без extends контейнер вне лимитов проекта.
check_compose_projects() {
  local cname cproject wdir cgroup dir wrong_name="" no_limits=""
  while IFS='|' read -r cname cproject wdir cgroup; do
    dir=$(project_of "$wdir")
    [ -n "$dir" ] || continue
    if [ "$cproject" != "$dir" ]; then
      wrong_name+="${cname#/} (name: $cproject, папка $dir), "
    elif [ "$cgroup" != "proj-$dir.slice" ]; then
      no_limits+="${cname#/}, "
    fi
  done < <(docker ps -aq 2>/dev/null | xargs -r docker inspect --format \
    '{{.Name}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{.HostConfig.CgroupParent}}' 2>/dev/null)
  if [ -n "$wrong_name" ]; then
    problem "Имя compose-проекта не совпадает с папкой, тома не попадают в бэкап: ${wrong_name%, }. Нужно name: <проект> в compose.yml"
  fi
  if [ -n "$no_limits" ]; then
    problem "Контейнеры вне лимитов проекта (нет extends из base.yml): ${no_limits%, }"
  fi
}

# Папка проекта web/ целиком смонтирована в контейнер на запись: взломанное приложение подменит
# compose.yml и .env, а их запускает root (project-compose, автовыкладка). Монтировать на запись —
# подпапки (media, private), саму web/ — только на чтение (docs/team-reference.md, «Правила для compose»)
check_web_mounts() {
  local rw
  rw=$(docker ps -q 2>/dev/null | xargs -r docker inspect --format \
    '{{.Name}}{{range .Mounts}}{{if and (eq .Type "bind") .RW}} {{.Source}}{{end}}{{end}}' 2>/dev/null |
    awk '{ for (i = 2; i <= NF; i++) if ($i ~ /^\/srv\/projects\/[^\/]+\/web\/?$/) { printf "%s, ", substr($1, 2); break } }')
  if [ -n "$rw" ]; then
    problem "Папка проекта web/ смонтирована в контейнер на запись: ${rw%, }. Взломанное приложение подменит compose.yml и .env — их запускает root. На запись — только подпапки (media), web/ — :ro"
  fi
}

# ---------- Тома вне бэкапа ----------
# Бэкап берёт тома проекта по метке compose-проекта, восстановление — только с именем
# <проект>_<ключ> (project-backup, project-restore). Ошибка в compose незаметна, пока
# не понадобится восстановление, поэтому проверяется здесь.

# Тома со своим name: или external: true (созданы руками). Анонимные тома (имя из 64 знаков) —
# временные, пропадают при docker compose down: по ним не предупреждаем.
check_project_volumes() {
  local cname wdir volumes dir v foreign=""
  while IFS='|' read -r cname wdir volumes; do
    dir=$(project_of "$wdir")
    [ -n "$dir" ] || continue
    for v in ${volumes//,/ }; do
      [[ $v =~ ^[0-9a-f]{64}$ ]] && continue
      case $v in "${dir}"_*) ;; *) foreign+="${cname#/} → $v, " ;; esac
    done
  done < <(docker ps -aq 2>/dev/null | xargs -r docker inspect --format \
    '{{.Name}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}},{{end}}{{end}}' 2>/dev/null)
  if [ -n "$foreign" ]; then
    problem "Тома не попадут в бэкап или не восстановятся (свой name: или external): ${foreign%, }. Данные — в томе без name: (имя <проект>_<ключ>)"
  fi
}

# Тома compose, которые не относятся ни к одному проекту сервера: остались от запуска
# без name: или от проекта, убранного из server.yml
check_orphan_volumes() {
  local vname vproject orphan=""
  while IFS='|' read -r vname vproject; do
    [ -n "$vproject" ] && [ "$vproject" != traefik ] || continue
    case $PROJECTS in *" $vproject "*) continue ;; esac
    orphan+="$vname, "
  done < <(docker volume ls --format '{{.Name}}|{{.Label "com.docker.compose.project"}}' 2>/dev/null)
  if [ -n "$orphan" ]; then
    problem "Тома не относятся ни к одному проекту и не попадают в бэкап: ${orphan%, }. Перенесите данные в том проекта или удалите"
  fi
}

# ---------- Сертификаты ----------
# Traefik продлевает сертификаты Let's Encrypt за 30 дней до конца. Осталось меньше 10 —
# продление не работает (DNS смотрит не сюда, порт 80 закрыт, лимиты LE). Проверяются только
# домены из labels работающих контейнеров: сертификаты убранных сайтов — не повод для тревоги.
check_certificates() {
  local host pem end expiring=""
  [ -s "$ACME" ] || return 0
  for host in $(docker ps --format '{{.Labels}}' 2>/dev/null | grep -o 'Host(`[^`]*`)' | sed 's/^Host(`//; s/`)$//' | sort -u); do
    pem=$(jq -r --arg d "$host" \
      '[.[].Certificates[]? | select(.domain.main == $d or ((.domain.sans // []) | index($d)))][0].certificate // empty' "$ACME")
    [ -n "$pem" ] || continue     # ещё не выпущен (DNS не переключён) — не тревога
    if ! base64 -d <<<"$pem" | openssl x509 -noout -checkend $((10 * 86400)) >/dev/null 2>&1; then
      end=$(base64 -d <<<"$pem" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
      expiring+="$host (до $end), "
    fi
  done
  if [ -n "$expiring" ]; then
    problem "Сертификаты скоро истекут, Traefik не смог продлить: ${expiring%, }. Причина — в логе: cd ${ACME%/acme/acme.json} && sudo docker compose logs traefik | grep -i acme"
  fi
}

# ---------- Сайты ----------
# Главная / каждого домена из labels Traefik — с самого сервера: 5xx или нет ответа — сбой; 2xx–4xx
# (редирект, admin-only, 404 у API) — сайт отвечает. back.<домен> — бэкенд сайта web-start: у него /api/health,
# сбой — любой ответ, кроме 200. Сертификат не проверяется (-k): это check_certificates.
# Время ограничено при любом числе сайтов (бэкенды висят — до 15 с на запрос): первые SITES_MAX доменов,
# по SITES_PARALLEL запросов сразу; худший случай — 3 волны × 15 с, пауза 10 с, повтор 3 × 15 с = 100 с
SITES_MAX=30
SITES_PARALLEL=10
SITE_HOSTS=""

# Путь проверки: у back.<домен> — /api/health, у остальных — пусто, то есть главная /
site_path() {
  case $1 in back.*) echo /api/health ;; esac
}

# Сбой по коду ответа: у back.<домен> — всё, кроме 200; у остальных — 5xx и 000
site_down() {
  case $1 in
    back.*) [ "$2" != 200 ] ;;
    *) [[ $2 == 5?? || $2 == 000 ]] ;;
  esac
}

# Код ответа главной (у back.<домен> — /api/health); 000 — нет ответа (таймаут, отказ в соединении, обрыв)
site_code() {
  local code path
  path=$(site_path "$1")
  code=$(curl -sk -o /dev/null -w '%{http_code}' --noproxy '*' --connect-timeout 5 -m 15 \
    -A infra-health-check --resolve "$1:443:$SERVER_IP" "https://$1${path:-/}" 2>/dev/null)
  if [[ $code =~ ^[0-9]{3}$ ]]; then echo "$code"; else echo 000; fi
}

# «домен код» по строке на домен, в порядке ответов: волнами по SITES_PARALLEL запросов
site_codes() {
  local host n=0
  for host in "$@"; do
    echo "$host $(site_code "$host")" &
    (( ++n % SITES_PARALLEL )) || wait
  done
  wait
}

# Домены из labels — в цикле по Docker, проверка — одна на все (check_sites). Только работающие здоровые
# и без healthcheck: о нездоровых, перезапускающихся и упавших уже говорят проверки выше
collect_sites() {
  SITE_HOSTS+=$(docker ps --filter status=running --filter health=healthy --filter health=none --format '{{.Labels}}' 2>/dev/null |
    grep -o 'Host([^)]*)' | grep -o '`[^`]*`' | tr -d '`' | sort -u)$'\n'
}

# Имена роутеров Traefik из labels работающих контейнеров, и больных тоже: только их ошибки — в сводке (site_errors).
# Имя — буквы, цифры, «-» и «_»: другое в сводку не попадает
SITE_ROUTERS=""
collect_routers() {
  SITE_ROUTERS+=$(docker ps --filter status=running --format '{{.Labels}}' 2>/dev/null |
    grep -o 'traefik\.http\.routers\.[A-Za-z0-9_-]*\.' | cut -d. -f4 | sort -u)$'\n'
}

# Сбой — повтор через 10 с: выкладка контейнера без healthcheck — не тревога. Сначала домены общего
# Docker, потом проектов без root: сверх SITES_MAX — не проверены, строкой в подробностях
check_sites() {
  local host code hosts=() failing=() down="" codes="" skipped=0
  while read -r host; do
    [[ $host =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || continue     # не имя домена — не проверяем
    if [ ${#hosts[@]} -lt "$SITES_MAX" ]; then hosts+=("$host"); else skipped=$((skipped + 1)); fi
  done < <(awk 'NF && !seen[$0]++' <<<"$SITE_HOSTS")
  [ ${#hosts[@]} -gt 0 ] || return 0
  while read -r host code; do
    if site_down "$host" "$code"; then failing+=("$host"); fi
  done < <(site_codes "${hosts[@]}")
  [ ${#failing[@]} -gt 0 ] || return 0
  sleep 10
  while read -r host code; do
    site_down "$host" "$code" || continue
    down+="$host "
    [ "$code" != 000 ] || code="нет ответа за 15 с"
    codes+="$host$(site_path "$host") — $code, "
  done < <(site_codes "${failing[@]}" | sort)
  [ "$skipped" -eq 0 ] || codes+="не проверены: $skipped (проверяются первые $SITES_MAX доменов), "
  if [ -n "$down" ]; then
    problem "Сайты не отвечают (проверка с самого сервера): ${down% }" \
      "${codes%, }. Проверить: curl -sk -o /dev/null -w '%{http_code}\n' --resolve <домен>:443:$SERVER_IP https://<домен>/ (у back.* — https://<домен>/api/health). Почему: sudo project-compose <проект> logs --tail 50; если выше упавшие или нездоровые контейнеры — причина скорее в них"
  fi
}

# Страницы другого сервера (WATCH_SITES): лёг целиком — его сводка не придёт, а сообщение придёт отсюда.
# Запрос — как у посетителя, через обычный DNS, все адреса разом (их до 10); сбой — 5xx и нет ответа,
# 2xx–4xx — сервер отвечает (это проверка сервера, не приложения). Сбой — повтор упавших через 30 с:
# мигание сети — не тревога; худший случай — 15 + 30 + 15 = 60 с. DNS этого сервера не отвечает
# (check_dns, выше) — не проверяются: тревога была бы о чужом сервере, а лежит свой
watch_codes() {
  local url code
  for url in "$@"; do
    {
      code=$(curl -sk -o /dev/null -w '%{http_code}' --noproxy '*' --connect-timeout 5 -m 15 \
        -A infra-health-check "$url" 2>/dev/null)
      [[ $code =~ ^[0-9]{3}$ ]] || code=000
      echo "$url $code"
    } &
  done
  wait
}

check_watch_sites() {
  [ ${#WATCH_SITES[@]} -gt 0 ] || return 0
  [[ $PROBLEMS != *"DNS сервера не отвечает"* ]] || return 0
  local url code failing=() down="" codes=""
  while read -r url code; do
    [[ $code == 5?? || $code == 000 ]] && failing+=("$url")
  done < <(watch_codes "${WATCH_SITES[@]}")
  [ ${#failing[@]} -gt 0 ] || return 0
  sleep 30
  while read -r url code; do
    [[ $code == 5?? || $code == 000 ]] || continue
    down+="$url "
    [ "$code" != 000 ] || code="нет ответа за 15 с"
    codes+="$url — $code, "
  done < <(watch_codes "${failing[@]}" | sort)
  [ -n "$down" ] || return 0
  problem "Сайты другого сервера не отвечают (проверка с $SERVER): ${down% }" \
    "${codes%, }. Сервер лёг целиком или сеть до него: открыть адрес с компьютера, зайти на сервер по SSH, панель хостера; его сводка не придёт"
}

# ---------- Автовыкладка и обновления ----------

# Не удалась: project-deploy оставляет <проект>.failed — когда, на каком шаге и что работает теперь.
# Отметки проектов без автовыкладки убирает роль project
check_autodeploy() {
  local f p failed
  for f in /var/lib/project-deploy/*.failed; do
    [ -e "$f" ] || continue
    p=$(basename "$f" .failed) failed=$(cat "$f")
    case $failed in
      # ручной project-deploy <проект> to <тег>: причину администратор видел в выводе команды, таймер эту версию не выложит
      *" вручную (to "*)
        problem "Выкладка $p не удалась: $failed. Причина — в выводе команды; приложение — sudo project-compose $p logs --tail 50. DEPLOY_IMAGE в .env прежний; повторить — sudo project-deploy $p to <тег>" ;;
      *) problem "Автовыкладка $p не удалась: $failed. Причина: sudo journalctl -u project-deploy@$p -n 50. Исправленная версия выложится сама" ;;
    esac
  done
}

# Текущий журнал первым: при ротации его запись либо прочитаем из него, либо найдём в .1.
last_backup_event() {
  local pattern='^[0-9-]+ [0-9:]+ [^ ]+ бэкап: ' last
  last=$(grep -E "$pattern" "$EVENTS" 2>/dev/null | tail -1) || true
  if [ -n "$last" ]; then
    printf '%s\n' "$last"
  else
    grep -E "$pattern" "$EVENTS.1" 2>/dev/null | tail -1 || true
  fi
}

# Ночной бэкап — по журналу событий: последний итог не «готово» или старше 26 часов (таймер
# не сработал). Записей ещё нет — не тревога
check_backup() {
  local when
  BACKUP_EVENT=$(last_backup_event)
  [ -n "$BACKUP_EVENT" ] || return 0
  when=$(cut -c1-16 <<<"$BACKUP_EVENT")
  case $BACKUP_EVENT in
    *"бэкап: готово"*)
      if [ $(( $(date +%s) - $(date -d "$when" +%s) )) -gt $((26 * 3600)) ]; then
        problem "Ночной бэкап не делался с $when" "sudo systemctl status backup.timer; sudo journalctl -u backup -n 30"
      fi ;;
    *) problem "Ночной бэкап: ${BACKUP_EVENT#* бэкап: }" "$when; sudo journalctl -u backup -n 50" ;;
  esac
}

# Частые снимки (backup_hourly): последний прогон не удался — или удачного не было дольше
# HOURLY_LATE минут: трёх шагов таймера, но не меньше часа (таймер не срабатывает; пока идёт ночной
# бэкап, снимки пропускаются). Удачного ещё не было вовсе (только что включили) — не тревога
check_backup_hourly() {
  [ -n "$HOURLY" ] || return 0
  local dir=/var/lib/backup-hourly
  if [ -s "$dir/failed" ]; then
    problem "Частые снимки не получаются: $(cat "$dir/failed")" "sudo journalctl -u backup-hourly -n 50"
  elif [ -n "$(find "$dir/last-ok" -mmin +"$HOURLY_LATE" 2>/dev/null)" ]; then
    problem "Частых снимков не было с $(date -r "$dir/last-ok" '+%F %H:%M')" "sudo systemctl status backup-hourly.timer; sudo journalctl -u backup-hourly -n 30"
  fi
}

# ---------- WAL-архивирование Postgres (PITR в S3, docs/wal.md) ----------
# При недоступности S3 WAL остаются в pg_wal, а об ошибке и росте очереди сразу сообщает мониторинг.
check_pg_wal() {
  [ "$PG_WAL_ENABLED" = true ] || return 0
  local wal_mb age_min
  if [ -s "$PG_WAL_STATE_DIR/archive-failed" ]; then
    problem "WAL-архив Postgres не отправляется в S3: $(head -1 "$PG_WAL_STATE_DIR/archive-failed")" \
      "sudo infra-wal status; sudo tail -30 /var/log/pgbackrest/main-archive-push.log"
  elif [ "$PG_WAL_LAG_MIN" -gt 0 ] && [ -f "$PG_WAL_STATE_DIR/archive-last-ok" ] \
       && [ -n "$(find "$PG_WAL_STATE_DIR/archive-last-ok" -mmin +"$PG_WAL_LAG_MIN" 2>/dev/null)" ]; then
    problem "WAL-архив Postgres не обновлялся с $(date -r "$PG_WAL_STATE_DIR/archive-last-ok" '+%F %H:%M')" \
      "sudo infra-wal status"
  fi
  if [ "$PG_WAL_QUEUE_MB" -gt 0 ] && [ -d "$PG_WAL_DIR" ]; then
    wal_mb=$(du -sm "$PG_WAL_DIR" 2>/dev/null | awk '{print $1}')
    if [ "${wal_mb:-0}" -ge "$PG_WAL_QUEUE_MB" ]; then
      problem "Очередь WAL Postgres выросла до ${wal_mb} МБ (порог ${PG_WAL_QUEUE_MB} МБ)" \
        "S3 недоступен? sudo infra-wal status"
    fi
  fi
  if [ -s "$PG_WAL_STATE_DIR/backup-failed" ]; then
    problem "Базовый бэкап Postgres (WAL) не удался: $(head -1 "$PG_WAL_STATE_DIR/backup-failed")" \
      "sudo journalctl -u infra-wal-backup -n 50; sudo infra-wal status"
  elif [ -f "$PG_WAL_STATE_DIR/backup-last-ok" ]; then
    age_min=$(( PG_WAL_MAX_AGE_H * 60 ))
    if [ -n "$(find "$PG_WAL_STATE_DIR/backup-last-ok" -mmin +"$age_min" 2>/dev/null)" ]; then
      problem "Базовый бэкап Postgres (WAL) не делался с $(date -r "$PG_WAL_STATE_DIR/backup-last-ok" '+%F %H:%M')" \
        "sudo systemctl status infra-wal-backup.timer; sudo infra-wal status"
    fi
  fi
}

# ---------- Итог: список проблем, уведомления, сводка ----------
# Для людей: «что», под ним подробности
render() { awk -F'\t' 'NF { print "• " $1; if ($2 != "") print "  " $2 }' <<<"$1"; }

# Ключ проблемы — «что» без цифр: та же проблема с другими числами — та же
key_of() { sed -E 's/[0-9]+([.,][0-9]+)?//g' <<<"$1"; }

# --notify: в Telegram — что появилось и что прошло с прошлой проверки; ничего не изменилось —
# ни одного запроса в Telegram. О чём сообщили — в $STATE: ключ, текст, когда видели последний раз.
# Не долбить:
#  - «прошло» — когда проблемы нет $RESOLVE_MIN минут: то пропадает, то появляется (нагрузка
#    у порога, контейнер в перезапусках) — одно сообщение, а не каждые 10 минут. Сразу — если
#    вместо неё появилась другая (диск 85% → «КРИТИЧНО»): одним сообщением;
#  - не отправилось (Telegram недоступен) — следующая попытка не раньше чем через час,
#    накопленное — одним сообщением.
notify_changes() {
  local ts now="" old old_keys new_keys added="" resolved="" key what details seen msg=""
  ts=$(date +%s)
  old=$(cat "$STATE" 2>/dev/null || true)
  old_keys=$(cut -f1 <<<"$old")
  install -d -m 0700 "${STATE%/*}"
  while IFS=$'\t' read -r what details; do
    [ -n "$what" ] || continue
    key=$(key_of "$what")
    now+="$key"$'\t'"$what"$'\t'"$ts"$'\n'
    grep -qxF -- "$key" <<<"$old_keys" || added+="$what"$'\t'"$details"$'\n'
  done <<<"$PROBLEMS"
  new_keys=$(cut -f1 <<<"$now")
  while IFS=$'\t' read -r key what seen; do
    [ -n "$key" ] || continue
    grep -qxF -- "$key" <<<"$new_keys" && continue
    [[ $seen =~ ^[0-9]+$ ]] || seen=0
    if [ -z "$added" ] && [ $((ts - seen)) -lt $((RESOLVE_MIN * 60)) ]; then
      now+="$key"$'\t'"$what"$'\t'"$seen"$'\n'    # пропала недавно — пока не «прошло»
    else
      resolved+="$what"$'\n'
    fi
  done <<<"$old"
  if [ -n "$added$resolved" ]; then
    [ -z "$(find "$FAILED" -mmin -60 2>/dev/null)" ] || return 0    # недавно не вышло — ждём
    [ -z "$added" ] || msg+="⚠️ $SERVER — новое:"$'\n'"$(render "$added")"$'\n'
    [ -z "$resolved" ] || msg+="✅ $SERVER — прошло:"$'\n'"$(render "$resolved")"$'\n'
    if ! infra-notify "$msg"; then
      touch "$FAILED"
      return 0
    fi
    rm -f "$FAILED"
  fi
  printf '%s' "$now" > "$STATE"
}

# Пинг healthchecks (monitor_healthcheck_url, если задан): есть проблемы — /fail с их списком
ping_healthchecks() {
  [ -n "$HC_URL" ] || return 0
  if [ -n "$PROBLEMS" ]; then
    curl -fsS -m 10 --retry 3 -o /dev/null --data-raw "$(render "$PROBLEMS")" "$HC_URL/fail" || true
  else
    curl -fsS -m 10 --retry 3 -o /dev/null "$HC_URL" || true
  fi
}

# Ошибки сайтов с <ГГГГММДДччммсс UTC> до <ГГГГММДДччммсс UTC> (--summary): ответы 5xx по роутерам Traefik из журнала
# запросов — access.log.1 (вчерашний, не сжат: delaycompress) и access.log; ротация чаще раза в сутки (maxsize) — число
# меньше настоящего. Строку журнала пишет Traefik по запросу посетителя — путь в ней чужой. Берутся время (UTC, +0000)
# и хвост, который пишет только Traefik: код, размер, "-" "-" (Referer и User-Agent не пишутся: заголовков в accessLog
# нет), номер запроса, роутер, адрес бэкенда, время ответа. Целую строку посетитель дописал бы именем пользователя
# из адреса (http://a%0a<строка>%0ab@сайт/ — Traefik пишет его как есть, %0a — перевод строки): его Traefik не пишет
# (accessLog.fields.names.ClientUsername: drop, роль traefik) — счёт держится на этой настройке. Строки позже второй
# границы (дата из будущего считалась бы в каждой сводке до ротации) — мимо; без неё — без верхней границы.
# Роутер — только из labels контейнеров сервера (SITE_ROUTERS), иначе мимо;
# адреса, пути и посетители в вывод не попадают. Вывод — до пяти сайтов с наибольшим числом:
# «luk-app: 502 — 3, 504 — 1; med-api: 500 — 2»; 5xx нет — «нет»; ни одной строки не разобрать — «журнал не разобран…»;
# нет файлов журнала — пусто и код 1. Только POSIX awk: на сервере mawk
site_errors() {
  local files=() f out min=${3:-1}
  for f in "$TRAEFIK_LOGS/access.log.1" "$TRAEFIK_LOGS/access.log"; do [ -f "$f" ] && files+=("$f"); done
  [ ${#files[@]} -gt 0 ] || return 1
  out=$(LC_ALL=C awk -v cutoff="$1" -v until="${2:-99991231235959}" -v min="$min" -v routers="${SITE_ROUTERS//$'\n'/ }" '
    BEGIN {
      split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " ")
      for (i = 1; i <= 12; i++) mon[m[i]] = sprintf("%02d", i)
      k = split(routers, r, " "); for (i = 1; i <= k; i++) if (r[i] ~ /^[A-Za-z0-9_-]+$/) own[r[i]] = 1
    }
    # 127.0.0.1 - - [24/Oct/2026:08:30:58 +0000] "GET /a HTTP/1.1" 502 11 "-" "-" 13 "luk-app@docker" "http://172.18.0.5:80" 0ms
    !match($0, /^[^[]*\[[0-3][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-2][0-9]:[0-5][0-9]:[0-6][0-9] \+0000\] "/) { next }
    {
      t = substr($0, RSTART + RLENGTH - 29, 20)                 # 24/Oct/2026:08:30:58 → 20261024083058
      if (!(substr(t, 4, 3) in mon)) next
      ts = substr(t, 8, 4) mon[substr(t, 4, 3)] substr(t, 1, 2) substr(t, 13, 2) substr(t, 16, 2) substr(t, 19, 2)
    }
    !match($0, /" [1-5][0-9][0-9] [0-9]+ "-" "-" [0-9]+ "[^"]*" "[^"]*" [0-9]+ms$/) { next }
    {
      ok++
      code = substr($0, RSTART + 2, 3)
      if (ts < cutoff || ts > until || code < 500) next
      s = substr($0, RSTART); match(s, /"[^"]*" "[^"]*" [0-9]+ms$/)
      name = substr(s, RSTART + 1); name = substr(name, 1, index(name, "\"") - 1); sub(/@[a-z]+$/, "", name)
      if (!(name in own)) next
      n[name]++; c[name, code]++
    }
    END {
      if (NR && !ok) { print "?"; exit }
      for (name in n) {
        if (n[name] < min) continue
        s = ""
        for (k = 500; k <= 599; k++) if ((name, k) in c) s = s (s == "" ? "" : ", ") k " — " c[name, k]
        printf "%d\t%s: %s\n", n[name], name, s
      }
    }' "${files[@]}" 2>/dev/null | sort -t "$(printf '\t')" -k1,1nr -k2,2 | head -5 | cut -f2)
  case $out in
    "") echo "нет" ;;
    "?") echo "журнал не разобран (сменился формат Traefik?) — sudo tail $TRAEFIK_LOGS/access.log" ;;
    *) printf '%s\n' "$out" | paste -sd ';' - | sed 's/;/; /g' ;;
  esac
}

# Всплеск ответов 5xx за последние 10 минут по роутерам сервера (из журнала Traefik).
# В Telegram попадают только имена роутеров из labels и числа — без URL и IP посетителей.
# Неизвестный формат журнала не дублируется каждые 10 минут (об этом сообщает утренняя сводка)
check_site_5xx() {
  [ "$SITE_5XX_LIMIT" -gt 0 ] || return 0
  local cutoff until out names
  cutoff=$(date -u -d '10 minutes ago' +%Y%m%d%H%M%S 2>/dev/null) || return 0
  until=$(date -u -d '5 minutes' +%Y%m%d%H%M%S 2>/dev/null) || return 0
  out=$(site_errors "$cutoff" "$until" "$SITE_5XX_LIMIT") || return 0
  case $out in ""|"нет"|"журнал не разобран"*) return 0 ;; esac
  names=$(printf '%s\n' "$out" | awk -F'; ' '{ for (i = 1; i <= NF; i++) { sub(/:.*/, "", $i); printf "%s%s", (i > 1 ? ", " : ""), $i } }')
  problem "Всплеск ошибок 5xx за 10 минут: $names" \
    "$out (порог $SITE_5XX_LIMIT). Подробности: sudo infra errors"
}

# Баны CrowdSec за сутки (--summary): сколько разных адресов забанил сам сервер — всего и по сценариям. cscli alerts list
# без -a — только свои тревоги, без списков сообщества; -l 0 — все (по умолчанию — не больше 50). В счёт — тревоги
# с решением ban, кроме simulated; адрес, забаненный несколько раз, — один (бан на 4 часа даёт за сутки несколько тревог).
# Сценарий — без «crowdsecurity/»; имя не из [A-Za-z0-9_./-] (ручной бан cscli decisions add — «manual 'ban' from '…'»
# или своя причина) — «другие». Четыре самых частых и http-crawl-non_statics пятым, если был и не вошёл: набирают ли
# его посетители кабинетов из одного офиса. Адреса посетителей в Telegram (чужой сервис) не уходят — только имена
# сценариев и числа:
# «108 адресов — http-probing 67, http-sensitive-files 53, …»; банов нет — «нет»; нет cscli, ошибка, нет ответа
# за 20 с (LAPI) или ответ не разобран — пусто и код 1
crowdsec_bans() {
  local json out
  command -v cscli >/dev/null || return 1
  json=$(timeout 20 cscli alerts list --since 24h -l 0 -o json 2>/dev/null) || return 1
  out=$(jq -r '
    def addr: if . % 10 == 1 and . % 100 != 11 then "адрес"
              elif . % 10 >= 2 and . % 10 <= 4 and (. % 100 < 12 or . % 100 > 14) then "адреса" else "адресов" end;
    map(select(.simulated != true and ((.decisions // []) | any(.type == "ban")))
        | {ip: .source.value, s: (.scenario // "" | tostring | ltrimstr("crowdsecurity/")
                                  | if test("^[A-Za-z0-9_./-]+$") then . else "другие" end)})
    | (map(.ip) | unique | length) as $all
    | if $all == 0 then "нет" else
        (group_by(.s) | map({s: .[0].s, n: (map(.ip) | unique | length)}) | sort_by(-.n, .s)) as $by
        | "\($all) \($all | addr) — " + ($by[:4] + [$by[4:][] | select(.s == "http-crawl-non_statics")]
                                         | map("\(.s) \(.n)") | join(", "))
      end' <<<"$json" 2>/dev/null) || return 1
  [ -n "$out" ] || return 1
  printf '%s\n' "$out"
}

# Напоминание об обновлениях (--summary): update.yml запускают раз в неделю (ADMIN.md, «Регулярно»)
# и он обновляет отметку. Плановое обслуживание — не авария: в список проблем и --notify не попадает,
# заголовок сводки в «проблемы» не переводит. Отметки нет или свежее недели — пусто и код 1
update_reminder() {
  local since
  [ -f "$UPDATE_STAMP" ] && [ -n "$(find "$UPDATE_STAMP" -mtime +7 2>/dev/null)" ] || return 1
  since=$(date -r "$UPDATE_STAMP" +%F 2>/dev/null) || return 1
  printf 'update.yml не запускали с %s — %s\n' "$since" "$UPDATE_CMD"
}

# --summary: раз в день — всё в порядке или проблемы; диски, нагрузка, память, ошибки сайтов, баны CrowdSec,
# последний бэкап и напоминание об обновлении
summary() {
  local head disks load15 mem errors bans backup reminder
  if [ -z "$PROBLEMS" ]; then head="✅ $SERVER: всё в порядке"; else head="⚠️ $SERVER: проблемы"; fi
  disks=$(df --output=target,pcent -x tmpfs -x devtmpfs -x overlay -x squashfs | tail -n +2 | awk '{printf "%s %s, ", $1, $2}')
  read -r _ _ load15 _ < /proc/loadavg
  mem=$(awk '/^MemTotal:/ { t = $2 } /^MemAvailable:/ { a = $2 } END { printf "%.1f из %.1f ГБ", a / 1048576, t / 1048576 }' /proc/meminfo)
  errors=$(site_errors "$(date -u -d '24 hours ago' +%Y%m%d%H%M%S)" "$(date -u -d '5 minutes' +%Y%m%d%H%M%S)") && errors="
Ошибки сайтов за сутки (5xx): $errors"
  bans=$(crowdsec_bans) && bans="
Баны CrowdSec за сутки: $bans"
  backup=$(awk 'NF { t = $1 " " substr($2, 1, 5); $1 = $2 = $3 = ""; sub(/^ +/, ""); print $0 " (" t ")" }' <<<"$BACKUP_EVENT")
  reminder=$(update_reminder) && reminder="
Напоминание: $reminder"
  infra-notify "$head
Диски: ${disks%, }
Нагрузка: $load15 при $(nproc) CPU · свободно памяти $mem$errors$bans
Бэкап: ${backup:-записей ещё нет}$reminder${PROBLEMS:+
$(render "$PROBLEMS")}"
}

# ---------- Все проверки ----------
check_disk
check_cpu
check_free_memory
check_memory
check_project_memory
check_failed_units
check_dns
check_ssh_open
check_rootless
check_mail
check_tunnel
check_postgres
# Контейнеры — в общем Docker и в Docker каждого проекта без root (rootless: true)
for DOCKER_HOST in "" $(jq -r '[.[].sock] | unique[]' /usr/local/etc/infra-rootless.json 2>/dev/null); do
  if [ -n "$DOCKER_HOST" ]; then export DOCKER_HOST; else unset DOCKER_HOST; fi
  check_restarting
  check_unhealthy
  check_crashed
  check_open_ports
  check_compose_projects
  check_web_mounts
  check_project_volumes
  check_orphan_volumes
  check_certificates
  collect_sites
  collect_routers
done
unset DOCKER_HOST
check_sites
check_watch_sites
check_site_5xx
check_autodeploy
check_backup
check_backup_hourly
check_pg_wal

case $MODE in
  --notify) notify_changes; ping_healthchecks ;;
  --summary) summary ;;
  *) render "$PROBLEMS" ;;
esac
