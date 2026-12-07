"""Проверки новых проверок health-check.sh (5xx, память slice, Postgres) и утилиты infra-errors."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEALTH_SCRIPT = ROOT / "tests/golden/full/monitoring/health-check.sh"
INFRA_ERRORS = ROOT / "roles/monitoring/files/infra-errors"


class HealthCheckExtended(unittest.TestCase):
    """Новые проверки в roles/monitoring/templates/health-check.sh.j2 (через эталон tests/golden)."""

    TIMEOUT = "#!/bin/bash\nshift\nexec \"$@\"\n"
    NOTIFY = '#!/bin/bash\nprintf "%s\\n---\\n" "$1" >> "$STUB_SENT"\n'
    DATE = """#!/bin/bash
case "$*" in
  "-u -d 10 minutes ago +%Y%m%d%H%M%S") echo "${STUB_CUTOFF:-20261024082000}" ;;
  "-u -d 5 minutes +%Y%m%d%H%M%S") echo "${STUB_UNTIL:-20261024083500}" ;;
  *) exec /bin/date "$@" ;;
esac
"""
    SYSTEMCTL = """#!/bin/bash
printf '%s\\n' "$*" >> "$STUB_SYSTEMCTL_LOG"
key="$*"
awk -F'|' -v k="$key" '$1 == k { for (i = 2; i <= NF; i++) print $i }' <<<"${STUB_SYSTEMCTL:-}"
"""
    RUNUSER = """#!/bin/bash
printf '%s\\n' "$*" >> "$STUB_PSQL_LOG"
sql="${!#}"
if [ "${STUB_PSQL_FAIL:-0}" = "1" ]; then exit 1; fi
if [[ "$sql" == *"rolconnlimit"* ]]; then
  printf '%s' "${STUB_PG_CONNS:-}"
elif [[ "$sql" == *"idle in transaction"* ]]; then
  printf '%s' "${STUB_PG_IDLE:-}"
fi
"""
    PSQL = "#!/bin/bash\nexit 0\n"

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        for name, text in (
            ("timeout", self.TIMEOUT),
            ("infra-notify", self.NOTIFY),
            ("date", self.DATE),
            ("systemctl", self.SYSTEMCTL),
            ("runuser", self.RUNUSER),
            ("psql", self.PSQL),
        ):
            p = self.dir / name
            p.write_text(text, encoding="utf-8")
            p.chmod(0o755)
        head, sep, _ = HEALTH_SCRIPT.read_text(encoding="utf-8").partition("# ---------- Все проверки ----------")
        self.assertTrue(sep)
        self.funcs = head
        self.sent = self.dir / "sent"
        self.rootless_map = self.dir / "infra-rootless.json"
        self.rootless_map.write_text(json.dumps({
            "lab": {"user": "lab-run", "sock": "unix:///run/user/1002/docker.sock"},
            "api_one": {"user": "back-run", "sock": "unix:///run/user/1003/docker.sock"},
        }), encoding="utf-8")
        self.cgroup = self.dir / "cgroup"
        self.cgroup.mkdir()
        self.logs = self.dir / "traefik-logs"
        self.logs.mkdir()

    def run_hc(self, *calls, **stubs):
        env = {
            **os.environ,
            "PATH": f"{self.dir}:{os.environ['PATH']}",
            "HEALTH_STATE_DIR": str(self.dir / "state"),
            "HEALTH_ROOTLESS_MAP": str(self.rootless_map),
            "HEALTH_CGROUP_ROOT": str(self.cgroup),
            "HEALTH_TRAEFIK_LOGS": str(self.logs),
            "STUB_SENT": str(self.sent),
            "STUB_SYSTEMCTL_LOG": str(self.dir / "systemctl.log"),
            "STUB_PSQL_LOG": str(self.dir / "psql.log"),
            **stubs,
        }
        script = self.funcs + "\n".join(calls) + "\n"
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=True).stdout

    def messages(self):
        return self.sent.read_text(encoding="utf-8").split("---\n")[:-1] if self.sent.exists() else []

    @staticmethod
    def access(when, code, router, path="/api/orders?token=secret123"):
        return f'192.0.2.7 - - [{when} +0000] "GET {path} HTTP/1.1" {code} 11 "-" "-" 7 "{router}" "http://172.18.0.5:80" 12ms\n'

    def test_site_5xx_threshold_privacy_and_dedup(self):
        # 9 ошибок < порога 10 — тихо
        (self.logs / "access.log").write_text(
            self.access("24/Oct/2026:08:25:00", 500, "luk-app@docker") * 9,
            encoding="utf-8",
        )
        out = self.run_hc('SITE_ROUTERS="luk-app\nmed-api"', "check_site_5xx", 'render "$PROBLEMS"')
        self.assertEqual(out, "")

        # 10 ошибок у luk-app и 4 у med-api — тревога только по luk-app, без URL и IP
        (self.logs / "access.log").write_text(
            self.access("24/Oct/2026:08:25:00", 500, "luk-app@docker") * 8
            + self.access("24/Oct/2026:08:26:00", 502, "luk-app@docker") * 2
            + self.access("24/Oct/2026:08:26:00", 500, "med-api@file") * 4,
            encoding="utf-8",
        )
        self.run_hc('SITE_ROUTERS="luk-app\nmed-api"', "check_site_5xx", "notify_changes")
        msgs = self.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("Всплеск ошибок 5xx за 10 минут: luk-app", msgs[0])
        self.assertIn("luk-app: 500 — 8, 502 — 2", msgs[0])
        self.assertNotIn("med-api", msgs[0])
        for secret in ("/api/orders", "secret123", "192.0.2.7"):
            self.assertNotIn(secret, msgs[0])

        # Выросло с 10 до 15 у того же роутера — дублирующего сообщения нет
        (self.logs / "access.log").write_text(
            self.access("24/Oct/2026:08:25:00", 500, "luk-app@docker") * 15,
            encoding="utf-8",
        )
        self.run_hc('SITE_ROUTERS="luk-app\nmed-api"', "check_site_5xx", "notify_changes")
        self.assertEqual(len(self.messages()), 1)

        # Выключение порогом 0
        out0 = self.run_hc('SITE_5XX_LIMIT=0', 'SITE_ROUTERS="luk-app"', "check_site_5xx", 'render "$PROBLEMS"')
        self.assertEqual(out0, "")

    def test_project_memory_rootful_rootless_and_inactive_file(self):
        # shop (rootful): 90% занято, без memory.stat -> тревога
        # lab (rootless): 95% MemoryCurrent, но 50% — inactive_file -> working set 45%, без тревоги
        # api_one (rootless): 92% MemoryCurrent, 4% inactive_file -> working set 88% -> тревога
        lab_cg = self.cgroup / "user.slice/user-1002.slice/user@1002.service/proj-lab.slice"
        lab_cg.mkdir(parents=True)
        (lab_cg / "memory.stat").write_text("anon 450000000\ninactive_file 500000000\n", encoding="utf-8")

        api_cg = self.cgroup / "user.slice/user-1003.slice/user@1003.service/proj-api_one.slice"
        api_cg.mkdir(parents=True)
        (api_cg / "memory.stat").write_text("anon 880000000\ninactive_file 40000000\n", encoding="utf-8")

        stub = "\n".join([
            "show proj-shop.slice -p MemoryCurrent -p MemoryMax -p ControlGroup|MemoryCurrent=900000000|MemoryMax=1000000000|ControlGroup=/proj-shop.slice",
            "--user -M lab-run@ show proj-lab.slice -p MemoryCurrent -p MemoryMax -p ControlGroup|MemoryCurrent=950000000|MemoryMax=1000000000|ControlGroup=/user.slice/user-1002.slice/user@1002.service/proj-lab.slice",
            "--user -M back-run@ show proj-api_one.slice -p MemoryCurrent -p MemoryMax -p ControlGroup|MemoryCurrent=920000000|MemoryMax=1000000000|ControlGroup=/user.slice/user-1003.slice/user@1003.service/proj-api_one.slice",
        ])
        out = self.run_hc('PROJECTS=" shop lab api_one "', "check_project_memory", 'render "$PROBLEMS"', STUB_SYSTEMCTL=stub)
        self.assertIn("Проект shop упирается в лимит памяти: 90%", out)
        self.assertIn("Проект api_one упирается в лимит памяти: 88%", out)
        self.assertNotIn("Проект lab", out)

        # Дедупликация при росте 90% -> 94%
        self.run_hc('PROJECTS=" shop "', "check_project_memory", "notify_changes", STUB_SYSTEMCTL=stub)
        stub2 = stub.replace("MemoryCurrent=900000000", "MemoryCurrent=940000000")
        self.run_hc('PROJECTS=" shop "', "check_project_memory", "notify_changes", STUB_SYSTEMCTL=stub2)
        self.assertEqual(len(self.messages()), 1)

    def test_postgres_connections_and_idle_in_transaction(self):
        out = self.run_hc(
            "check_postgres",
            'render "$PROBLEMS"',
            STUB_PG_CONNS="shop\t42\t50\t84\nвсего\t85\t100\t85\n",
            STUB_PG_IDLE="crm\tcrm\t2\t9\n",
        )
        self.assertIn("Postgres: заканчиваются подключения (shop, всего)", out)
        self.assertIn("shop: 42/50 (84%), всего: 85/100 (85%)", out)
        self.assertIn("Postgres: зависшие транзакции (crm (crm))", out)
        self.assertIn("crm/crm: 2 шт., до 9 мин", out)

        # Ошибка psql (Postgres остановлен) — не плодим дубль тревоги
        out_fail = self.run_hc("check_postgres", 'render "$PROBLEMS"', STUB_PSQL_FAIL="1")
        self.assertEqual(out_fail, "")


class InfraErrorsCli(unittest.TestCase):
    """Утилита локальной диагностики roles/monitoring/files/infra-errors."""

    DOCKER = """#!/bin/bash
sock="${DOCKER_HOST:-root}"
case "$1" in
  ps)
    if [ "$sock" = "root" ]; then printf 'c_shop\\nc_tr\\n'; else printf 'c_lab\\n'; fi ;;
  inspect)
    if [ "$sock" = "root" ]; then
      cat "$STUB_INSPECT_ROOT"
    else
      cat "$STUB_INSPECT_ROOTLESS"
    fi ;;
  logs)
    cname="${!#}"
    cat "$STUB_LOGS_DIR/$cname.log" 2>/dev/null || true ;;
esac
"""
    SYSTEMCTL = """#!/bin/bash
if [[ "$*" == *"proj-shop.slice"* ]]; then
  printf 'MemoryCurrent=900000000\\nMemoryMax=1000000000\\nControlGroup=/proj-shop.slice\\n'
elif [[ "$*" == *"proj-lab.slice"* ]]; then
  printf 'MemoryCurrent=500000000\\nMemoryMax=1000000000\\nControlGroup=/proj-lab.slice\\n'
fi
"""
    JOURNALCTL = '#!/bin/bash\nprintf "kernel: Out of memory: Killed process 1234 (gunicorn)\\n"\n'
    RUNUSER = """#!/bin/bash
sql="${!#}"
if [[ "$sql" == *"rolconnlimit"* ]]; then
  printf 'shop\\t41\\t50\\nlab\\t3\\t50\\n'
elif [[ "$sql" == *"max_connections"* ]]; then
  printf '44\\t100\\n'
elif [[ "$sql" == *"idle in transaction"* ]]; then
  printf 'shop\\tshop\\t420\\tSELECT * FROM orders\\n'
elif [[ "$sql" == *"state = 'active'"* ]]; then
  printf 'lab\\tlab\\t12\\tSELECT pg_sleep(12)\\n'
fi
"""
    PSQL = "#!/bin/bash\nexit 0\n"

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        for name, text in (
            ("docker", self.DOCKER),
            ("systemctl", self.SYSTEMCTL),
            ("journalctl", self.JOURNALCTL),
            ("runuser", self.RUNUSER),
            ("psql", self.PSQL),
        ):
            p = self.dir / name
            p.write_text(text, encoding="utf-8")
            p.chmod(0o755)

        self.projects = self.dir / "projects.json"
        self.projects.write_text(json.dumps([
            {"name": "shop", "db": "postgres"},
            {"name": "lab", "db": "postgres"},
        ]), encoding="utf-8")

        self.rootless = self.dir / "infra-rootless.json"
        self.rootless.write_text(json.dumps({
            "lab": {"user": "lab-run", "sock": "unix:///run/user/1002/docker.sock"},
        }), encoding="utf-8")

        self.inspect_root = self.dir / "inspect_root.json"
        self.inspect_root.write_text(json.dumps([
            {
                "Name": "/shop-api-1",
                "RestartCount": 2,
                "Config": {"Labels": {
                    "com.docker.compose.project": "shop",
                    "com.docker.compose.service": "api",
                    "traefik.http.routers.shop-api.rule": "Host(`back.shop.test`)",
                }},
                "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False, "Health": {"Status": "healthy"}},
            },
            {
                "Name": "/traefik-traefik-1",
                "RestartCount": 0,
                "Config": {"Labels": {}},
                "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False},
            },
        ]), encoding="utf-8")

        self.inspect_rootless = self.dir / "inspect_rootless.json"
        self.inspect_rootless.write_text(json.dumps([
            {
                "Name": "/lab-web-1",
                "RestartCount": 0,
                "Config": {"Labels": {
                    "com.docker.compose.project": "lab",
                    "com.docker.compose.service": "web",
                    "traefik.http.routers.lab-web.rule": "Host(`lab.test`)",
                }},
                "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False, "Health": {"Status": "unhealthy"}},
            },
        ]), encoding="utf-8")

        self.logs_dir = self.dir / "container-logs"
        self.logs_dir.mkdir()
        (self.logs_dir / "shop-api-1.log").write_text(
            'INFO "GET /api/ok HTTP/1.1" 200\n'
            'INFO "GET /api/missing HTTP/1.1" 404\n'
            'Traceback (most recent call last):\n'
            '  File "/app/views.py", line 42, in create\n'
            '    return item.price * qty\n'
            "TypeError: unsupported operand type(s) for *: 'NoneType' and 'int'\n",
            encoding="utf-8",
        )
        (self.logs_dir / "lab-web-1.log").write_text(
            '{"level":"error","msg":"upstream failed"}\n',
            encoding="utf-8",
        )

        self.tr_logs = self.dir / "traefik-logs"
        self.tr_logs.mkdir()
        (self.tr_logs / "access.log").write_text(
            '192.0.2.1 - - [24/Oct/2026:08:50:00 +0000] "POST /api/orders?token=TOPSECRET HTTP/1.1" 500 11 "-" "-" 1 "shop-api@docker" "http://172.20.11.2:8000" 3500ms\n'
            '192.0.2.1 - - [24/Oct/2026:08:51:00 +0000] "POST /api/orders?token=OTHER HTTP/1.1" 500 11 "-" "-" 2 "shop-api@docker" "http://172.20.11.2:8000" 120ms\n'
            '192.0.2.2 - - [24/Oct/2026:08:52:00 +0000] "GET /slow HTTP/1.1" 200 11 "-" "-" 3 "lab-web@file" "http://127.0.0.1:40600" 2500ms\n'
            '192.0.2.3 - - [24/Oct/2026:07:00:00 +0000] "GET /old HTTP/1.1" 502 11 "-" "-" 4 "shop-api@docker" "http://172.20.11.2:8000" 50ms\n',
            encoding="utf-8",
        )

    def run_cli(self, *args):
        env = {
            **os.environ,
            "PATH": f"{self.dir}:{os.environ['PATH']}",
            "INFRA_ERRORS_TRAEFIK_LOGS": str(self.tr_logs),
            "INFRA_ERRORS_PROJECTS_JSON": str(self.projects),
            "INFRA_ERRORS_ROOTLESS_MAP": str(self.rootless),
            "INFRA_ERRORS_CGROUP_ROOT": str(self.dir / "cgroup"),
            "INFRA_ERRORS_NOW": "2026-10-24T09:00:00Z",
            "STUB_INSPECT_ROOT": str(self.inspect_root),
            "STUB_INSPECT_ROOTLESS": str(self.inspect_rootless),
            "STUB_LOGS_DIR": str(self.logs_dir),
        }
        return subprocess.run(
            [sys.executable, str(INFRA_ERRORS), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_full_server_text_and_json(self):
        res = self.run_cli("--since", "1h")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("2x  500  shop-api  POST /api/orders", res.stdout)
        self.assertNotIn("TOPSECRET", res.stdout)
        self.assertNotIn("/old", res.stdout)
        self.assertIn("3500 мс  500  shop-api", res.stdout)
        self.assertIn("2500 мс  200  lab-web", res.stdout)
        self.assertIn("TypeError: unsupported operand type(s)", res.stdout)
        self.assertIn("upstream failed", res.stdout)
        self.assertNotIn("/api/missing", res.stdout)
        self.assertIn("рестартов: 2", res.stdout)
        self.assertIn("unhealthy", res.stdout)
        self.assertIn("gunicorn ×1", res.stdout)
        self.assertIn("роль shop", res.stdout)
        self.assertIn("SELECT * FROM orders", res.stdout)

        res_json = self.run_cli("--since", "1h", "--json")
        self.assertEqual(res_json.returncode, 0, res_json.stderr)
        data = json.loads(res_json.stdout)
        self.assertEqual(data["traefik"]["total_5xx"], 2)
        self.assertEqual(len(data["container_logs"]), 2)
        self.assertEqual(data["postgres"]["total_connections"]["used"], 44)

    def test_project_filter_and_validation(self):
        res = self.run_cli("shop", "--since", "1h", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["project"], "shop")
        self.assertEqual([c["container"] for c in data["container_logs"]], ["shop-api-1"])
        self.assertEqual([s["router"] for s in data["traefik"]["slow"]], ["shop-api"])
        self.assertEqual([c["role"] for c in data["postgres"]["connections"]], ["shop"])
        self.assertEqual(len(data["postgres"]["long_active"]), 0)

        bad_since = self.run_cli("--since", "0h")
        self.assertEqual(bad_since.returncode, 2)
        bad_proj = self.run_cli("nonexistent")
        self.assertEqual(bad_proj.returncode, 2)


if __name__ == "__main__":
    unittest.main()
