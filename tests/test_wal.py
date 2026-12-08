"""Офлайн-проверки роли wal: infra-wal-archive, infra-wal-backup, infra-wal и check_pg_wal."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SCRIPT = ROOT / "roles/wal/files/infra-wal-archive"
BACKUP_SCRIPT = ROOT / "roles/wal/files/infra-wal-backup"
CLI_SCRIPT = ROOT / "roles/wal/files/infra-wal"
HEALTH_CHECK = ROOT / "tests/golden/full/monitoring/health-check.sh"

STUB = r'''#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
root = pathlib.Path(os.environ["STAND"])
name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]

def record(item):
    with (root / "calls").open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")

if name == "runuser":
    # runuser -u postgres -- <cmd> ...
    idx = args.index("--")
    cmd = args[idx + 1:]
    record({"cmd": "runuser", "target": cmd})
    if cmd[0] == "bash":
        res = subprocess.run(cmd, env=os.environ)
        sys.exit(res.returncode)
    res = subprocess.run(cmd, env=os.environ)
    sys.exit(res.returncode)

record({"cmd": name, "args": args})

if name == "pgbackrest":
    fail = os.environ.get("FAIL_PGBACKREST", "")
    if fail and (fail == "all" or fail in args):
        sys.stderr.write("S3 unreachable\n")
        sys.exit(1)
elif name == "flock":
    pass
elif name == "infra-log":
    pass
'''


class WalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="infra-wal-test-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for d in ("bin", "etc/infra-wal", "var/lib/infra-wal", "run"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        for tool in ("pgbackrest", "runuser", "flock", "infra-log"):
            p = self.root / "bin" / tool
            p.write_text(STUB, encoding="utf-8")
            p.chmod(0o755)
        self.config = self.root / "etc/infra-wal/config.json"
        self.config.write_text(json.dumps({
            "postgres_version": 17,
            "s3_endpoint": "s3.fixture.test",
            "s3_bucket": "backups",
            "s3_key_prefix": "full/pg-wal",
            "rotate_days": 14,
            "archive_timeout": 300,
            "backup_time": "03:30",
            "process_max": 2,
        }), encoding="utf-8")
        self.state = self.root / "var/lib/infra-wal"
        self.lock = self.root / "run/infra-wal.lock"

    def _run(self, script: Path, args=(), extra_env=None):
        calls_file = self.root / "calls"
        calls_file.unlink(missing_ok=True)
        env = {
            **os.environ,
            "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
            "STAND": str(self.root),
            "INFRA_WAL_CONFIG": str(self.config),
            "INFRA_WAL_STATE": str(self.state),
            "INFRA_WAL_LOCK": str(self.lock),
            "INFRA_WAL_BACKUP_BIN": str(BACKUP_SCRIPT),
        }
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(["bash", str(script), *args], env=env, capture_output=True, text=True, timeout=15)
        calls = [json.loads(line) for line in calls_file.read_text(encoding="utf-8").splitlines()] if calls_file.exists() else []
        return res, calls

    def test_archive_initializes_period_and_handles_s3_failure(self):
        # 2026-12-08 00:00 UTC -> 14-дневный период 2026-12-03
        epoch = str(int(datetime.datetime(2026, 12, 8, 0, 0, tzinfo=datetime.timezone.utc).timestamp()))
        res, calls = self._run(ARCHIVE_SCRIPT, ["pg_wal/000000010000000000000001"], {"INFRA_WAL_NOW": epoch})
        self.assertEqual(res.returncode, 0, res.stderr)
        pg_calls = [c["args"] for c in calls if c["cmd"] == "pgbackrest"]
        self.assertEqual(pg_calls, [
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "stanza-create"],
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "archive-push", "pg_wal/000000010000000000000001"],
        ])
        self.assertEqual((self.state / "current-period").read_text().strip(), "2026-12-03")
        self.assertTrue((self.state / "archive-last-ok").exists())
        self.assertFalse((self.state / "archive-failed").exists())

        # Второй вызов в том же периоде — без stanza-create
        res, calls = self._run(ARCHIVE_SCRIPT, ["pg_wal/000000010000000000000002"], {"INFRA_WAL_NOW": epoch})
        self.assertEqual(res.returncode, 0, res.stderr)
        pg_calls = [c["args"] for c in calls if c["cmd"] == "pgbackrest"]
        self.assertEqual(pg_calls, [
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "archive-push", "pg_wal/000000010000000000000002"],
        ])

        # Сбой S3 -> пишется archive-failed и возвращается ошибка
        res, _ = self._run(ARCHIVE_SCRIPT, ["pg_wal/000000010000000000000003"],
                           {"INFRA_WAL_NOW": epoch, "FAIL_PGBACKREST": "archive-push"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("2026-12-03 000000010000000000000003", (self.state / "archive-failed").read_text())

        # Восстановление S3 -> archive-failed удаляется
        res, _ = self._run(ARCHIVE_SCRIPT, ["pg_wal/000000010000000000000003"], {"INFRA_WAL_NOW": epoch})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((self.state / "archive-failed").exists())

    def test_backup_rotation_diff_sunday_full_and_failure(self):
        # Вторник 2026-12-08 (период 2026-12-03), первый запуск -> stanza-create + full
        tue = str(int(datetime.datetime(2026, 12, 8, 3, 30, tzinfo=datetime.timezone.utc).timestamp()))
        res, calls = self._run(BACKUP_SCRIPT, [], {"INFRA_WAL_NOW": tue})
        self.assertEqual(res.returncode, 0, res.stderr)
        pg_calls = [c["args"] for c in calls if c["cmd"] == "pgbackrest"]
        self.assertEqual(pg_calls, [
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "stanza-create"],
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "backup", "--type=full"],
        ])
        self.assertEqual((self.state / "current-period").read_text().strip(), "2026-12-03")
        self.assertIn("2026-12-03 full", (self.state / "backup-last-ok").read_text())

        # Среда 2026-12-09 (тот же период) -> diff без stanza-create
        wed = str(int(datetime.datetime(2026, 12, 9, 3, 30, tzinfo=datetime.timezone.utc).timestamp()))
        res, calls = self._run(BACKUP_SCRIPT, [], {"INFRA_WAL_NOW": wed})
        self.assertEqual(res.returncode, 0, res.stderr)
        pg_calls = [c["args"] for c in calls if c["cmd"] == "pgbackrest"]
        self.assertEqual(pg_calls, [
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "backup", "--type=diff"],
        ])

        # Воскресенье 2026-12-13 (тот же период) -> full
        sun = str(int(datetime.datetime(2026, 12, 13, 3, 30, tzinfo=datetime.timezone.utc).timestamp()))
        res, calls = self._run(BACKUP_SCRIPT, [], {"INFRA_WAL_NOW": sun})
        self.assertEqual(res.returncode, 0, res.stderr)
        pg_calls = [c["args"] for c in calls if c["cmd"] == "pgbackrest"]
        self.assertEqual(pg_calls, [
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-03", "backup", "--type=full"],
        ])

        # Четверг 2026-12-17 (новый 14-дневный период!) -> stanza-create + смена current-period + full
        next_p = str(int(datetime.datetime(2026, 12, 17, 3, 30, tzinfo=datetime.timezone.utc).timestamp()))
        res, calls = self._run(BACKUP_SCRIPT, [], {"INFRA_WAL_NOW": next_p})
        self.assertEqual(res.returncode, 0, res.stderr)
        pg_calls = [c["args"] for c in calls if c["cmd"] == "pgbackrest"]
        self.assertEqual(pg_calls, [
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-17", "stanza-create"],
            ["--stanza=main", "--repo1-path=/full/pg-wal/2026-12-17", "backup", "--type=full"],
        ])
        self.assertEqual((self.state / "current-period").read_text().strip(), "2026-12-17")

        # Ошибка S3 при бэкапе -> backup-failed и запись в infra-log
        res, calls = self._run(BACKUP_SCRIPT, [], {"INFRA_WAL_NOW": next_p, "FAIL_PGBACKREST": "backup"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("2026-12-17 diff", (self.state / "backup-failed").read_text())
        logs = [c["args"][0] for c in calls if c["cmd"] == "infra-log"]
        self.assertTrue(any("ошибка" in m for m in logs))

    def test_restore_temp_stop_refuses_unmarked_dir(self):
        other = self.root / "not-temp"
        other.mkdir()
        res, _ = self._run(CLI_SCRIPT, ["restore-temp-stop", "--dir", str(other)])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(".infra-wal-temp", res.stderr)
        self.assertTrue(other.exists())

    def test_health_check_pg_wal_alerts(self):
        functions, marker, _ = HEALTH_CHECK.read_text(encoding="utf-8").partition("# ---------- Все проверки ----------\n")
        self.assertTrue(marker)
        script = functions + "\ncheck_pg_wal\nrender \"$PROBLEMS\"\n"
        wal_dir = self.root / "pg_wal"
        wal_dir.mkdir()
        env = {
            **os.environ,
            "HEALTH_PG_WAL_STATE_DIR": str(self.state),
            "HEALTH_PG_WAL_DIR": str(wal_dir),
        }

        # Всё чисто -> пусто
        (self.state / "archive-last-ok").write_text("", encoding="utf-8")
        (self.state / "backup-last-ok").write_text("2026-12-08 03:30 2026-12-03 full\n", encoding="utf-8")
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10, check=True)
        self.assertEqual(res.stdout.strip(), "")

        # Ошибки архивации и базового бэкапа -> обе попадают в проблемы
        (self.state / "archive-failed").write_text("2026-12-08 00:10 2026-12-03 000001\n", encoding="utf-8")
        (self.state / "backup-failed").write_text("2026-12-08 03:30 2026-12-03 diff\n", encoding="utf-8")
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10, check=True)
        self.assertIn("WAL-архив Postgres не отправляется в S3", res.stdout)
        self.assertIn("Базовый бэкап Postgres (WAL) не удался", res.stdout)


if __name__ == "__main__":
    unittest.main()
