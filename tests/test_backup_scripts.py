"""Офлайн-проверки project-backup, backup-hourly.sh и backup.sh (раздельные интервалы, exclude, keep_recent, -Z 0)."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PROJECT_BACKUP = ROOT / "roles/backup/files/project-backup"
BACKUP_HOURLY = ROOT / "tests/golden/full/backup/backup-hourly.sh"
BACKUP_NIGHTLY = ROOT / "tests/golden/full/backup/backup.sh"
PROJECTS_FULL = ROOT / "tests/golden/full/backup/projects.json"


STUB = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
root = pathlib.Path(os.environ["STAND"])
name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]

def record(item):
    with (root / "calls").open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")

entry = {"cmd": name, "args": args}
if name == "restic" and "--exclude-file" in args:
    idx = args.index("--exclude-file")
    entry["exclude_lines"] = pathlib.Path(args[idx + 1]).read_text(encoding="utf-8").splitlines()
record(entry)

if name == "runuser":
    # runuser -u postgres -- pg_dump ...
    if os.environ.get("FAIL_DUMP"):
        sys.exit(1)
    if "pg_dump" in args:
        sys.stdout.write("FAKE_PGDUMP_Z0")
    elif "pg_dumpall" in args:
        sys.stdout.write("FAKE_GLOBALS")
elif name == "project-docker-host":
    pass
elif name == "docker":
    pass
elif name == "df":
    print("Use%")
    print("20%")
elif name == "flock":
    pass
elif name == "date":
    if args == ["+%u"]:
        print("1")
    else:
        print("2026-12-07 03:00")
elif name == "restic":
    pass
elif name == "project-backup":
    pass
elif name == "backup-s3-copy":
    pass
elif name == "infra-log":
    pass
'''


class BackupScriptsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="infra-backup-scripts-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for folder in ("bin", "etc/restic", "srv/projects/shop", "var/backups/db",
                       "var/backups/restic", "var/lib/backup-hourly", "run", "usr/local/bin"):
            (self.root / folder).mkdir(parents=True, exist_ok=True)
        for tool in ("runuser", "restic", "docker", "project-docker-host", "infra-log",
                     "df", "flock", "date", "backup-s3-copy", "project-backup"):
            p = self.root / "bin" / tool
            p.write_text(STUB, encoding="utf-8")
            p.chmod(0o755)
        (self.root / "usr/local/bin/project-backup").write_text(STUB, encoding="utf-8")
        (self.root / "usr/local/bin/project-backup").chmod(0o755)
        (self.root / "usr/local/bin/backup-s3-copy").write_text(STUB, encoding="utf-8")
        (self.root / "usr/local/bin/backup-s3-copy").chmod(0o755)
        (self.root / "etc/restic/env").write_text(
            f'RESTIC_REPOSITORY="{self.root}/var/backups/restic"\nRESTIC_PASSWORD=test\n',
            encoding="utf-8",
        )

    def _rewrite(self, source: Path, dest_name: str) -> Path:
        text = source.read_text(encoding="utf-8")
        for prefix in ("/etc/restic", "/var/backups/db", "/srv/projects",
                       "/var/lib/backup-hourly", "/run/restic-backup.lock",
                       "/usr/local/bin/project-backup", "/usr/local/bin/backup-s3-copy",
                       "/var/log/infra.log", "/etc", "/srv/infra"):
            # Заменяем только целые системные пути, не ломая уже заменённые
            if prefix in ("/etc", "/srv/infra"):
                text = text.replace(f" {prefix} ", f" {self.root}{prefix} ")
            else:
                text = text.replace(prefix, f"{self.root}{prefix}")
        # Совместимость пустого массива с системным macOS Bash 3.2
        text = text.replace('"${KEEP_RECENT[@]}"', '${KEEP_RECENT[@]+"${KEEP_RECENT[@]}"}')
        out = self.root / dest_name
        out.write_text(text, encoding="utf-8")
        out.chmod(0o755)
        return out

    def _run(self, script: Path, args=(), extra_env=None):
        calls = self.root / "calls"
        calls.unlink(missing_ok=True)
        env = {
            **os.environ,
            "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
            "STAND": str(self.root),
            "TMPDIR": str(self.root),
        }
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(["bash", str(script), *args], env=env, capture_output=True, text=True, timeout=15)
        recorded = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()] if calls.exists() else []
        return res, recorded

    def test_project_backup_full_uses_z0_excludes_and_cleans_dump(self):
        (self.root / "etc/restic/projects.json").write_text(json.dumps([
            {"name": "shop", "db": "postgres", "exclude": ["*.log", "web/cache/**"]}
        ]), encoding="utf-8")
        script = self._rewrite(PROJECT_BACKUP, "project-backup-sut")
        res, calls = self._run(script, ["shop"])
        self.assertEqual(res.returncode, 0, res.stderr)

        dump_calls = [c for c in calls if c["cmd"] == "runuser"]
        self.assertEqual(len(dump_calls), 1)
        self.assertEqual(dump_calls[0]["args"], ["-u", "postgres", "--", "pg_dump", "-Fc", "-Z", "0", "shop"])

        backup_calls = [c for c in calls if c["cmd"] == "restic" and c["args"][0] == "backup"]
        self.assertEqual(len(backup_calls), 1)
        self.assertIn("project:shop", backup_calls[0]["args"])
        self.assertNotIn("db-only", backup_calls[0]["args"])
        self.assertNotIn("files-only", backup_calls[0]["args"])
        self.assertEqual(backup_calls[0].get("exclude_lines"), ["*.log", "web/cache/**"])
        self.assertIn(f"{self.root}/srv/projects/shop", backup_calls[0]["args"])
        self.assertIn(f"{self.root}/var/backups/db/shop", backup_calls[0]["args"])

        # Временный несжатый дамп удалён после бэкапа
        self.assertFalse((self.root / "var/backups/db/shop/shop.pgdump").exists())
        self.assertFalse((self.root / "var/backups/db/shop/shop.pgdump.new").exists())

    def test_project_backup_db_only_and_files_only(self):
        (self.root / "etc/restic/projects.json").write_text(json.dumps([
            {"name": "shop", "db": "postgres", "exclude": ["*.tmp"]}
        ]), encoding="utf-8")
        script = self._rewrite(PROJECT_BACKUP, "project-backup-sut")

        # --db-only: только дамп, без exclude-file и без папки проекта
        res, calls = self._run(script, ["--db-only", "shop"])
        self.assertEqual(res.returncode, 0, res.stderr)
        b_db = [c for c in calls if c["cmd"] == "restic" and c["args"][0] == "backup"][0]
        self.assertIn("db-only", b_db["args"])
        self.assertNotIn("--exclude-file", b_db["args"])
        self.assertNotIn(f"{self.root}/srv/projects/shop", b_db["args"])
        self.assertFalse((self.root / "var/backups/db/shop/shop.pgdump").exists())

        # --files-only: без pg_dump, без каталога дампов, с exclude-file и тегом files-only
        res, calls = self._run(script, ["--files-only", "shop"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([c for c in calls if c["cmd"] == "runuser"], [])
        b_files = [c for c in calls if c["cmd"] == "restic" and c["args"][0] == "backup"][0]
        self.assertIn("files-only", b_files["args"])
        self.assertEqual(b_files.get("exclude_lines"), ["*.tmp"])
        self.assertIn(f"{self.root}/srv/projects/shop", b_files["args"])
        self.assertNotIn(f"{self.root}/var/backups/db/shop", b_files["args"])

    def test_project_backup_dump_failure_cleans_new_and_skips_restic(self):
        (self.root / "etc/restic/projects.json").write_text(json.dumps([
            {"name": "shop", "db": "postgres", "exclude": []}
        ]), encoding="utf-8")
        script = self._rewrite(PROJECT_BACKUP, "project-backup-sut")
        res, calls = self._run(script, ["shop"], extra_env={"FAIL_DUMP": "1"})
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual([c for c in calls if c["cmd"] == "restic"], [])
        self.assertFalse((self.root / "var/backups/db/shop/shop.pgdump.new").exists())

    def test_backup_hourly_split_schedule(self):
        (self.root / "etc/restic/projects.json").write_text(PROJECTS_FULL.read_text(encoding="utf-8"), encoding="utf-8")
        script = self._rewrite(BACKUP_HOURLY, "backup-hourly-sut")

        # :05 — shop (полный), crm (--db-only), lab (совпали 15 и 60 -> полный)
        res, calls = self._run(script, extra_env={"BACKUP_HOURLY_MINUTE": "05"})
        self.assertEqual(res.returncode, 0, res.stderr)
        pb = [c["args"] for c in calls if c["cmd"] == "project-backup"]
        self.assertEqual(pb, [["shop"], ["--db-only", "crm"], ["lab"]])
        self.assertEqual(len([c for c in calls if c["cmd"] == "backup-s3-copy"]), 1)

        # :20 — crm (--db-only, шаг 5) и lab (--db-only, шаг БД 15, файлы ждут :05)
        res, calls = self._run(script, extra_env={"BACKUP_HOURLY_MINUTE": "20"})
        self.assertEqual(res.returncode, 0, res.stderr)
        pb = [c["args"] for c in calls if c["cmd"] == "project-backup"]
        self.assertEqual(pb, [["--db-only", "crm"], ["--db-only", "lab"]])

        # :10 — только crm (--db-only, шаг 5)
        res, calls = self._run(script, extra_env={"BACKUP_HOURLY_MINUTE": "10"})
        self.assertEqual(res.returncode, 0, res.stderr)
        pb = [c["args"] for c in calls if c["cmd"] == "project-backup"]
        self.assertEqual(pb, [["--db-only", "crm"]])

    def test_backup_hourly_files_only_vs_nodb(self):
        (self.root / "etc/restic/projects.json").write_text(json.dumps([
            {"name": "media_db", "db": "postgres", "db_every": None, "files_every": 30},
            {"name": "static_site", "db": None, "db_every": None, "files_every": 30},
        ]), encoding="utf-8")
        script = self._rewrite(BACKUP_HOURLY, "backup-hourly-sut")
        res, calls = self._run(script, extra_env={"BACKUP_HOURLY_MINUTE": "35"})
        self.assertEqual(res.returncode, 0, res.stderr)
        pb = [c["args"] for c in calls if c["cmd"] == "project-backup"]
        # У media_db есть база -> --files-only; у static_site базы нет -> полный снимок
        self.assertEqual(pb, [["--files-only", "media_db"], ["static_site"]])

    def test_nightly_forget_keep_recent_and_partial_cleanup(self):
        (self.root / "etc/restic/projects.json").write_text(json.dumps([
            {"name": "shop", "db": "postgres", "keep_recent": "24h"},
            {"name": "lab", "db": "postgres", "keep_recent": "48h"},
            {"name": "blog", "db": None, "keep_recent": ""},
        ]), encoding="utf-8")
        script = self._rewrite(BACKUP_NIGHTLY, "backup-nightly-sut")
        res, calls = self._run(script)
        self.assertEqual(res.returncode, 0, res.stderr)

        forgets = [c["args"] for c in calls if c["cmd"] == "restic" and c["args"][0] == "forget"]
        prunes = [c["args"] for c in calls if c["cmd"] == "restic" and c["args"][0] == "prune"]
        self.assertEqual(len(prunes), 1)

        # system: 7d/4w/6m
        self.assertIn(
            ["forget", "--tag", "system", "--group-by", "tags",
             "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "6"],
            forgets,
        )
        # lab: keep_recent 48h и для полных, и для частичных (частичные без keep-daily)
        self.assertIn(
            ["forget", "--tag", "project:lab", "--group-by", "tags",
             "--keep-within", "48h", "--keep-within-hourly", "48h",
             "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "6"],
            forgets,
        )
        self.assertIn(
            ["forget", "--tag", "project:lab,db-only", "--group-by", "tags",
             "--keep-within", "48h", "--keep-within-hourly", "48h"],
            forgets,
        )
        self.assertIn(
            ["forget", "--tag", "project:lab,files-only", "--group-by", "tags",
             "--keep-within", "48h", "--keep-within-hourly", "48h"],
            forgets,
        )
        # blog: пустой keep_recent — без --keep-within
        self.assertIn(
            ["forget", "--tag", "project:blog", "--group-by", "tags",
             "--keep-within-hourly", "48h",
             "--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "6"],
            forgets,
        )


if __name__ == "__main__":
    unittest.main()
