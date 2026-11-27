"""Проверки напоминания об update.yml в отрендеренном health-check.sh."""
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).parent / "golden/full/monitoring/health-check.sh"
OK_BACKUP = "2026-12-01 03:20:00 система бэкап: готово\n"
FAILED_BACKUP = "2026-11-30 03:10:00 система бэкап: не выполнен — диск заполнен на 97%\n"


def timestamp(when):
    return int(datetime.fromisoformat(when).replace(tzinfo=timezone.utc).timestamp())


class UpdateReminder(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.log = self.dir / "infra.log"
        self.stamp = self.dir / "update-last-run"
        self.state = self.dir / "state/problems"
        self.curl_log = self.dir / "curl.log"
        (self.dir / "loadavg").write_text("0.00 0.00 0.00 1/100 1\n")
        (self.dir / "meminfo").write_text("MemTotal: 2097152 kB\nMemAvailable: 1048576 kB\n")

        functions, marker, calls = SCRIPT.read_text().partition("# ---------- Все проверки ----------\n")
        _, dispatch, modes = calls.rpartition("\ncase $MODE in\n")
        self.assertTrue(marker and dispatch)
        functions = functions.replace("/proc/loadavg", '"$STUB_ROOT/loadavg"')
        functions = functions.replace("/proc/meminfo", '"$STUB_ROOT/meminfo"')
        self.script = functions + r"""
EVENTS="$STUB_ROOT/infra.log"
HC_URL="https://hc.example.invalid/ping"
df() { printf 'Mounted on Use%%\n/ 10%%\n'; }
nproc() { echo 2; }
site_errors() { return 1; }
crowdsec_bans() { return 1; }
curl() { printf '%s\n' "$*" >> "$STUB_CURL_LOG"; }
infra-notify() {
  [ "$#" -eq 1 ] || { echo 'Ожидается серверное уведомление' >&2; return 1; }
  printf '%s\n' "$1"
}
date() {
  case $1 in
    +%s) echo "$STUB_NOW" ;;
    -r) "$STUB_PYTHON" -c 'from datetime import datetime, timezone
import os, sys
print(datetime.fromtimestamp(os.stat(sys.argv[1]).st_mtime, timezone.utc).strftime("%Y-%m-%d"))' "$2" ;;
    -d) "$STUB_PYTHON" -c 'from datetime import datetime, timezone
import sys
print(int(datetime.fromisoformat(sys.argv[1]).replace(tzinfo=timezone.utc).timestamp()))' "$2" ;;
    -u) echo 20261201080000 ;;
    *) return 1 ;;
  esac
}
check_backup
""" + dispatch + modes

    def set_stamp_age(self, days):
        ts = time.time() - days * 86400
        self.stamp.write_text("")
        os.utime(self.stamp, (ts, ts))
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")

    def run_check(self, mode=""):
        env = {**os.environ, "STUB_ROOT": str(self.dir), "STUB_NOW": str(timestamp("2026-12-01 08:00")),
               "STUB_PYTHON": sys.executable, "HEALTH_STATE_DIR": str(self.state.parent),
               "HEALTH_UPDATE_STAMP": str(self.stamp), "STUB_CURL_LOG": str(self.curl_log)}
        result = subprocess.run(["bash", "-c", self.script, "health-check.sh", mode],
                                env=env, capture_output=True, text=True, timeout=10, check=True)
        self.assertEqual(result.stderr, "")
        return result.stdout

    def test_stale_update_is_summary_reminder_not_problem(self):
        self.log.write_text(OK_BACKUP)
        since = self.set_stamp_age(10)

        self.assertEqual(self.run_check(), "")
        self.assertEqual(self.run_check("--notify"), "")
        self.assertEqual(self.state.read_text(), "")
        self.assertIn("https://hc.example.invalid/ping\n", self.curl_log.read_text())
        self.assertNotIn("/fail", self.curl_log.read_text())

        summary = self.run_check("--summary")
        self.assertEqual(summary.splitlines()[0], "✅ full: всё в порядке")
        self.assertTrue(summary.endswith(
            f"\nБэкап: бэкап: готово (2026-12-01 03:20)\n"
            f"Напоминание: update.yml не запускали с {since} — sudo infra update\n"
        ), summary)

    def test_stale_update_alongside_real_problem(self):
        self.log.write_text(FAILED_BACKUP)
        since = self.set_stamp_age(10)

        plain = self.run_check()
        self.assertIn("Ночной бэкап: не выполнен — диск заполнен на 97%", plain)
        self.assertNotIn("update.yml", plain)

        notify = self.run_check("--notify")
        self.assertIn("⚠️ full — новое:\n• Ночной бэкап: не выполнен — диск заполнен на 97%\n", notify)
        self.assertNotIn("update.yml", notify)

        summary = self.run_check("--summary")
        self.assertEqual(summary.splitlines()[0], "⚠️ full: проблемы")
        self.assertTrue(summary.endswith(
            f"\nБэкап: бэкап: не выполнен — диск заполнен на 97% (2026-11-30 03:10)\n"
            f"Напоминание: update.yml не запускали с {since} — sudo infra update\n"
            f"• Ночной бэкап: не выполнен — диск заполнен на 97%\n"
            f"  2026-11-30 03:10; sudo journalctl -u backup -n 50\n"
        ), summary)

    def test_fresh_or_missing_stamp_has_no_reminder(self):
        self.log.write_text(OK_BACKUP)
        for case, setup in (("отметки нет", lambda: self.stamp.unlink(missing_ok=True)),
                            ("свежая отметка", lambda: self.set_stamp_age(2))):
            with self.subTest(case):
                setup()
                summary = self.run_check("--summary")
                self.assertEqual(summary.splitlines()[0], "✅ full: всё в порядке")
                self.assertNotIn("Напоминание:", summary)
                self.assertTrue(summary.endswith("\nБэкап: бэкап: готово (2026-12-01 03:20)\n"), summary)

    def test_update_reminder_called_only_in_summary(self):
        script = SCRIPT.read_text()
        self.assertNotIn("check_updates", script)
        self.assertEqual(script.count("update_reminder"), 2)
        self.assertIn("\nupdate_reminder() {\n", script)
        self.assertIn("\n  reminder=$(update_reminder) && ",
                      script.partition("\nsummary() {")[2].partition("\n}\n")[0])
