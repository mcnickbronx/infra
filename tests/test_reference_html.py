"""docs/reference.html перечисляет все актуальные настройки движка из main.yml, preflight и secrets.yml.example.
При добавлении нового ключа в server.yml или secrets.yml тест напомнит обновить интерактивный справочник."""
import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
REF = ROOT / "docs" / "reference.html"

# Вычисляемые словари и алиасы в main.yml (не ключи server.yml)
COMPUTED_MAIN_KEYS = {
    "secrets",
    "db_passwords",
    "mail_passwords",
    "postgres_admin_password",
    "restic_password",
    "restic_aws_access_key_id",
    "restic_aws_secret_access_key",
    "pg_wal_cipher_pass",
    "pg_wal_s3_access_key",
    "pg_wal_s3_secret_key",
    "ghcr_user",
    "ghcr_token",
}


def _find_var_list(tasks: list, var_name: str) -> list[str]:
    for task in tasks:
        v = (task.get("vars") or {}).get(var_name)
        if isinstance(v, list):
            return v
    return []


@unittest.skipUnless(importlib.util.find_spec("yaml"), "нужен PyYAML (есть в .venv движка)")
class ReferenceHtml(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = REF.read_text(encoding="utf-8")

    def _assert_keys_documented(self, keys, source: str):
        missing = [
            k
            for k in keys
            if not re.search(rf"(?:<code>|\.)({re.escape(k)})(?:</code>|&lt;|[\s,./\[])", self.html)
        ]
        self.assertEqual(missing, [], f"docs/reference.html не упоминает ключи из {source}: {missing}")

    def test_valid_html_shell(self):
        self.assertIn("<!doctype html>", self.html.lower())
        self.assertIn("</html>", self.html.lower())
        self.assertNotIn("<script", self.html.lower(), "docs/reference.html должен работать без JS")
        ids = set(re.findall(r'\bid="([^"]+)"', self.html))
        hrefs = set(re.findall(r'\bhref="#([^"]+)"', self.html))
        self.assertTrue(hrefs, "в docs/reference.html должны быть якорные ссылки")
        self.assertEqual(sorted(hrefs - ids), [], "битые якорные ссылки в docs/reference.html")

    def test_main_and_required_keys_documented(self):
        import yaml
        main = yaml.safe_load((ROOT / "group_vars" / "all" / "main.yml").read_text(encoding="utf-8"))
        top_keys = [k for k in main.keys() if k not in COMPUTED_MAIN_KEYS]
        required = ["server_name", "admin_keys", "admin_ips", "acme_email", "test_server"]
        self._assert_keys_documented(required + top_keys, "group_vars/all/main.yml + required")

    def test_project_and_module_keys_documented(self):
        import yaml
        preflight = yaml.safe_load((ROOT / "roles" / "preflight" / "tasks" / "main.yml").read_text(encoding="utf-8"))
        # Список ключей проекта — задача «У проектов только известные ключи»
        proj_task = next(t for t in preflight if t.get("name") == "У проектов только известные ключи")
        self._assert_keys_documented(proj_task["vars"]["known"], "roles/preflight/tasks/main.yml (projects)")

        backup_keys = _find_var_list(preflight, "known_backup_keys")
        self._assert_keys_documented(backup_keys, "roles/preflight/tasks/main.yml (project.backup)")

        for mod in ("mail", "tunnel", "wal"):
            tasks = yaml.safe_load((ROOT / "roles" / "preflight" / "tasks" / f"{mod}.yml").read_text(encoding="utf-8"))
            keys = _find_var_list(tasks, "known")
            self.assertTrue(keys, f"не найден список known в preflight/{mod}.yml")
            self._assert_keys_documented(keys, f"roles/preflight/tasks/{mod}.yml")

    def test_secrets_documented(self):
        text = (ROOT / "secrets.yml.example").read_text(encoding="utf-8")
        manual = [
            m.group(1)
            for m in re.finditer(r"^([a-z0-9_]+):\s*\"\"", text, re.M)
            if not m.group(1).startswith(("registry_user_", "registry_token_"))
        ]
        auto = [
            "restic_password",
            "postgres_admin_password",
            "db_password_",
            "mail_password_",
            "access_token",
            "pg_wal_cipher_pass",
        ]
        self._assert_keys_documented(manual + auto, "secrets.yml.example")
