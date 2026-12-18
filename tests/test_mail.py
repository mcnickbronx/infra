"""Тесты роли mail: project-mail-env, project-mail-inbound-env, infra-mail-sync-sasl,
infra-mail-sync-inbound, infra-mail-sync-tls, infra-mail-inbound, infra-mail и check_mail в health-check.sh."""
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shlex
import shutil
import smtplib
import socket
import subprocess
import tempfile
import threading
import unittest

import test_scripts

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_script_module(name: str, rel_path: str):
    path = str(ROOT / rel_path)
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class ProjectMailEnvTest(unittest.TestCase):
    ENV = (
        "DEBUG=False\n"
        "EMAIL_HOST=smtp.old.test\n"
        "EMAIL_PORT=25\n"
        "EMAIL_HOST_PASSWORD=oldpw\n"
        "DEFAULT_FROM_EMAIL=old@example.invalid\n"
        "DEV_EMAIL_HOST=keep-dev\n"
        "SITE_NAME=Taskrun\n"
    )
    FILES = ("chown", "chmod", "stat", "dd", "mv", "getfacl", "setfacl")

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.bin = self.dir / "bin"
        self.proj = self.dir / "proj"
        self.web = self.proj / "web"
        for d in (self.bin, self.proj, self.web):
            d.mkdir()
        stubs = {
            "project-docker-host": "#!/bin/sh\n[ -n \"${STUB_ROOTLESS_HOST:-}\" ] && echo \"$STUB_ROOTLESS_HOST\" || true\n",
            "docker": "#!/bin/sh\necho 172.20.11.1\n",
            **{name: test_scripts.ProjectDeployTo.STUBS[name] for name in self.FILES},
        }
        for name, text in stubs.items():
            p = self.bin / name
            p.write_text(text, encoding="utf-8")
            p.chmod(0o755)
        self.secrets = self.dir / "secrets.yml"
        self.secrets.write_text('mail_password_shop: "mail-secret-123"\n', encoding="utf-8")
        self.mail_projects = self.dir / "projects.json"
        self.mail_projects.write_text(
            json.dumps({"shop": {"from": "noreply@shop.fixture.test", "domains": ["shop.fixture.test"]}}),
            encoding="utf-8",
        )
        script = (ROOT / "roles/mail/files/project-mail-env").read_text(encoding="utf-8")
        replacements = (
            ("/srv/projects/$NAME", f'"{self.proj}"'),
            ("/etc/infra/secrets.yml", f'"{self.secrets}"'),
            ("/etc/infra-mail/projects.json", f'"{self.mail_projects}"'),
        )
        for old, new in replacements:
            self.assertIn(old, script)
            script = script.replace(old, new)
        self.script = self.dir / "project-mail-env"
        self.script.write_text(script, encoding="utf-8")
        self.env = self.web / ".env"
        self.env.write_text(self.ENV, encoding="utf-8")
        self.env.chmod(0o640)
        self.fslog = self.dir / "fslog"

    def run_env(self, *args, **extra_env):
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "STUB_FSLOG": str(self.fslog), **extra_env}
        return subprocess.run(["bash", str(self.script), "shop", *args], env=env, capture_output=True, text=True)

    def test_rootful_replaces_email_vars_and_keeps_others(self):
        res = self.run_env()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("mail-secret-123", res.stdout + res.stderr)
        text = self.env.read_text(encoding="utf-8")
        self.assertIn("DEBUG=False\n", text)
        self.assertIn("DEV_EMAIL_HOST=keep-dev\n", text)
        self.assertIn("SITE_NAME=Taskrun\n", text)
        self.assertIn("EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend\n", text)
        self.assertIn("EMAIL_HOST=172.20.11.1\n", text)
        self.assertIn("EMAIL_PORT=587\n", text)
        self.assertIn("EMAIL_HOST_USER=shop\n", text)
        self.assertIn("EMAIL_HOST_PASSWORD=mail-secret-123\n", text)
        self.assertIn("EMAIL_USE_TLS=False\n", text)
        self.assertIn("EMAIL_USE_SSL=False\n", text)
        self.assertIn("DEFAULT_FROM_EMAIL=noreply@shop.fixture.test\n", text)
        self.assertNotIn("smtp.old.test", text)
        self.assertNotIn("oldpw", text)

    def test_rootless_uses_infra0_host_and_prefix(self):
        res = self.run_env("DEV_", STUB_ROOTLESS_HOST="10.199.0.1")
        self.assertEqual(res.returncode, 0, res.stderr)
        text = self.env.read_text(encoding="utf-8")
        self.assertIn("EMAIL_HOST=smtp.old.test\n", text)
        self.assertIn("DEV_EMAIL_HOST=10.199.0.1\n", text)
        self.assertIn("DEV_EMAIL_PORT=587\n", text)
        self.assertIn("DEV_DEFAULT_FROM_EMAIL=noreply@shop.fixture.test\n", text)

    def test_rejects_env_symlink(self):
        target = self.dir / "victim"
        target.write_text("SECRET=keep\n", encoding="utf-8")
        self.env.unlink()
        self.env.symlink_to(target)
        res = self.run_env()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ссылка", res.stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "SECRET=keep\n")


class SyncSaslTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.mail_dir = self.dir / "etc-mail"
        self.state_dir = self.dir / "state"
        self.sasl_dir = self.dir / "sasl"
        self.mail_dir.mkdir()
        self.sasl_dir.mkdir()
        (self.mail_dir / "config.json").write_text(
            json.dumps({"hostname": "mail.fixture.test", "dkim_selector": "infra", "rate_limit_per_min": 60}),
            encoding="utf-8",
        )
        (self.mail_dir / "projects.json").write_text(
            json.dumps({"shop": {"from": "noreply@shop.fixture.test", "domains": ["shop.fixture.test"]}}),
            encoding="utf-8",
        )
        self.secrets = self.dir / "secrets.yml"
        self.secrets.write_text('mail_password_shop: "pw1"\n', encoding="utf-8")
        self.sasl_db = self.sasl_dir / "sasldb2"
        # Заглушка saslpasswd2: дописывает user@domain:password в целевой файл -f
        self.stub = self.dir / "saslpasswd2"
        self.stub.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "args = sys.argv[1:]\n"
            "f = args[args.index('-f') + 1]\n"
            "u = args[args.index('-u') + 1]\n"
            "user = args[-1]\n"
            "pw = sys.stdin.readline().rstrip('\\n')\n"
            "with open(f, 'a', encoding='utf-8') as out:\n"
            "    out.write(f'{user}@{u}:{pw}\\n')\n",
            encoding="utf-8",
        )
        self.stub.chmod(0o755)

    def run_sync(self, *args):
        env = {
            **os.environ,
            "INFRA_MAIL_DIR": str(self.mail_dir),
            "INFRA_MAIL_STATE": str(self.state_dir),
            "INFRA_SECRETS": str(self.secrets),
            "INFRA_SASL_DB": str(self.sasl_db),
            "INFRA_SASL_GROUP": "",
            "INFRA_SASLPASSWD": str(self.stub),
        }
        return subprocess.run(
            ["python3", str(ROOT / "roles/mail/files/infra-mail-sync-sasl"), *args],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_sync_idempotent_and_updates_on_change(self):
        # Первый --check видит расхождение
        r = self.run_sync("--check")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout.strip(), "CHANGED")

        # Синхронизация создаёт sasldb2 с правами 0640
        r = self.run_sync()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "CHANGED")
        self.assertEqual(self.sasl_db.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.sasl_db.read_text(encoding="utf-8"), "shop@mail.fixture.test:pw1\n")

        # Повторный запуск ничего не меняет
        self.assertEqual(self.run_sync("--check").returncode, 0)
        r = self.run_sync()
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "OK")

        # Смена пароля пересобирает базу
        self.secrets.write_text('mail_password_shop: "pw2"\n', encoding="utf-8")
        self.assertEqual(self.run_sync("--check").returncode, 1)
        r = self.run_sync()
        self.assertEqual(r.stdout.strip(), "CHANGED")
        self.assertEqual(self.sasl_db.read_text(encoding="utf-8"), "shop@mail.fixture.test:pw2\n")

        # Удаление всех проектов убирает sasldb2
        (self.mail_dir / "projects.json").write_text("{}", encoding="utf-8")
        r = self.run_sync()
        self.assertEqual(r.stdout.strip(), "CHANGED")
        self.assertFalse(self.sasl_db.exists())


class InfraMailCliTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.mail_dir = self.dir / "etc-mail"
        self.dkim_dir = self.dir / "dkim"
        (self.mail_dir).mkdir()
        (self.dkim_dir / "shop.fixture.test").mkdir(parents=True)
        (self.mail_dir / "config.json").write_text(
            json.dumps({"hostname": "mail.fixture.test", "dkim_selector": "infra", "rate_limit_per_min": 60}),
            encoding="utf-8",
        )
        (self.mail_dir / "projects.json").write_text(
            json.dumps({"shop": {"from": "noreply@shop.fixture.test", "domains": ["shop.fixture.test"]}}),
            encoding="utf-8",
        )
        self.key_chunk1 = "v=DKIM1; h=sha256; k=rsa; p=" + "A" * 240
        self.key_chunk2 = "B" * 160
        (self.dkim_dir / "shop.fixture.test" / "infra.txt").write_text(
            f'infra._domainkey\tIN\tTXT\t( "{self.key_chunk1}"\n\t  "{self.key_chunk2}" )  ; ----- DKIM key\n',
            encoding="utf-8",
        )
        self.secrets = self.dir / "secrets.yml"
        self.secrets.write_text('mail_password_shop: "smtp-pass-42"\n', encoding="utf-8")

    def run_cli(self, *args, **extra_env):
        env = {
            **os.environ,
            "INFRA_MAIL_DIR": str(self.mail_dir),
            "INFRA_DKIM_KEYS_DIR": str(self.dkim_dir),
            "INFRA_SECRETS": str(self.secrets),
            "INFRA_SERVER_IP": "203.0.113.10",
            **extra_env,
        }
        return subprocess.run(
            ["python3", str(ROOT / "roles/mail/files/infra-mail"), *args],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_dns_prints_full_and_split_dkim(self):
        r = self.run_cli("dns")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("PTR (203.0.113.10)", r.stdout)
        self.assertIn("v=spf1 ip4:203.0.113.10 ~all", r.stdout)
        self.assertIn(self.key_chunk1 + self.key_chunk2, r.stdout)
        self.assertIn("частями по 255 знаков", r.stdout)

    def test_dns_prints_inbound_a_and_mx(self):
        (self.mail_dir / "inbound.json").write_text(
            json.dumps(
                {
                    "enabled": True,
                    "port": 10025,
                    "tls_host": "in.fixture.test",
                    "max_message_mb": 20,
                    "rate_limit_per_min": 30,
                    "webhook_timeout_sec": 25,
                    "domains": ["in.fixture.test"],
                    "routes": [
                        {
                            "name": "prod",
                            "to": "in@in.fixture.test",
                            "url": "https://shop.fixture.test/webhook",
                            "project": "shop",
                            "plus": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        r = self.run_cli("dns")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("A   in.fixture.test", r.stdout)
        self.assertIn("MX  in.fixture.test", r.stdout)
        self.assertIn("10 in.fixture.test", r.stdout)

    def test_smtp_test_command_authenticates_and_sends(self):
        received: dict[str, str] = {}
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def handle():
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"220 mail.fixture.test ESMTP\r\n")
                f = conn.makefile("rwb", buffering=0)
                while True:
                    line = f.readline().decode("utf-8", errors="replace").strip()
                    if not line:
                        break
                    upper = line.upper()
                    if upper.startswith("EHLO"):
                        conn.sendall(b"250-mail.fixture.test\r\n250 AUTH PLAIN LOGIN\r\n")
                    elif upper.startswith("AUTH PLAIN "):
                        received["auth"] = base64.b64decode(line.split()[2]).decode("utf-8")
                        conn.sendall(b"235 Authentication successful\r\n")
                    elif upper.startswith("MAIL FROM:"):
                        received["from"] = line
                        conn.sendall(b"250 OK\r\n")
                    elif upper.startswith("RCPT TO:"):
                        received["to"] = line
                        conn.sendall(b"250 OK\r\n")
                    elif upper == "DATA":
                        conn.sendall(b"354 End data\r\n")
                        body = []
                        while True:
                            dl = f.readline().decode("utf-8", errors="replace")
                            if dl in (".\r\n", ".\n", ""):
                                break
                            body.append(dl)
                        received["data"] = "".join(body)
                        conn.sendall(b"250 Queued\r\n")
                    elif upper == "QUIT":
                        conn.sendall(b"221 Bye\r\n")
                        break
            srv.close()

        t = threading.Thread(target=handle, daemon=True)
        t.start()
        r = self.run_cli("test", "shop", "user@yandex.ru", INFRA_MAIL_TEST_HOST="127.0.0.1", INFRA_MAIL_TEST_PORT=str(port))
        t.join(timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(received.get("auth"), "\x00shop\x00smtp-pass-42")
        self.assertIn("noreply@shop.fixture.test", received.get("from", ""))
        self.assertIn("user@yandex.ru", received.get("to", ""))
        self.assertIn("Subject:", received.get("data", ""))


class HealthCheckMailTest(unittest.TestCase):
    def run_check_mail(
        self,
        *,
        inbound=False,
        postfix_ok=True,
        opendkim_ok=True,
        inbound_ok=True,
        deferred=0,
        ss_out="",
        ss_inbound_out="LISTEN 0 128 127.0.0.1:10025 0.0.0.0:*\n",
        ufw_out="",
    ):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        bins = d / "bin"
        bins.mkdir()
        deferred_dir = d / "deferred"
        deferred_dir.mkdir()
        for i in range(deferred):
            (deferred_dir / f"msg-{i}").write_text("q", encoding="utf-8")

        (bins / "systemctl").write_text(
            "#!/bin/sh\n"
            f'case "$*" in *infra-mail-inbound*) exit {0 if inbound_ok else 3};; '
            f'*postfix*) exit {0 if postfix_ok else 3};; *opendkim*) exit {0 if opendkim_ok else 3};; esac\n'
            "exit 0\n",
            encoding="utf-8",
        )
        (bins / "ss").write_text(
            "#!/bin/sh\n"
            f'case "$*" in *:10025*) printf \'%s\' {shlex.quote(ss_inbound_out)};; '
            f'*) printf \'%s\' {shlex.quote(ss_out)};; esac\n',
            encoding="utf-8",
        )
        (bins / "ufw").write_text(f"#!/bin/sh\nprintf '%s' {shlex.quote(ufw_out)}\n", encoding="utf-8")
        for f in bins.iterdir():
            f.chmod(0o755)

        hc = (ROOT / "tests/golden/full/monitoring/health-check.sh").read_text(encoding="utf-8")
        # Извлекаем функцию check_mail из эталонного health-check.sh и запускаем в изоляции
        start = hc.index("check_mail() {")
        end = hc.index("\n}\n", start) + 3
        snippet = (
            "set -uo pipefail\n"
            "MAIL_ENABLED=true\n"
            f"MAIL_INBOUND_ENABLED={'true' if inbound else 'false'}\n"
            "MAIL_INBOUND_PORT=10025\n"
            f"MAIL_DEFERRED_DIR={str(deferred_dir)!r}\n"
            "PROBLEMS=''\n"
            "problem() { PROBLEMS+=\"$1\"$'\\t'\"${2:-}\"$'\\n'; }\n"
            + hc[start:end]
            + "check_mail\nprintf '%s' \"$PROBLEMS\"\n"
        )
        env = {**os.environ, "PATH": f"{bins}:{os.environ['PATH']}"}
        res = subprocess.run(["bash", "-c", snippet], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def test_clean_when_all_healthy(self):
        out = self.run_check_mail(ufw_out="ufw allow from 172.20.0.0/16 to any port 587 proto tcp comment 'infra-mail'\n")
        self.assertEqual(out, "")

    def test_alerts_on_down_services_queue_and_open_ports(self):
        out = self.run_check_mail(
            postfix_ok=False,
            opendkim_ok=True,
            deferred=25,
            ss_out="LISTEN 0 100 0.0.0.0:25 0.0.0.0:*\n",
            ufw_out="ufw allow 587/tcp\n",
        )
        self.assertIn("Службы почты не работают: postfix", out)
        self.assertIn("Зависла очередь почты: отложено 25 писем", out)
        self.assertIn("Порт 25 открыт на приём", out)
        self.assertIn("Почтовые порты 25/587 открыты в ufw снаружи", out)

    def test_inbound_healthy_and_alerts(self):
        ok_out = self.run_check_mail(
            inbound=True,
            ss_out="LISTEN 0 100 0.0.0.0:25 0.0.0.0:*\n",
            ufw_out="ufw allow 25/tcp comment 'infra-mail-inbound'\n",
        )
        self.assertEqual(ok_out, "")

        bad_out = self.run_check_mail(
            inbound=True,
            inbound_ok=False,
            ss_out="",
            ss_inbound_out="",
            ufw_out="ufw allow 25/tcp\nufw allow 587/tcp\n",
        )
        self.assertIn("Службы почты не работают: infra-mail-inbound", bad_out)
        self.assertIn("порт 25 не слушается", bad_out)
        self.assertIn("локальный мост infra-mail-inbound не слушает порт 10025", bad_out)
        self.assertIn("Почтовый порт 587 открыт в ufw снаружи", bad_out)


class InboundBridgeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_script_module("infra_mail_inbound", "roles/mail/files/infra-mail-inbound")

    def test_match_route_exact_plus_and_wildcard(self):
        routes = [
            {"name": "prod", "to": "in@in.fixture.test", "url": "http://a", "plus": True},
            {"name": "exact_only", "to": "bot@in.fixture.test", "url": "http://b", "plus": False},
            {"name": "wild", "to": "*@catch.fixture.test", "url": "http://c", "plus": True},
        ]
        self.assertEqual(self.mod.match_route("IN@in.fixture.test", routes)["name"], "prod")
        self.assertEqual(self.mod.match_route("in+task-42@in.fixture.test", routes)["name"], "prod")
        self.assertEqual(self.mod.match_route("bot@in.fixture.test", routes)["name"], "exact_only")
        self.assertIsNone(self.mod.match_route("bot+tag@in.fixture.test", routes))
        self.assertEqual(self.mod.match_route("anything+1@catch.fixture.test", routes)["name"], "wild")
        self.assertIsNone(self.mod.match_route("other@in.fixture.test", routes))
        self.assertIsNone(self.mod.match_route("in@other.test", routes))

    def test_end_to_end_smtp_to_webhook_codes_and_headers(self):
        received: list[dict] = []
        status_by_path = {
            "/ok": 200,
            "/reject": 422,
            "/tempfail": 500,
            "/redirect": 302,
        }

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                received.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                code = status_by_path.get(self.path, 404)
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", "http://127.0.0.1/ok")
                self.end_headers()
                self.wfile.write(b"done")

            def log_message(self, _fmt, *_args):
                return

        http_srv = HTTPServer(("127.0.0.1", 0), Handler)
        http_port = http_srv.server_address[1]
        http_thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
        http_thread.start()
        self.addCleanup(http_srv.shutdown)
        self.addCleanup(http_srv.server_close)

        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        cfg_path = d / "inbound.json"
        sec_path = d / "inbound-secrets.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "enabled": True,
                    "port": 0,
                    "tls_host": "in.fixture.test",
                    "max_message_mb": 1,
                    "rate_limit_per_min": 30,
                    "webhook_timeout_sec": 5,
                    "domains": ["in.fixture.test"],
                    "routes": [
                        {"name": "r_ok", "to": "in@in.fixture.test", "url": f"http://127.0.0.1:{http_port}/ok", "plus": True},
                        {"name": "r_rej", "to": "rej@in.fixture.test", "url": f"http://127.0.0.1:{http_port}/reject", "plus": False},
                        {"name": "r_tmp", "to": "tmp@in.fixture.test", "url": f"http://127.0.0.1:{http_port}/tempfail", "plus": False},
                        {"name": "r_red", "to": "red@in.fixture.test", "url": f"http://127.0.0.1:{http_port}/redirect", "plus": False},
                    ],
                }
            ),
            encoding="utf-8",
        )
        sec_path.write_text(
            json.dumps({"r_ok": "sec-ok", "r_rej": "sec-rej", "r_tmp": "sec-tmp", "r_red": "sec-red"}),
            encoding="utf-8",
        )

        old_skip = os.environ.get("INFRA_MAIL_INBOUND_SKIP_DNS")
        old_spf = os.environ.get("INFRA_MAIL_INBOUND_MOCK_SPF")
        old_dkim = os.environ.get("INFRA_MAIL_INBOUND_MOCK_DKIM")
        os.environ["INFRA_MAIL_INBOUND_SKIP_DNS"] = "1"
        os.environ["INFRA_MAIL_INBOUND_MOCK_SPF"] = "pass"
        os.environ["INFRA_MAIL_INBOUND_MOCK_DKIM"] = "pass"

        def _restore_env():
            for k, v in (
                ("INFRA_MAIL_INBOUND_SKIP_DNS", old_skip),
                ("INFRA_MAIL_INBOUND_MOCK_SPF", old_spf),
                ("INFRA_MAIL_INBOUND_MOCK_DKIM", old_dkim),
            ):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.addCleanup(_restore_env)

        store = self.mod.ConfigStore(cfg_path, sec_path)
        smtp_srv = self.mod.InboundSMTPServer(("127.0.0.1", 0), store)
        smtp_port = smtp_srv.server_address[1]
        smtp_thread = threading.Thread(target=smtp_srv.serve_forever, daemon=True)
        smtp_thread.start()
        self.addCleanup(smtp_srv.shutdown)
        self.addCleanup(smtp_srv.server_close)

        # 1. 2xx + plus-addressing + dot-stuffing
        raw_eml = b"From: alice@sender.test\r\nTo: in+tag42@in.fixture.test\r\nSubject: Hi\r\n\r\n.leading dot\r\nhello\r\n"
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=5) as c:
            code, resp = c.ehlo("mx.sender.test")
            self.assertEqual(code, 250)
            self.assertIn(b"XFORWARD", resp)
            code, _ = c.docmd("XFORWARD", "ADDR=198.51.100.25 HELO=mx.sender.test")
            self.assertEqual(code, 250)
            c.sendmail("alice@sender.test", ["in+tag42@in.fixture.test"], raw_eml)

        self.assertEqual(len(received), 1)
        req = received[0]
        self.assertEqual(req["path"], "/ok")
        self.assertEqual(req["headers"]["content-type"], "message/rfc822")
        self.assertEqual(req["headers"]["x-email-webhook-secret"], "sec-ok")
        self.assertEqual(req["headers"]["x-envelope-from"], "alice@sender.test")
        self.assertEqual(req["headers"]["x-envelope-to"], "in+tag42@in.fixture.test")
        self.assertEqual(req["headers"]["x-email-spf"], "pass")
        self.assertEqual(req["headers"]["x-email-dkim"], "pass")
        self.assertEqual(req["body"], raw_eml)

        # 2. Неразрешённый получатель → 550 на RCPT TO
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=5) as c:
            c.ehlo("mx.sender.test")
            with self.assertRaises(smtplib.SMTPRecipientsRefused) as ctx:
                c.sendmail("alice@sender.test", ["unknown@in.fixture.test"], raw_eml)
            self.assertEqual(ctx.exception.recipients["unknown@in.fixture.test"][0], 550)

        # 3. 4xx от webhook → 550
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=5) as c:
            c.ehlo("mx.sender.test")
            with self.assertRaises(smtplib.SMTPDataError) as ctx:
                c.sendmail("alice@sender.test", ["rej@in.fixture.test"], raw_eml)
            self.assertEqual(ctx.exception.smtp_code, 550)

        # 4. 5xx от webhook → 451
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=5) as c:
            c.ehlo("mx.sender.test")
            with self.assertRaises(smtplib.SMTPDataError) as ctx:
                c.sendmail("alice@sender.test", ["tmp@in.fixture.test"], raw_eml)
            self.assertEqual(ctx.exception.smtp_code, 451)

        # 5. 302 redirect → не следует за редиректом и отдаёт 451
        before_count = len(received)
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=5) as c:
            c.ehlo("mx.sender.test")
            with self.assertRaises(smtplib.SMTPDataError) as ctx:
                c.sendmail("alice@sender.test", ["red@in.fixture.test"], raw_eml)
            self.assertEqual(ctx.exception.smtp_code, 451)
        self.assertEqual(len(received), before_count + 1)


class SyncInboundAndTlsTest(unittest.TestCase):
    def test_sync_inbound_secrets_idempotent(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        mail_dir = d / "etc-mail"
        mail_dir.mkdir()
        (mail_dir / "inbound.json").write_text(
            json.dumps({"enabled": True, "routes": [{"name": "prod", "to": "in@in.fixture.test", "url": "https://a"}]}),
            encoding="utf-8",
        )
        secrets = d / "secrets.yml"
        secrets.write_text('mail_inbound_secret_prod: "sec-111"\n', encoding="utf-8")
        out_path = mail_dir / "inbound-secrets.json"
        env = {
            **os.environ,
            "INFRA_MAIL_DIR": str(mail_dir),
            "INFRA_SECRETS": str(secrets),
            "INFRA_INBOUND_SECRETS": str(out_path),
            "INFRA_INBOUND_GROUP": "",
        }
        cmd = ["python3", str(ROOT / "roles/mail/files/infra-mail-sync-inbound")]
        self.assertEqual(subprocess.run(cmd + ["--check"], env=env, capture_output=True, text=True).returncode, 1)
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "CHANGED")
        self.assertEqual(out_path.stat().st_mode & 0o777, 0o640)
        self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), {"prod": "sec-111"})
        r2 = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0)
        self.assertEqual(r2.stdout.strip(), "OK")

    def test_sync_tls_self_signed_then_acme(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        mail_dir = d / "etc-mail"
        tls_dir = mail_dir / "tls"
        mail_dir.mkdir()
        (mail_dir / "inbound.json").write_text(
            json.dumps({"enabled": True, "tls_host": "in.fixture.test"}),
            encoding="utf-8",
        )
        acme_path = d / "acme.json"
        env = {
            **os.environ,
            "INFRA_MAIL_DIR": str(mail_dir),
            "INFRA_MAIL_TLS_DIR": str(tls_dir),
            "INFRA_TRAEFIK_ACME": str(acme_path),
            "INFRA_POSTFIX_GROUP": "",
        }
        cmd = ["python3", str(ROOT / "roles/mail/files/infra-mail-sync-tls")]
        # Без acme.json создаётся временный self-signed
        r1 = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout.strip(), "CHANGED")
        self.assertEqual((tls_dir / "source").read_text(encoding="utf-8").strip(), "self-signed")
        self.assertEqual((tls_dir / "privkey.pem").stat().st_mode & 0o777, 0o640)
        # Повторный запуск без acme.json — OK
        r2 = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r2.stdout.strip(), "OK")
        # Появился сертификат в acme.json — заменяет на Let's Encrypt
        acme_path.write_text(
            json.dumps(
                {
                    "le": {
                        "Certificates": [
                            {
                                "domain": {"main": "in.fixture.test"},
                                "certificate": base64.b64encode(b"FAKE-LE-CERT\n").decode("ascii"),
                                "key": base64.b64encode(b"FAKE-LE-KEY\n").decode("ascii"),
                            }
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        r3 = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r3.returncode, 0, r3.stderr)
        self.assertEqual(r3.stdout.strip(), "CHANGED")
        self.assertEqual((tls_dir / "source").read_text(encoding="utf-8").strip(), "letsencrypt")
        self.assertEqual((tls_dir / "fullchain.pem").read_bytes(), b"FAKE-LE-CERT\n")
        self.assertEqual((tls_dir / "privkey.pem").read_bytes(), b"FAKE-LE-KEY\n")
        # Повторно — OK
        r4 = subprocess.run(cmd, env=env, capture_output=True, text=True)
        self.assertEqual(r4.stdout.strip(), "OK")


class ProjectMailInboundEnvTest(unittest.TestCase):
    FILES = ("chown", "chmod", "stat", "dd", "mv", "getfacl", "setfacl")

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.bin = self.dir / "bin"
        self.proj = self.dir / "proj"
        self.web = self.proj / "web"
        for p in (self.bin, self.proj, self.web):
            p.mkdir()
        for name in self.FILES:
            p = self.bin / name
            p.write_text(test_scripts.ProjectDeployTo.STUBS[name], encoding="utf-8")
            p.chmod(0o755)
        self.secrets = self.dir / "secrets.yml"
        self.secrets.write_text('mail_inbound_secret_shop_in: "wh-secret-999"\n', encoding="utf-8")
        self.inbound_cfg = self.dir / "inbound.json"
        self.inbound_cfg.write_text(
            json.dumps(
                {
                    "enabled": True,
                    "routes": [
                        {"name": "shop_in", "to": "in@in.fixture.test", "url": "https://shop.fixture.test/wh", "project": "shop"}
                    ],
                }
            ),
            encoding="utf-8",
        )
        script = (ROOT / "roles/mail/files/project-mail-inbound-env").read_text(encoding="utf-8")
        for old, new in (
            ("/srv/projects/$NAME", f'"{self.proj}"'),
            ("/etc/infra/secrets.yml", f'"{self.secrets}"'),
            ("/etc/infra-mail/inbound.json", f'"{self.inbound_cfg}"'),
        ):
            self.assertIn(old, script)
            script = script.replace(old, new)
        self.script = self.dir / "project-mail-inbound-env"
        self.script.write_text(script, encoding="utf-8")
        self.env = self.web / ".env"
        self.env.write_text("DEBUG=False\nEMAIL_WEBHOOK_SECRET=old\n", encoding="utf-8")
        self.env.chmod(0o640)
        self.fslog = self.dir / "fslog"

    def test_writes_secret_without_printing_it(self):
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "STUB_FSLOG": str(self.fslog)}
        res = subprocess.run(["bash", str(self.script), "shop"], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("wh-secret-999", res.stdout + res.stderr)
        text = self.env.read_text(encoding="utf-8")
        self.assertIn("DEBUG=False\n", text)
        self.assertIn("EMAIL_WEBHOOK_SECRET=wh-secret-999\n", text)
        self.assertNotIn("=old", text)


if __name__ == "__main__":
    unittest.main()
