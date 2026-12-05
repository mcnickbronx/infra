"""Тесты роли tunnel: infra-tunnel-sync-ufw, infra-tunnel и check_tunnel в health-check.sh."""
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_script(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


SYNC_MOD = load_script("infra_tunnel_sync_ufw", ROOT / "roles/tunnel/files/infra-tunnel-sync-ufw")
CLI_MOD = load_script("infra_tunnel_cli", ROOT / "roles/tunnel/files/infra-tunnel")


class TunnelSyncUfwTest(unittest.TestCase):
    SAMPLE_UFW = (
        "Added user rules (see 'ufw status' for running firewall):\n"
        "ufw allow 80/tcp\n"
        "ufw allow from 172.20.0.0/16 to any port 5432 proto tcp\n"
        "ufw allow from 172.20.0.0/16 to any port 13128 proto tcp comment 'infra-tunnel'\n"
        "ufw allow from 172.20.0.0/16 to any port 1443 proto tcp comment 'infra-tunnel'\n"
        "ufw allow from 203.0.113.10 to any port 22 proto tcp comment 'ansible-wl'\n"
    )

    def test_existing_rules_parses_only_infra_tunnel(self):
        found = SYNC_MOD.existing_rules(self.SAMPLE_UFW)
        self.assertEqual(found, {("172.20.0.0/16", "13128"), ("172.20.0.0/16", "1443")})

    def test_plan_adds_and_deletes_only_diff(self):
        desired = SYNC_MOD.desired_rules([13128, 18080])
        existing = SYNC_MOD.existing_rules(self.SAMPLE_UFW)
        to_add, to_delete = SYNC_MOD.plan(desired, existing)
        self.assertEqual(to_add, [("172.20.0.0/16", "18080")])
        self.assertEqual(to_delete, [("172.20.0.0/16", "1443")])

    def test_cli_check_and_empty_with_stub_ufw(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            ufw_log = tmp_path / "ufw.log"
            stub = bin_dir / "ufw"
            stub.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = show ] && [ \"$2\" = added ]; then\n"
                "  cat <<'EOF'\n"
                f"{self.SAMPLE_UFW}"
                "EOF\n"
                "  exit 0\n"
                "fi\n"
                f"echo \"$*\" >> \"{ufw_log}\"\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            cfg = tmp_path / "config.json"
            cfg.write_text(json.dumps({"ufw_ports": [13128, 18080]}), encoding="utf-8")
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

            res_check = subprocess.run(
                ["python3", str(ROOT / "roles/tunnel/files/infra-tunnel-sync-ufw"), "--check", str(cfg)],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_check.returncode, 1)
            self.assertIn("CHANGED", res_check.stdout)
            self.assertFalse(ufw_log.exists())

            res_apply = subprocess.run(
                ["python3", str(ROOT / "roles/tunnel/files/infra-tunnel-sync-ufw"), str(cfg)],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr)
            logged = ufw_log.read_text(encoding="utf-8")
            self.assertIn("allow from 172.20.0.0/16 to any port 18080 proto tcp comment infra-tunnel", logged)
            self.assertIn("delete allow from 172.20.0.0/16 to any port 1443 proto tcp", logged)

            ufw_log.unlink()
            res_empty = subprocess.run(
                ["python3", str(ROOT / "roles/tunnel/files/infra-tunnel-sync-ufw"), "--empty"],
                env=env, capture_output=True, text=True,
            )
            self.assertEqual(res_empty.returncode, 0, res_empty.stderr)
            logged_empty = ufw_log.read_text(encoding="utf-8")
            self.assertIn("delete allow from 172.20.0.0/16 to any port 13128 proto tcp", logged_empty)
            self.assertIn("delete allow from 172.20.0.0/16 to any port 1443 proto tcp", logged_empty)


class TunnelCliHelpersTest(unittest.TestCase):
    def test_listening_ports_parses_ipv4_and_ipv6(self):
        ss_out = (
            "LISTEN 0 128 0.0.0.0:13128 0.0.0.0:*\n"
            "LISTEN 0 128 127.0.0.1:18080 0.0.0.0:*\n"
            "LISTEN 0 128 [::1]:8099 [::]:*\n"
        )
        self.assertEqual(CLI_MOD.listening_ports(ss_out), {13128, 18080, 8099})

    def test_exposed_ufw_rules_allows_project_subnet_and_flags_external(self):
        ufw_out = (
            "ufw allow 80/tcp\n"
            "ufw allow from 172.20.0.0/16 to any port 13128 proto tcp comment 'infra-tunnel'\n"
            "ufw allow from 127.0.0.1 to any port 18080 proto tcp\n"
            "ufw allow 13128/tcp\n"
            "ufw allow from 198.51.100.5 to any port 18080 proto tcp\n"
        )
        bad = CLI_MOD.exposed_ufw_rules(ufw_out, [13128, 18080])
        self.assertEqual(bad, ["13128/tcp", "from 198.51.100.5 to any port 18080 proto tcp"])

    def test_forward_endpoints_modes(self):
        cfg = {
            "has_rootful_projects": True,
            "has_rootless_projects": True,
            "rootless_ip": "10.199.0.1",
        }
        self.assertEqual(
            CLI_MOD.forward_endpoints(cfg, {"local_port": 13128, "docker": True}),
            ["127.0.0.1:13128 (хост)", "172.20.<net>.1:13128 (Docker)", "10.199.0.1:13128 (rootless)"],
        )
        self.assertEqual(
            CLI_MOD.forward_endpoints(cfg, {"local_port": 18080, "docker": False}),
            ["127.0.0.1:18080 (хост)"],
        )


class HealthCheckTunnelTest(unittest.TestCase):
    def run_check_tunnel(self, *, active=True, ss_out="", ufw_out=""):
        script_path = ROOT / "tests/golden/full/monitoring/health-check.sh"
        text = script_path.read_text(encoding="utf-8")
        # Вырезаем функции problem и check_tunnel и проверяем в изолированном bash со стабами.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            (bin_dir / "systemctl").write_text(
                f"#!/bin/sh\nexit {0 if active else 3}\n", encoding="utf-8"
            )
            (bin_dir / "ss").write_text(
                f"#!/bin/sh\ncat <<'EOF'\n{ss_out}\nEOF\n", encoding="utf-8"
            )
            (bin_dir / "ufw").write_text(
                f"#!/bin/sh\ncat <<'EOF'\n{ufw_out}\nEOF\n", encoding="utf-8"
            )
            for name in ("systemctl", "ss", "ufw"):
                (bin_dir / name).chmod(0o755)
            # Загружаем определения переменных и check_tunnel из отрендеренного скрипта (до главного запуска)
            harness = tmp_path / "harness.sh"
            body = text.split("\n# ---------- Выполнение ----------", 1)[0]
            # Подставляем простую заглушку problem()
            harness.write_text(
                "#!/usr/bin/env bash\n"
                "set -uo pipefail\n"
                "TUNNEL_ENABLED=true\n"
                "TUNNEL_PORTS=(13128 18080)\n"
                "PROBLEMS=''\n"
                "problem() { PROBLEMS+=\"$1|${2:-}\n\"; }\n"
                + body[body.index("check_tunnel() {"):body.index("# ---------- Контейнеры ----------")]
                + "\ncheck_tunnel\nprintf '%s' \"$PROBLEMS\"\n",
                encoding="utf-8",
            )
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
            res = subprocess.run(["bash", str(harness)], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

    def test_healthy_tunnel_reports_no_problems(self):
        out = self.run_check_tunnel(
            active=True,
            ss_out="LISTEN 0 128 0.0.0.0:13128 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:18080 0.0.0.0:*",
            ufw_out="ufw allow from 172.20.0.0/16 to any port 13128 proto tcp comment 'infra-tunnel'",
        )
        self.assertEqual(out, "")

    def test_down_service_and_missing_port_and_open_ufw_reported(self):
        out = self.run_check_tunnel(
            active=False,
            ss_out="",
            ufw_out="ufw allow 13128/tcp",
        )
        self.assertIn("Служба туннеля infra-tunnel не работает", out)
        self.assertIn("Порты туннеля не слушаются: 13128, 18080", out)
        self.assertIn("Порты туннеля открыты в ufw снаружи: 13128/tcp", out)


if __name__ == "__main__":
    unittest.main()
