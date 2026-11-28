"""Локальная проверка обёртки crowdsec-hubupdate и systemd drop-in."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "roles/crowdsec/files/crowdsec-hubupdate"
DROPIN = ROOT / "roles/crowdsec/files/crowdsec-hubupdate-proxy.conf"


class CrowdsecHubupdateProxy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.secrets = self.dir / "secrets.yml"
        self.target = self.dir / "hubupdate.sh"
        self.target.write_text(
            "#!/bin/sh\n"
            "printf 'HTTPS_PROXY=%s\\nhttps_proxy=%s\\nHTTP_PROXY=%s\\nhttp_proxy=%s\\nNO_PROXY=%s\\nno_proxy=%s\\n' "
            '"${HTTPS_PROXY-}" "${https_proxy-}" "${HTTP_PROXY-}" "${http_proxy-}" "${NO_PROXY-}" "${no_proxy-}"\n'
        )
        self.target.chmod(0o755)

    def run_wrapper(self, secrets_content=None):
        if secrets_content is None:
            self.secrets.unlink(missing_ok=True)
        else:
            self.secrets.write_text(secrets_content)
        env = {k: v for k, v in os.environ.items()
               if k not in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy")}
        env.update({"INFRA_SECRETS": str(self.secrets), "CROWDSEC_HUBUPDATE_BIN": str(self.target)})
        res = subprocess.run(["bash", str(WRAPPER)], env=env, capture_output=True, text=True, timeout=10, check=True)
        self.assertEqual(res.stderr, "")
        return dict(line.split("=", 1) for line in res.stdout.splitlines())

    def test_exports_proxy_and_no_proxy_when_set(self):
        proxy = "http://user:pass@192.0.2.50:3128"
        out = self.run_wrapper(f'telegram_proxy: "socks5h://other@192.0.2.1:1080"\ncrowdsec_proxy: "{proxy}"\n')
        self.assertEqual(out["HTTPS_PROXY"], proxy)
        self.assertEqual(out["https_proxy"], proxy)
        self.assertEqual(out["HTTP_PROXY"], proxy)
        self.assertEqual(out["http_proxy"], proxy)
        self.assertEqual(out["NO_PROXY"], "127.0.0.1,localhost,::1")
        self.assertEqual(out["no_proxy"], "127.0.0.1,localhost,::1")

    def test_leaves_env_clean_when_empty_or_absent(self):
        for content in (None, 'crowdsec_proxy: ""\n', 'telegram_proxy: "http://192.0.2.1:3128"\n'):
            with self.subTest(content=content):
                out = self.run_wrapper(content)
                for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"):
                    self.assertEqual(out[key], "")

    def test_dropin_resets_execstart_without_secrets(self):
        text = DROPIN.read_text()
        self.assertIn("ExecStart=\nExecStart=/usr/local/sbin/crowdsec-hubupdate\n", text)
        self.assertNotIn("HTTPS_PROXY", text)
        self.assertNotIn("crowdsec_proxy:", text)
