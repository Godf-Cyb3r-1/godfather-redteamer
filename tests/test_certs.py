import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from redloop.certs import (
    delete_bundle,
    get_bundle,
    list_bundles,
    provision_bundle,
    runtime_bundle_for_config,
    sanitize_runtime,
)
from redloop.cli import _apply_overrides, build_parser, main
from redloop.config import Config
from redloop.exec.sandbox import Sandbox, wrap_argv
from redloop.mcp_client import MCPManager
from redloop.prompts import build_system_prompt
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext
from redloop.tools.registry import ToolRegistry
from redloop.tools.shell import build_shell_tool
from redloop.webui import make_handler

CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBdemoClientCertPayloadForTestsOnly
-----END CERTIFICATE-----
"""
CERT2_PEM = """-----BEGIN CERTIFICATE-----
MIIBdemoSecondCertPayloadForTestsOnly
-----END CERTIFICATE-----
"""
KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIIEdemoPrivateKeyPayloadForTestsOnly
-----END PRIVATE KEY-----
"""
CA_PEM = """-----BEGIN CERTIFICATE-----
MIIBdemoCaBundlePayloadForTestsOnly
-----END CERTIFICATE-----
"""


class CertProvisionTests(unittest.TestCase):
    def test_provision_list_show_delete_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            info = provision_bundle(
                home,
                "default",
                CERT_PEM,
                KEY_PEM,
                CA_PEM,
                key_password="bundle-secret",
                source="test",
            )
            self.assertEqual(info["name"], "default")
            self.assertTrue(Path(info["cert"]).is_file())
            self.assertTrue(Path(info["key"]).is_file())
            self.assertTrue(Path(info["ca"]).is_file())
            self.assertTrue(Path(info["key_password_file"]).is_file())
            self.assertTrue(info["has_ca"])
            self.assertTrue(info["has_password"])
            self.assertEqual(Path(info["key_password_file"]).read_text(), "bundle-secret")
            if os.name == "posix":
                self.assertEqual(Path(info["key"]).stat().st_mode & 0o777, 0o600)
                self.assertEqual(Path(info["cert"]).stat().st_mode & 0o777, 0o600)
                self.assertEqual(Path(info["key_password_file"]).stat().st_mode & 0o777, 0o600)
            meta_text = (Path(info["dir"]) / "bundle.json").read_text()
            self.assertNotIn("bundle-secret", meta_text)
            self.assertNotIn("PRIVATE KEY", meta_text)
            listed = list_bundles(home)
            self.assertEqual([row["name"] for row in listed], ["default"])
            self.assertEqual(get_bundle(home, "default")["cert"], info["cert"])
            # Update without CA/password removes optional files.
            updated = provision_bundle(home, "default", CERT2_PEM, KEY_PEM, "", "")
            self.assertFalse(updated["has_ca"])
            self.assertFalse(updated["has_password"])
            self.assertFalse((Path(info["dir"]) / "ca.pem").exists())
            self.assertFalse((Path(info["dir"]) / "key.pass").exists())
            self.assertTrue(delete_bundle(home, "default"))
            self.assertFalse(delete_bundle(home, "default"))
            self.assertEqual(list_bundles(home), [])

    def test_validation_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            with self.assertRaises(ValueError):
                provision_bundle(home, "bad name/x", CERT_PEM, KEY_PEM)
            with self.assertRaises(ValueError):
                provision_bundle(home, "default", "", KEY_PEM)
            with self.assertRaises(ValueError):
                provision_bundle(home, "default", "not a pem", KEY_PEM)
            with self.assertRaises(ValueError):
                provision_bundle(home, "default", CERT_PEM, "not a key")
            with self.assertRaises(ValueError):
                provision_bundle(home, "default", CERT_PEM, KEY_PEM, "bad ca")

    def test_runtime_paths_env_and_prompt_block_hide_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            info = provision_bundle(home, "client-a", CERT_PEM, KEY_PEM, CA_PEM, key_password="super-secret-pass")
            cfg = Config.from_dict(
                {
                    "workspace": tmp,
                    "client_cert": info["cert"],
                    "client_key": info["key"],
                    "client_ca": info["ca"],
                    "client_key_password": "super-secret-pass",
                },
                home=home,
            )
            runtime = runtime_bundle_for_config(cfg)
            self.assertTrue(runtime["active"])
            self.assertEqual(runtime["name"], "client-a")
            self.assertTrue(Path(runtime["local"]["cert"]).is_file())
            self.assertIn("runtime-", runtime["local"]["dir"])
            self.assertNotEqual(runtime["local"]["dir"], info["dir"])
            self.assertEqual(runtime["container"]["dir"], "/redloop-certs")
            self.assertEqual(runtime["container"]["cert"], "/redloop-certs/client-cert.pem")
            self.assertEqual(runtime["container"]["ca"], "/redloop-certs/ca.pem")
            self.assertEqual(runtime["container_env"]["REDLOOP_CLIENT_CERT"], "/redloop-certs/client-cert.pem")
            self.assertEqual(runtime["local_env"]["REDLOOP_CLIENT_CERT"], runtime["local"]["cert"])
            self.assertEqual(runtime["container_env"]["REDLOOP_CLIENT_KEY_PASSWORD"], "super-secret-pass")
            self.assertEqual(runtime["container_env"]["REDLOOP_CLIENT_KEY_PASSWORD_FILE"], "/redloop-certs/key.pass")
            safe = sanitize_runtime(runtime)
            self.assertNotIn("super-secret-pass", json.dumps(safe))
            scope = Scope({"engagement": "certs", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            prompt = build_system_prompt("exploit", scope, cfg, ["mcp_call", "sandboxed_shell"])
            self.assertIn("CERTIFICATE AUTH PROVISIONING (client certificate / mTLS)", prompt)
            self.assertIn("Provisioned bundle: client-a", prompt)
            self.assertIn(f"REDLOOP_CLIENT_CERT={runtime['local']['cert']}", prompt)
            self.assertIn("REDLOOP_CLIENT_CERT=/redloop-certs/client-cert.pem", prompt)
            self.assertIn("REDLOOP_CLIENT_CA=/redloop-certs/ca.pem", prompt)
            self.assertIn("REDLOOP_CLIENT_KEY_PASSWORD_FILE=/redloop-certs/key.pass", prompt)
            self.assertNotIn("super-secret-pass", prompt)

    def test_runtime_from_external_files_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            cert = Path(tmp) / "cert.pem"
            key = Path(tmp) / "key.pem"
            cert.write_text(CERT_PEM)
            key.write_text(KEY_PEM)
            cfg = Config.from_dict(
                {"workspace": tmp, "client_cert": str(cert), "client_key": str(key)},
                home=home,
            )
            runtime = runtime_bundle_for_config(cfg)
            self.assertTrue(runtime["active"])
            self.assertEqual(runtime["name"], "custom")
            self.assertEqual(Path(runtime["local"]["cert"]).read_text(), CERT_PEM)
            missing = Config.from_dict(
                {"workspace": tmp, "client_cert": str(Path(tmp) / "missing.pem"), "client_key": str(key)},
                home=home,
            )
            bad = runtime_bundle_for_config(missing)
            self.assertFalse(bad["active"])
            self.assertIn("missing", bad["error"])
            block = build_system_prompt(
                "exploit",
                Scope({"engagement": "x", "targets": []}),
                missing,
                ["mcp_call"],
            )
            self.assertIn("WARNING: certificate auth is configured but unusable", block)

    def test_sandbox_docker_mounts_cert_dir_and_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            info = provision_bundle(home, "default", CERT_PEM, KEY_PEM, CA_PEM)
            cfg = Config.from_dict(
                {"workspace": tmp, "client_cert": info["cert"], "client_key": info["key"], "client_ca": info["ca"]},
                home=home,
            )
            runtime = runtime_bundle_for_config(cfg)
            fake = Sandbox("docker", "/usr/bin/docker", "test")
            with patch("redloop.exec.sandbox.detect", return_value=[fake]):
                argv, chosen = wrap_argv(["/bin/sh", "-c", "echo hi"], tmp, backend="docker", cert_runtime=runtime)
            self.assertEqual(chosen.backend, "docker")
            self.assertIn(f"{runtime['local']['dir']}:/redloop-certs:ro", argv)
            self.assertIn("REDLOOP_CLIENT_CERT=/redloop-certs/client-cert.pem", argv)
            self.assertIn("REDLOOP_CLIENT_KEY=/redloop-certs/client-key.pem", argv)
            self.assertIn("REDLOOP_CLIENT_CA=/redloop-certs/ca.pem", argv)
            self.assertIn("/bin/sh", argv)

    def test_shell_receives_cert_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            workspace = Path(tmp) / "work"
            workspace.mkdir()
            info = provision_bundle(home, "default", CERT_PEM, KEY_PEM)
            cfg = Config.from_dict(
                {"workspace": str(workspace), "client_cert": info["cert"], "client_key": info["key"]},
                home=home,
            )
            scope = Scope({"engagement": "shell-cert", "targets": []})
            session = Session.create(
                home=home,
                task="cert shell",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=workspace,
            )
            spec = build_shell_tool()
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=cfg,
                registry=None,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=session.engagement_dir,
            )
            result = spec.handler(ctx, {"command": "printf '%s|%s|%s' \"$REDLOOP_CLIENT_CERT\" \"$REDLOOP_CLIENT_KEY\" \"$REDLOOP_CERT_DIR\""})
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            runtime = runtime_bundle_for_config(cfg)
            self.assertEqual(
                payload["stdout"],
                f"{runtime['local']['cert']}|{runtime['local']['key']}|{runtime['local']['dir']}",
            )
            self.assertTrue(payload["cert_auth"]["active"])

    def test_mcp_manager_merges_cert_extra_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            captured = {}

            class FakeClient:
                def __init__(self, name, config, log_dir=None):
                    captured["name"] = name
                    captured["config"] = config

            with patch("redloop.mcp_client.MCPClient", FakeClient):
                manager = MCPManager(
                    {"mock": {"command": "x", "env": {"KEEP": "1"}}},
                    extra_env={"REDLOOP_CLIENT_CERT": "/certs/cert.pem"},
                )
                manager.client("mock")
            self.assertEqual(captured["config"]["env"]["KEEP"], "1")
            self.assertEqual(captured["config"]["env"]["REDLOOP_CLIENT_CERT"], "/certs/cert.pem")


class CertCLITests(unittest.TestCase):
    def test_certs_cli_and_run_cert_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            cert = Path(tmp) / "cert.pem"
            key = Path(tmp) / "key.pem"
            ca = Path(tmp) / "ca.pem"
            cert.write_text(CERT_PEM)
            key.write_text(KEY_PEM)
            ca.write_text(CA_PEM)
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps({"provider": "mock", "model": "mock", "base_url": "http://localhost/v1"})
            )
            env = {"REDLOOP_HOME": str(home)}
            with patch.dict(os.environ, env, clear=False):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(
                        [
                            "--config",
                            str(cfg_path),
                            "certs",
                            "add",
                            "client-a",
                            "--cert",
                            str(cert),
                            "--key",
                            str(key),
                            "--ca",
                            str(ca),
                            "--key-password",
                            "pw",
                        ]
                    )
                self.assertEqual(code, 0, out.getvalue())
                added = json.loads(out.getvalue())["provisioned"]
                self.assertEqual(added["name"], "client-a")
                self.assertTrue(Path(added["cert"]).is_file())
                self.assertNotIn("pw", out.getvalue())

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(cfg_path), "certs", "list"])
                self.assertEqual(code, 0)
                names = [row["name"] for row in json.loads(out.getvalue())["certs"]]
                self.assertEqual(names, ["client-a"])

                parser = build_parser()
                args = parser.parse_args(["run", "--cert-bundle", "client-a"])
                cfg = Config.from_dict({"workspace": tmp}, home=home)
                updated = _apply_overrides(cfg, args)
                self.assertEqual(Path(updated.client_cert).resolve(), Path(added["cert"]).resolve())
                self.assertEqual(Path(updated.client_key).resolve(), Path(added["key"]).resolve())
                self.assertEqual(Path(updated.client_ca).resolve(), Path(added["ca"]).resolve())

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(cfg_path), "certs", "remove", "client-a"])
                self.assertEqual(code, 0)
                self.assertTrue(json.loads(out.getvalue())["existed"])


class CertWebUITests(unittest.TestCase):
    def test_ui_markers_and_cert_endpoints(self):
        from redloop.ui_assets import UI_HTML

        for marker in (
            "Certificate PEM Provisioning",
            "certProvisionBtn",
            "certUploadCert",
            "certUploadKey",
            "certUploadCa",
            "certUploadPassword",
            "/api/certs/provision",
            "REDLOOP_CLIENT_CERT",
            "client_ca",
        ):
            self.assertIn(marker, UI_HTML)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            config = Config.from_dict({"workspace": tmp, "model": "test-model"}, home=home)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(home, config))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/certs/provision",
                    data=json.dumps(
                        {
                            "name": "ui-cert",
                            "cert_pem": CERT_PEM,
                            "key_pem": KEY_PEM,
                            "ca_pem": CA_PEM,
                            "key_password": "ui-secret",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(request, timeout=10) as response:
                    data = json.loads(response.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                bundle = data["bundle"]
                self.assertEqual(bundle["name"], "ui-cert")
                self.assertTrue(Path(bundle["cert"]).is_file())
                self.assertNotIn("ui-secret", json.dumps(data))
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/certs", timeout=10) as response:
                    listed = json.loads(response.read().decode("utf-8"))
                self.assertEqual([row["name"] for row in listed["bundles"]], ["ui-cert"])
                self.assertNotIn("ui-secret", json.dumps(listed))
                remove = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/certs/delete",
                    data=json.dumps({"name": "ui-cert"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(remove, timeout=10) as response:
                    removed = json.loads(response.read().decode("utf-8"))
                self.assertTrue(removed["existed"])
                self.assertEqual(removed["bundles"], [])
            finally:
                server.shutdown()
                server.server_close()

    def test_webui_build_config_includes_client_ca(self):
        from redloop.webui import _build_config

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp}, home=home)
            raw = _build_config(
                {
                    "client_cert": "/tmp/cert.pem",
                    "client_key": "/tmp/key.pem",
                    "client_ca": "/tmp/ca.pem",
                    "client_key_password": "secret",
                },
                base,
                home / "run",
            )
            cfg = Config.from_dict(raw, home=home)
            self.assertEqual(cfg.client_cert, "/tmp/cert.pem")
            self.assertEqual(cfg.client_key, "/tmp/key.pem")
            self.assertEqual(cfg.client_ca, "/tmp/ca.pem")
            self.assertEqual(cfg.client_key_password, "secret")


if __name__ == "__main__":
    unittest.main()
