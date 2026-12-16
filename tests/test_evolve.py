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
from unittest.mock import patch

from redloop.cli import build_parser, main
from redloop.config import Config
from redloop.evolve import (
    EVOLVE_ROLE,
    FEATURE_NAME,
    SELF_EVOLVE_SKILL,
    EvolveRecorder,
    SelfEvolveAgent,
    collect_diagnostics,
    create_snapshot,
    list_snapshots,
    load_self_evolve_skill,
    rollback_snapshot,
    run_evolve,
    snapshot_diff,
)
from redloop.llm import MockProvider
from redloop.models import (
    add_profile,
    load_registry,
    map_profile,
    registry_view,
    remove_profile,
    resolve_evolve_config,
    test_profile,
)
from redloop.session import Session
from redloop.tools.evolve import build_evolve_tools
from redloop.webui import EvolveManager, make_handler


class ModelRegistryTests(unittest.TestCase):
    def test_add_map_resolve_and_no_secret_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict(
                {
                    "model": "base-model",
                    "base_url": "https://base.example/v1",
                    "api_key_env": "BASE_KEY",
                    "api_key_file": "/tmp/base.key",
                },
                home=home,
            )
            view = registry_view(home, base)
            self.assertEqual(view["evolve_profile"], "configured")
            self.assertEqual(view["configured"]["model"], "base-model")

            added = add_profile(
                home,
                "alt",
                {
                    "model": "alt-model",
                    "base_url": "https://alt.example/v1/",
                    "api_key_env": "ALT_KEY",
                },
                raw_api_key="super-secret-value",
            )
            self.assertTrue(Path(added["api_key_file"]).is_file())
            self.assertEqual(Path(added["api_key_file"]).read_text(), "super-secret-value")
            self.assertNotIn("super-secret-value", (home / "models.json").read_text())
            map_profile(home, "evolve", "alt")

            cfg, meta = resolve_evolve_config(base, home=home)
            self.assertEqual(meta["profile"], "alt")
            self.assertEqual(cfg.model, "alt-model")
            self.assertEqual(cfg.base_url, "https://alt.example/v1")
            # New profile must not inherit the base provider's key file.
            self.assertEqual(cfg.api_key_file, added["api_key_file"])
            self.assertEqual(cfg.api_key_env, "ALT_KEY")

            configured_cfg, configured_meta = resolve_evolve_config(
                base, home=home, profile="configured"
            )
            self.assertEqual(configured_meta["profile"], "configured")
            self.assertEqual(configured_cfg.model, "base-model")
            self.assertEqual(configured_cfg.api_key_file, "/tmp/base.key")

            override_cfg, override_meta = resolve_evolve_config(
                base,
                home=home,
                profile="alt",
                overrides={"model": "override-model", "base_url": "https://override/v1"},
            )
            self.assertEqual(override_cfg.model, "override-model")
            self.assertEqual(override_cfg.base_url, "https://override/v1")
            self.assertEqual(override_meta["profile"], "alt")

            self.assertNotIn("super-secret-value", json.dumps(registry_view(home, base)))
            map_profile(home, "evolve", "configured")
            self.assertEqual(load_registry(home)["mappings"].get("evolve"), None)
            self.assertTrue(remove_profile(home, "alt"))
            self.assertNotIn("alt", load_registry(home)["profiles"])

            # Profiles can also be declared in config.raw without models.json.
            declared = Config.from_dict(
                {
                    "model": "base-model",
                    "base_url": "https://base.example/v1",
                    "model_profiles": {
                        "declared": {
                            "model": "declared-model",
                            "base_url": "https://declared.example/v1",
                            "api_key_env": "DECLARED_KEY",
                        }
                    },
                    "evolve_model": "declared",
                },
                home=home,
            )
            declared_cfg, declared_meta = resolve_evolve_config(declared, home=home)
            self.assertEqual(declared_cfg.model, "declared-model")
            self.assertEqual(declared_meta["profile"], "declared")


class EvolveToolTests(unittest.TestCase):
    def test_file_tools_and_shell_are_unrestricted(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "harness"
            root.mkdir()
            (root / "a.txt").write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
            outside = base / "outside.txt"
            outside.write_text("outside-before\n", encoding="utf-8")
            recorder = EvolveRecorder(root)
            tools = {spec.name: spec for spec in build_evolve_tools(root, recorder)}

            read = tools["evolve_read_file"].handler(None, {"path": "a.txt", "start_line": 2, "end_line": 3})
            self.assertFalse(read.is_error)
            payload = json.loads(read.content)
            self.assertEqual(payload["content"], "beta\ngamma\n")
            self.assertEqual(payload["start_line"], 2)

            patch_result = tools["evolve_patch_file"].handler(
                None, {"path": "a.txt", "old_string": "beta", "new_string": "BETA"}
            )
            self.assertFalse(patch_result.is_error)
            self.assertEqual((root / "a.txt").read_text(), "alpha\nBETA\ngamma\n")

            dup = tools["evolve_patch_file"].handler(
                None, {"path": "a.txt", "old_string": "a", "new_string": "A"}
            )
            self.assertTrue(dup.is_error)
            self.assertIn("occurs", dup.content)

            write = tools["evolve_write_file"].handler(
                None, {"path": "sub/new.py", "content": "print('hi')\n"}
            )
            self.assertFalse(write.is_error)
            self.assertTrue((root / "sub/new.py").is_file())

            search = tools["evolve_search"].handler(None, {"pattern": "print", "path": "sub"})
            self.assertFalse(search.is_error)
            payload_search = json.loads(search.content)
            matches = payload_search["matches"]
            self.assertTrue(any(item["path"].endswith("new.py") for item in matches))
            self.assertEqual(payload_search["mode"], "literal")
            # grep-style alternation retries as regex automatically.
            fallback = tools["evolve_search"].handler(None, {"pattern": "alpha|BETA", "path": "a.txt"})
            self.assertFalse(fallback.is_error)
            fb = json.loads(fallback.content)
            self.assertEqual(fb["mode"], "regex-fallback")
            self.assertGreaterEqual(fb["count"], 2)

            listed = tools["evolve_list_files"].handler(None, {"path": ".", "pattern": "*.py"})
            self.assertIn("sub/new.py", json.loads(listed.content)["files"][0]["path"])

            out_read = tools["evolve_read_file"].handler(None, {"path": str(outside)})
            self.assertFalse(out_read.is_error)
            self.assertIn("outside-before", json.loads(out_read.content)["content"])

            outside_write = tools["evolve_write_file"].handler(
                None, {"path": str(outside), "content": "outside-after\n"}
            )
            self.assertFalse(outside_write.is_error)
            self.assertTrue(json.loads(outside_write.content)["backup"])
            self.assertEqual(outside.read_text(), "outside-after\n")

            shell = tools["evolve_run_command"].handler(
                None, {"command": "printf shell-ok", "workdir": "."}
            )
            self.assertFalse(shell.is_error)
            self.assertEqual(json.loads(shell.content)["stdout"], "shell-ok")

            deleted = tools["evolve_delete_path"].handler(None, {"path": "sub/new.py"})
            self.assertFalse(deleted.is_error)
            self.assertFalse((root / "sub/new.py").exists())


class SnapshotTests(unittest.TestCase):
    def test_snapshot_diff_and_rollback_restores_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            (root / "sub").mkdir(parents=True)
            (root / "a.txt").write_text("one\n")
            (root / "sub/b.txt").write_text("two\n")
            meta = create_snapshot(home, root, metadata={"prompt": "test"}, snapshot_id="snap-1")
            self.assertEqual(meta["files"], 2)

            (root / "a.txt").write_text("changed\n")
            (root / "sub/b.txt").unlink()
            (root / "new.txt").write_text("new\n")
            changed = snapshot_diff(root, snap_dir := Path(tmp) / "home" / "evolve" / "snapshots" / "snap-1")
            self.assertTrue(any(item.startswith("a.txt") for item in changed))
            self.assertTrue(any(item.startswith("sub/b.txt") for item in changed))
            self.assertTrue(any(item.startswith("new.txt") for item in changed))

            result = rollback_snapshot(home, "snap-1")
            self.assertTrue(result["ok"])
            self.assertEqual((root / "a.txt").read_text(), "one\n")
            self.assertEqual((root / "sub/b.txt").read_text(), "two\n")
            self.assertFalse((root / "new.txt").exists())
            self.assertEqual(list_snapshots(home)[0]["status"], "rolled_back")

    def test_external_edit_backup_is_restored(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            root.mkdir()
            (root / "keep.txt").write_text("keep\n")
            outside = Path(tmp) / "outside.txt"
            outside.write_text("before\n")
            meta = create_snapshot(home, root, snapshot_id="snap-ext")
            recorder = EvolveRecorder(
                root,
                snapshot_dir=Path(tmp) / "home" / "evolve" / "snapshots" / "snap-ext",
            )
            recorder.backup(outside)
            outside.write_text("after\n")
            rollback_snapshot(home, "snap-ext")
            self.assertEqual(outside.read_text(), "before\n")


class SelfEvolveSkillAndAgentTests(unittest.TestCase):
    def test_self_evolve_skill_file_is_clear_and_loaded(self):
        from redloop.skills import parse_skill

        skill_path = Path(__file__).resolve().parent.parent / "skills" / "self-evolve" / "SKILL.md"
        skill = parse_skill(skill_path)
        self.assertIsNotNone(skill)
        self.assertEqual(skill.name, SELF_EVOLVE_SKILL)
        for marker in (
            "redloop/evolve.py",
            "redloop/tools/evolve.py",
            "redloop/webui.py",
            "redloop/ui_assets.py",
            "mcp.local.json",
            "python3 -m unittest discover -s tests",
            "SelfEvolveAgent",
            "NARRATE BEFORE ACTING",
            "skills/self-evolve/SKILL.md",
        ):
            self.assertIn(marker, skill.body)
        registry, loaded = load_self_evolve_skill(Path(tempfile.gettempdir()))
        self.assertEqual(loaded.name, SELF_EVOLVE_SKILL)
        self.assertIn(SELF_EVOLVE_SKILL, registry.names())

    def test_separate_evolver_agent_registry_and_preloaded_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            (root / "redloop").mkdir(parents=True)
            cfg = Config.from_dict(
                {
                    "provider": "mock",
                    "model": "mock",
                    "base_url": "http://localhost/v1",
                    "workspace": str(root),
                },
                home=home,
            )
            diagnostics = collect_diagnostics(root)
            recorder = EvolveRecorder(root)
            provider = MockProvider(
                [
                    {
                        "content": "done",
                        "tool_calls": [
                            {"id": "f1", "name": "finish", "arguments": {"summary": "ok"}}
                        ],
                    }
                ]
            )
            agent = SelfEvolveAgent(
                cfg,
                root=root,
                home=home,
                run_id="run-test",
                mode="upgrade",
                diagnostics=diagnostics,
                snapshot_id="run-test",
                recorder=recorder,
                provider=provider,
                model_profile="configured",
                task="[Self-Evolve] inspect",
            )
            self.assertEqual(agent.session.meta.get("role"), EVOLVE_ROLE)
            self.assertEqual(agent.session.meta.get("kind"), "self-evolve")
            self.assertEqual(agent.session.meta.get("evolve_skill"), SELF_EVOLVE_SKILL)
            self.assertIn("HARNESS SETUP SKILL (preloaded: self-evolve)", agent.system_prompt)
            self.assertIn("redloop/evolve.py", agent.system_prompt)
            self.assertIn("do not need to read every file", agent.system_prompt)
            names = set(agent.registry.names())
            for name in (
                "evolve_list_files",
                "evolve_search",
                "evolve_read_file",
                "evolve_write_file",
                "evolve_patch_file",
                "evolve_delete_path",
                "evolve_run_command",
                "evolve_diagnostics",
                "skill",
                "list_skills",
                "finish",
            ):
                self.assertIn(name, names)
            for name in ("record_finding", "mcp_call", "shell", "sandboxed_shell"):
                self.assertNotIn(name, names, f"evolver must stay separate from engagement tool {name}")
            self.assertEqual(agent.run("noop", max_turns=2), "ok")


class EvolveRunTests(unittest.TestCase):
    def _config(self, home: Path, root: Path) -> Config:
        cfg_path = home / "config.json"
        return Config.from_dict(
            {
                "provider": "mock",
                "model": "mock",
                "base_url": "http://localhost/v1",
                "workspace": str(root),
            },
            home=home,
        )

    def test_run_evolve_applies_change_with_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            (root / "redloop").mkdir(parents=True)
            (root / "redloop" / "existing.py").write_text("value = 1\n")
            cfg = self._config(home, root)
            provider = MockProvider(
                [
                    {
                        "content": "creating the new component",
                        "tool_calls": [
                            {
                                "id": "call_write",
                                "name": "evolve_write_file",
                                "arguments": {
                                    "path": "redloop/new_feature.txt",
                                    "content": "feature enabled\n",
                                },
                            }
                        ],
                    },
                    {
                        "content": "done",
                        "tool_calls": [
                            {"id": "call_finish", "name": "finish", "arguments": {"summary": "Added new feature and verified files."}}
                        ],
                    },
                ]
            )
            result = run_evolve(
                cfg,
                "Add the new feature file",
                root=root,
                verify=False,
                provider=provider,
                snapshot=True,
                home=home,
            )
            self.assertEqual(result.status, "completed")
            self.assertIn("Added new feature", result.summary)
            self.assertEqual((root / "redloop" / "new_feature.txt").read_text(), "feature enabled\n")
            self.assertTrue(any("redloop/new_feature.txt" in item for item in result.files_changed))
            self.assertTrue(result.snapshot_id)
            snapshots = list_snapshots(home)
            self.assertEqual(snapshots[0]["id"], result.snapshot_id)
            self.assertEqual(snapshots[0]["status"], "completed")
            session = Session.load(home, result.session_id)
            self.assertEqual(session.meta.get("role"), "evolver")
            self.assertEqual(session.meta.get("kind"), "self-evolve")
            self.assertEqual(session.meta.get("evolve_skill"), "self-evolve")
            self.assertEqual(result.skill, "self-evolve")
            self.assertIn("NARRATE BEFORE ACTING (mandatory)", session.meta.get("system_prompt") or "")
            self.assertIn("HARNESS SETUP SKILL (preloaded: self-evolve)", session.meta.get("system_prompt") or "")

            # Rollback restores the harness to the pre-run snapshot.
            rolled = rollback_snapshot(home, result.snapshot_id)
            self.assertTrue(rolled["ok"])
            self.assertFalse((root / "redloop" / "new_feature.txt").exists())

    def test_verification_failure_triggers_repair_round(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            (root / "redloop").mkdir(parents=True)
            cfg = self._config(home, root)
            provider = MockProvider(
                [
                    {
                        "content": "first pass",
                        "tool_calls": [
                            {"id": "f1", "name": "finish", "arguments": {"summary": "first pass done"}}
                        ],
                    },
                    {
                        "content": "repairing verification failure",
                        "tool_calls": [
                            {
                                "id": "w1",
                                "name": "evolve_write_file",
                                "arguments": {"path": "redloop/ready.txt", "content": "ready\n"},
                            }
                        ],
                    },
                    {
                        "content": "repaired",
                        "tool_calls": [
                            {"id": "f2", "name": "finish", "arguments": {"summary": "Repaired and verified."}}
                        ],
                    },
                ]
            )
            result = run_evolve(
                cfg,
                "Create the readiness marker",
                root=root,
                verify=True,
                verify_commands=["test -f redloop/ready.txt"],
                verify_rounds=1,
                provider=provider,
                snapshot=False,
                home=home,
            )
            self.assertEqual(result.status, "completed")
            self.assertTrue(result.verification.get("ok"))
            self.assertTrue((root / "redloop" / "ready.txt").is_file())

    def test_incomplete_when_finish_not_called(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            (root / "redloop").mkdir(parents=True)
            cfg = self._config(home, root)
            provider = MockProvider([{"content": "I only described a plan and never edited or called finish."}])
            result = run_evolve(
                cfg,
                "Make the change",
                root=root,
                verify=False,
                provider=provider,
                snapshot=False,
                home=home,
                max_turns=1,
            )
            self.assertEqual(result.status, "incomplete")
            self.assertIn("finish", result.summary.lower())

    def test_recover_mode_collects_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            root = Path(tmp) / "harness"
            (root / "redloop").mkdir(parents=True)
            cfg = self._config(home, root)
            provider = MockProvider(
                [
                    {
                        "content": "done",
                        "tool_calls": [
                            {"id": "f1", "name": "finish", "arguments": {"summary": "Recovery inspected diagnostics."}}
                        ],
                    }
                ]
            )
            result = run_evolve(
                cfg,
                "",
                mode="recover",
                root=root,
                verify=False,
                provider=provider,
                snapshot=False,
                home=home,
            )
            self.assertEqual(result.mode, "recover")
            self.assertEqual(result.status, "completed")
            self.assertIn("root", result.diagnostics)
            self.assertIn("compile", result.diagnostics)


class EvolveCLITests(unittest.TestCase):
    def test_parser_has_evolve_models_and_alias(self):
        parser = build_parser()
        args = parser.parse_args(["evolve", "--recover", "--no-verify", "--max-turns", "5"])
        self.assertEqual(args.func.__name__, "cmd_evolve")
        self.assertTrue(args.recover)
        self.assertFalse(args.verify)
        self.assertEqual(args.max_turns, 5)
        alias = parser.parse_args(["self-evolve", "upgrade the ui"])
        self.assertEqual(alias.func.__name__, "cmd_evolve")
        self.assertEqual(alias.prompt, ["upgrade the ui"])
        models = parser.parse_args(["models", "list"])
        self.assertEqual(models.func.__name__, "cmd_models")

    def test_models_cli_add_list_map_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "provider": "openai",
                        "model": "base-model",
                        "base_url": "https://base.example/v1",
                    }
                )
            )
            env = {"REDLOOP_HOME": str(home)}
            with patch.dict(os.environ, env, clear=False):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(
                        [
                            "--config",
                            str(cfg_path),
                            "models",
                            "add",
                            "alt",
                            "--model",
                            "alt-model",
                            "--base-url",
                            "https://alt.example/v1",
                            "--api-key",
                            "secret-key-value",
                            "--map",
                        ]
                    )
                self.assertEqual(code, 0)
                self.assertIn("alt", out.getvalue())
                self.assertNotIn("secret-key-value", (home / "models.json").read_text())

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(cfg_path), "models", "list"])
                self.assertEqual(code, 0)
                listed = json.loads(out.getvalue())
                self.assertEqual(listed["evolve_profile"], "alt")
                self.assertTrue(any(row["name"] == "alt" for row in listed["profiles"]))
                self.assertNotIn("secret-key-value", out.getvalue())

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(cfg_path), "models", "map", "configured"])
                self.assertEqual(code, 0)
                self.assertNotIn("alt", json.loads(out.getvalue())["mappings"])

                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(cfg_path), "models", "remove", "alt"])
                self.assertEqual(code, 0)
                self.assertTrue(json.loads(out.getvalue())["existed"])

    def test_evolve_cli_mock_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            root = Path(tmp) / "harness"
            (root / "redloop").mkdir(parents=True)
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "provider": "mock",
                        "model": "mock",
                        "base_url": "http://localhost/v1",
                        "workspace": str(root),
                    }
                )
            )
            script_path = Path(tmp) / "script.json"
            script_path.write_text(
                json.dumps(
                    [
                        {
                            "content": "creating file",
                            "tool_calls": [
                                {
                                    "id": "w1",
                                    "name": "evolve_write_file",
                                    "arguments": {
                                        "path": "redloop/cli_created.txt",
                                        "content": "cli ok\n",
                                    },
                                }
                            ],
                        },
                        {
                            "content": "done",
                            "tool_calls": [
                                {"id": "f1", "name": "finish", "arguments": {"summary": "CLI self-evolve created the file."}}
                            ],
                        },
                    ]
                )
            )
            env = {"REDLOOP_HOME": str(home)}
            out = io.StringIO()
            with patch.dict(os.environ, env, clear=False):
                with contextlib.redirect_stdout(out):
                    code = main(
                        [
                            "--config",
                            str(cfg_path),
                            "evolve",
                            "--prompt",
                            "Create the CLI marker",
                            "--provider",
                            "mock",
                            "--script",
                            str(script_path),
                            "--root",
                            str(root),
                            "--profile",
                            "configured",
                            "--no-verify",
                            "--no-snapshot",
                        ]
                    )
            self.assertEqual(code, 0, out.getvalue())
            self.assertTrue((root / "redloop" / "cli_created.txt").is_file())
            self.assertIn("self-evolve result", out.getvalue())

            # Snapshots/rollback CLI commands work even with no snapshots.
            out = io.StringIO()
            with patch.dict(os.environ, env, clear=False):
                with contextlib.redirect_stdout(out):
                    code = main(["--config", str(cfg_path), "evolve", "--snapshots"])
            self.assertEqual(code, 0)
            self.assertIn("snapshots", out.getvalue())


class EvolveWebUITests(unittest.TestCase):
    def test_ui_markers_and_manager_model_actions(self):
        from redloop.ui_assets import UI_HTML

        for marker in (
            "Self-Evolve",
            "evolveDialog",
            "evolveProfile",
            "mpSave",
            "evolveSnapshots",
            "Start Self-Evolve",
            "preloaded setup skill",
            "Separate <b>evolver</b> agent",
            "Rollback restores the <b>entire harness tree</b>",
            "legacy/empty snapshot",
            "do not contain newer features such as certificate provisioning",
        ):
            self.assertIn(marker, UI_HTML)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = Config.from_dict({"workspace": tmp, "model": "base", "base_url": "https://base/v1"}, home=home)
            manager = EvolveManager(home, base)
            status = manager.status()
            self.assertEqual(status["feature"], FEATURE_NAME)
            self.assertEqual(status["skill"], SELF_EVOLVE_SKILL)
            self.assertIn("snapshots", status)
            self.assertEqual(status["models"]["evolve_profile"], "configured")
            added = manager.models_action(
                {
                    "action": "add",
                    "name": "alt",
                    "model": "alt-model",
                    "base_url": "https://alt/v1",
                    "api_key": "ui-secret",
                    "map_evolve": True,
                }
            )
            self.assertTrue(added["ok"])
            self.assertEqual(added["registry"]["evolve_profile"], "alt")
            self.assertNotIn("ui-secret", json.dumps(added))
            mapped = manager.models_action({"action": "map", "name": "configured"})
            self.assertTrue(mapped["ok"])
            self.assertNotIn("alt", mapped["registry"]["mappings"])
            removed = manager.models_action({"action": "remove", "name": "alt"})
            self.assertTrue(removed["existed"])

    def test_evolve_and_models_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict({"workspace": tmp, "model": "test-model"}, home=home)
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(home, config))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/models", timeout=10) as response:
                    data = json.loads(response.read().decode("utf-8"))
                self.assertEqual(data["evolve_profile"], "configured")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/evolve", timeout=10) as response:
                    evolve = json.loads(response.read().decode("utf-8"))
                self.assertEqual(evolve["feature"], FEATURE_NAME)
                self.assertFalse(evolve["active"])
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/models",
                    data=json.dumps(
                        {
                            "action": "add",
                            "name": "endpoint-profile",
                            "model": "m",
                            "base_url": "https://example/v1",
                            "map_evolve": True,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(request, timeout=10) as response:
                    added = json.loads(response.read().decode("utf-8"))
                self.assertTrue(added["ok"])
                self.assertEqual(added["registry"]["evolve_profile"], "endpoint-profile")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
