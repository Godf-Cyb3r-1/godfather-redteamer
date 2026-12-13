import unittest
from argparse import Namespace

from redloop.cli import _apply_overrides, _approver
from redloop.config import Config
from redloop.policy import AutoApprover, InteractiveApprover


class ModeTests(unittest.TestCase):
    def args(self, **kwargs):
        base = {
            "model": None,
            "base_url": None,
            "provider": None,
            "max_turns": None,
            "read_only": False,
            "allow_active": False,
            "allow_mcp": False,
            "mcp_config": None,
            "shell_mode": None,
            "skills_dir": None,
            "mode": None,
            "autonomous": False,
            "yes": False,
            "non_interactive": False,
        }
        base.update(kwargs)
        return Namespace(**base)

    def test_lab_mode(self):
        cfg = _apply_overrides(Config.from_dict({}), self.args(mode="lab"))
        self.assertEqual(cfg.shell_mode, "allow")
        self.assertTrue(cfg.allow_active)
        self.assertTrue(cfg.allow_mcp)
        self.assertEqual(cfg.http_approval, "never")
        self.assertEqual(cfg.autonomy, "llm")
        self.assertIsInstance(_approver(self.args(mode="lab")), AutoApprover)

    def test_auto_mode(self):
        cfg = _apply_overrides(Config.from_dict({}), self.args(mode="auto"))
        self.assertEqual(cfg.shell_mode, "allow")
        self.assertTrue(cfg.allow_active)
        self.assertEqual(cfg.autonomy, "planner")
        self.assertIsInstance(_approver(self.args(mode="auto")), AutoApprover)

    def test_autonomous_alias(self):
        cfg = _apply_overrides(Config.from_dict({}), self.args(autonomous=True))
        self.assertEqual(cfg.shell_mode, "allow")
        self.assertTrue(cfg.allow_active)
        self.assertEqual(cfg.autonomy, "planner")
        self.assertIsInstance(_approver(self.args(autonomous=True)), AutoApprover)

    def test_recon_mode(self):
        cfg = _apply_overrides(Config.from_dict({}), self.args(mode="recon"))
        self.assertEqual(cfg.shell_mode, "deny")
        self.assertFalse(cfg.allow_active)
        self.assertIsInstance(_approver(self.args(mode="recon")), InteractiveApprover)


if __name__ == "__main__":
    unittest.main()
