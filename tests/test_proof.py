import json
import tempfile
import unittest
from pathlib import Path

from PIL import Image

from redloop.config import Config
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext
from redloop.tools.proof import build_proof_tools


class ProofFrameTests(unittest.TestCase):
    def test_annotated_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "proof-test",
                    "targets": [{"kind": "domain", "value": "example.com"}],
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            session = Session.create(
                home=home,
                task="proof",
                role="validator",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            image = Path(tmp) / "shot.png"
            Image.new("RGB", (800, 500), "#ffffff").save(image)
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=config,
                registry=None,
                policy=None,
                provider=None,
                role="validator",
                depth=0,
                engagement_dir=session.engagement_dir,
            )
            spec = build_proof_tools()[0]
            result = spec.handler(
                ctx,
                {
                    "image_path": str(image),
                    "title": "Cross-tenant invoice",
                    "target": "example.com",
                    "finding_id": "find_1",
                    "annotations": [{"x": 100, "y": 100, "w": 200, "h": 80, "label": "invoice from tenant B"}],
                },
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(Path(payload["png"]).exists())
            self.assertTrue(Path(payload["html"]).exists())
            self.assertTrue(payload["evidence_id"].startswith("ev_"))


if __name__ == "__main__":
    unittest.main()
