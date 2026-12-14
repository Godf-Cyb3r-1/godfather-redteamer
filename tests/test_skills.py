import tempfile
import unittest
from pathlib import Path

from redloop.skills import SkillRegistry, build_skill_tools, parse_skill


def write_skill(root: Path, name: str, description: str = "desc") -> Path:
    path = root / name / "SKILL.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"---\nname: {name}\ndescription: {description}\ntags: test, demo\n---\n\n# {name}\n\nBody for {name}.\n",
        encoding="utf-8",
    )
    return path


class SkillTests(unittest.TestCase):
    def test_parse(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_skill(Path(tmp), "alpha", "Alpha description")
            skill = parse_skill(path)
            self.assertIsNotNone(skill)
            self.assertEqual(skill.name, "alpha")
            self.assertEqual(skill.description, "Alpha description")
            self.assertIn("Body for alpha", skill.body)
            self.assertEqual(skill.tags, ("test", "demo"))

    def test_registry_and_precedence(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            root1 = Path(one)
            root2 = Path(two)
            write_skill(root1, "same", "first")
            write_skill(root2, "same", "second")
            write_skill(root2, "other", "other desc")
            registry = SkillRegistry([root1, root2])
            self.assertEqual(registry.get("same").description, "first")
            self.assertIn("other", registry.names())
            self.assertIn("same:", registry.index_text())

    def test_find_and_load_resolves_catalog_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_skill(Path(tmp), "recon-coverage", "Recon coverage")
            write_skill(Path(tmp), "authz-matrix", "Authz matrix")
            write_skill(Path(tmp), "evidence-discipline", "Evidence")
            registry = SkillRegistry([Path(tmp)])
            self.assertEqual(registry.find("recon-for-sec").name, "recon-coverage")
            self.assertEqual(registry.find("authz").name, "authz-matrix")
            specs = {spec.name: spec for spec in build_skill_tools(registry)}
            loaded = specs["skill"].handler(None, {"name": "recon-for-sec"})
            self.assertFalse(loaded.is_error)
            self.assertIn("Skill loaded: recon-coverage", loaded.content)
            self.assertIn("closest installed skill", loaded.content)

    def test_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_skill(Path(tmp), "alpha", "Alpha description")
            registry = SkillRegistry([Path(tmp)])
            specs = {spec.name: spec for spec in build_skill_tools(registry)}
            listed = specs["list_skills"].handler(None, {})
            self.assertFalse(listed.is_error)
            self.assertIn("alpha", listed.content)
            loaded = specs["skill"].handler(None, {"name": "alpha"})
            self.assertFalse(loaded.is_error)
            self.assertIn("Body for alpha", loaded.content)
            missing = specs["skill"].handler(None, {"name": "nope"})
            self.assertTrue(missing.is_error)


if __name__ == "__main__":
    unittest.main()
