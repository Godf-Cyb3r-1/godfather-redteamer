import os
import unittest

from redloop.toolchain import Toolchain
from redloop.exec.sandbox import detect, wrap_argv


class ToolchainTests(unittest.TestCase):
    def test_status_and_plan(self):
        chain = Toolchain()
        python_name = "python" if os.name == "nt" else "python3"
        status = chain.status([python_name, "definitely-not-a-tool"])
        self.assertTrue(status["tools"][python_name]["installed"])
        self.assertFalse(status["tools"]["definitely-not-a-tool"]["installed"])
        plan = chain.plan("nmap")
        self.assertTrue(plan["ok"])
        self.assertIsInstance(plan["commands"], list)

    def test_unknown_tool(self):
        result = Toolchain().ensure("not-in-catalog")
        self.assertFalse(result.get("ok"))
        self.assertIn("known", result)

    def test_sandbox_detection_shape(self):
        backends = detect()
        self.assertIsInstance(backends, list)
        if backends:
            argv, chosen = wrap_argv(["echo", "ok"], ".", backend=backends[0].backend)
            self.assertIsNotNone(chosen)
            self.assertGreater(len(argv), 2)


if __name__ == "__main__":
    unittest.main()
