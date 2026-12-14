import unittest

from redloop.tools.network import _parse_ports


class PortParsingTests(unittest.TestCase):
    def test_accepts_list_comma_and_json_array(self):
        self.assertEqual(_parse_ports([80, 443]), [80, 443])
        self.assertEqual(_parse_ports("80,443"), [80, 443])
        self.assertEqual(_parse_ports("[80, 443, 8080]"), [80, 443, 8080])
        self.assertEqual(_parse_ports("80-82"), [80, 81, 82])

    def test_rejects_objects(self):
        with self.assertRaises((ValueError, TypeError)):
            _parse_ports("[{}, {}]")


if __name__ == "__main__":
    unittest.main()
