import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from rgb_name_resolver import ResolverError, resolve, version  # noqa: E402


class BindingTests(unittest.TestCase):
    def test_raw_uri(self) -> None:
        result = resolve("bitcoin:?lno=lno1x")
        self.assertEqual(result["source"]["kind"], "bip321_uri")
        self.assertIsNotNone(result["uri"])

    def test_error(self) -> None:
        with self.assertRaises(ResolverError) as raised:
            resolve("")
        self.assertEqual(raised.exception.code, "invalid_input")

    def test_version(self) -> None:
        self.assertEqual(version(), "0.1.0")


if __name__ == "__main__":
    unittest.main()
