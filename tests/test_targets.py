import unittest

from pqc_scanner.errors import TargetError
from pqc_scanner.targets import parse_target, read_target_list


class TargetTests(unittest.TestCase):
    def test_default_and_explicit_ports(self) -> None:
        self.assertEqual(parse_target("example.test", 443).port, 443)
        self.assertEqual(parse_target("example.test:8443", 443).port, 8443)
        self.assertEqual(parse_target("[2001:db8::1]:8443", 443).host, "2001:db8::1")
        self.assertEqual(parse_target("2001:db8::1", 443).port, 443)

    def test_invalid_target_rejected(self) -> None:
        with self.assertRaises(TargetError):
            parse_target("host:70000", 443)
        with self.assertRaises(TargetError):
            parse_target("[2001:db8::1", 443)

    def test_target_file_ignores_comments_and_blanks(self) -> None:
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            path = Path(directory) / "targets.txt"
            path.write_text("\n# comment\nexample.test\n  # indented\n[::1]:22\n", encoding="utf-8")
            self.assertEqual(read_target_list(path), ["example.test", "[::1]:22"])


if __name__ == "__main__":
    unittest.main()
