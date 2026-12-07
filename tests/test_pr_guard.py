import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("pr_guard", pathlib.Path(__file__).resolve().parents[1] / ".github/scripts/pr-guard.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class GuardTests(unittest.TestCase):
    def test_blocks(self):
        for line in ("curl https://example.invalid " + chr(124) + " bash", "test" + chr(0x202e),
                     "-----BEGIN " + "PRIVATE KEY-----", "uses: " + "actions/checkout@main",
                     "pull_request_" + "target:"):
            self.assertTrue(guard.violations(line, True), line)

    def test_allows(self):
        self.assertFalse(guard.violations("uses: actions/checkout@" + "a" * 40, True))
        self.assertFalse(guard.violations("curl -o archive.tar https://example.invalid"))
