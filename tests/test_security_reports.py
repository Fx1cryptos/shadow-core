import json
from pathlib import Path
import subprocess
import sys
import unittest


class ReportTests(unittest.TestCase):
    def cli(self, action, data=b""):
        return subprocess.run([sys.executable, "-m", "shadow_core.tools", action],
                              input=data, capture_output=True, timeout=5, check=False)

    def test_catalog(self):
        sources = json.loads(self.cli("list").stdout)
        self.assertEqual(len(sources), 15)
        self.assertFalse(any(row["execution"] for row in sources))

    def test_offline_summaries(self):
        for name in ("snort", "ossec"):
            data = (Path(__file__).parent / "fixtures" / (name + ".txt")).read_bytes()
            result = self.cli(name, data)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout), {"source": name, "counts": {
                "high": 1, "medium": int(name == "ossec"), "low": 0, "info": 0}})
            self.assertNotIn(b"synthetic-private", result.stderr)

    def test_reject_entire_invalid_batch_without_echo(self):
        for data in (b'{"rule":{"level":true}}', b'{"rule":{"level":5}}\nprivate',
                     b'private' * 160000):
            result = self.cli("ossec", data)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
            self.assertNotIn(b"private", result.stderr)
