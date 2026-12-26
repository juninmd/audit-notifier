import subprocess
import sys
import unittest
from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent / "scripts" / "demo.py"


class DemoTests(unittest.TestCase):
    """The README screenshots are this script's output, so it has to keep working."""

    def run_demo(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(DEMO), *args], capture_output=True, text=True, timeout=30)

    def test_shows_every_scene_without_a_cluster_or_a_bot(self) -> None:
        result = self.run_demo()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Operacao: Shell direto no container", result.stdout)
        self.assertIn("4 eventos agrupados", result.stdout)
        self.assertIn('"notified": 0', result.stdout)

    def test_unknown_scene_lists_the_valid_ones(self) -> None:
        result = self.run_demo("nope")
        self.assertEqual(result.returncode, 2)
        self.assertIn("single, batch, dedupe", result.stderr)


if __name__ == "__main__":
    unittest.main()
