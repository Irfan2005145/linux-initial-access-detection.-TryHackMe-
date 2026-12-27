import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import analyze_ssh

class SSHAnalyzerTests(unittest.TestCase):
    def test_sample_contains_failure_burst_and_follow_on_success(self):
        events = analyze_ssh.parse_events(ROOT / "data" / "auth.log")
        failures, bursts, successes = analyze_ssh.analyze(events, threshold=5, window_minutes=10)
        self.assertIn("198.51.100.77", failures)
        self.assertIn("198.51.100.77", bursts)
        self.assertTrue(any(e["user"] == "ubuntu" for e in successes))

    def test_successful_root_login_is_not_in_sample(self):
        events = analyze_ssh.parse_events(ROOT / "data" / "auth.log")
        roots = [e for e in events if e["kind"] == "accepted" and e["user"] == "root"]
        self.assertEqual(roots, [])

if __name__ == "__main__":
    unittest.main()
