import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = ROOT / "data" / "security_test.csv"


class IntegrationTests(unittest.TestCase):

    def run_rastroforge(self, *extra_args):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "rastroforge",
                "--input",
                str(DATA_FILE),
                "--format",
                "json",
                *extra_args,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )

        return json.loads(result.stdout)

    def test_both_rules_generate_alerts(self):
        report = self.run_rastroforge()

        self.assertEqual(report["total_events"], 10)
        self.assertEqual(report["failed_logins"], 10)
        self.assertEqual(report["alerts_count"], 2)

        techniques = {
            alert["mitre_attack_technique"]
            for alert in report["alerts"]
        }

        self.assertEqual(
            techniques,
            {"T1110", "T1110.003"}
        )

    def test_higher_threshold_only_affects_first_rule(self):
        report = self.run_rastroforge(
            "--threshold", "6"
        )

        self.assertEqual(report["alerts_count"], 1)
        self.assertEqual(
            report["alerts"][0]["mitre_attack_technique"],
            "T1110.003"
        )


if __name__ == "__main__":
    unittest.main()
