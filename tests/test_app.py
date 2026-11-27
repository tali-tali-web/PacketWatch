import os
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd

import app


class DatasetTests(unittest.TestCase):
    def test_load_data_checks_schema_and_deduplicates_without_ids(self):
        columns = ["id", "spkts", "dpkts", "dur", "sbytes", "dbytes", "proto", "label", "attack_cat"]
        row = dict(zip(columns, [1, 2, 1, 0.5, 120, 80, "tcp", 0, "Normal"]))
        with tempfile.TemporaryDirectory() as directory:
            data_dir = os.path.join(directory, "data")
            os.makedirs(data_dir)
            pd.DataFrame([row], columns=columns).to_csv(
                os.path.join(directory, "a-training.csv"), index=False, encoding="utf-8-sig"
            )
            duplicate = {**row, "id": 99}
            pd.DataFrame([duplicate], columns=list(reversed(columns))).to_csv(
                os.path.join(data_dir, "b-testing.csv"), index=False
            )
            pd.DataFrame([{**row, "unexpected": "unexpected"}], columns=[*columns, "unexpected"]).to_csv(
                os.path.join(directory, "z-mismatch.csv"), index=False
            )

            data, source, duplicates, issues = app.load_data(directory)

        self.assertEqual(len(data), 1)
        self.assertEqual(duplicates, 1)
        self.assertEqual(source, "UNSW-NB15 · 2 file(s)")
        self.assertTrue(any("columns do not match" in issue for issue in issues))
        self.assertIn("id", data.columns)

    def test_log_distribution_includes_zero_packet_flows(self):
        sample = pd.DataFrame({
            "total_packets": [0, 1, 2, 0, 1, 2],
            "group": ["Normal", "Normal", "Normal", "Malicious", "Malicious", "Malicious"],
        })
        with patch.object(app, "DATA", sample):
            distribution = app.packet_distribution(log_scale=True)

        self.assertEqual(len(distribution["edges"]), len(distribution["normal"]) + 1)
        self.assertAlmostEqual(sum(distribution["normal"]), 100, places=2)
        self.assertAlmostEqual(sum(distribution["malicious"]), 100, places=2)

    def test_dashboard_search_includes_total_packet_count(self):
        sample = pd.DataFrame({
            "spkts": [1, 4, 29, 2],
            "dpkts": [1, 3, 2, 2],
            "total_packets": [2, 7, 31, 4],
            "dur": [0.1, 0.2, 0.3, 0.4],
            "sbytes": [10, 20, 30, 40],
            "dbytes": [5, 15, 25, 35],
            "proto": ["tcp", "udp", "tcp", "udp"],
            "label": [0, 0, 1, 1],
            "group": ["Normal", "Normal", "Malicious", "Malicious"],
            "attack_cat": ["Normal", "Normal", "Generic", "Exploits"],
        })
        with patch.object(app, "DATA", sample):
            result = app.dashboard(search="31", page_size=5)

        self.assertEqual(result["table"]["total"], 1)
        self.assertEqual(result["table"]["records"][0]["total_packets"], 31)


if __name__ == "__main__":
    unittest.main()
