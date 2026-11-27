import unittest
from datetime import datetime, timedelta, timezone

from rastroforge.detector import detect_failed_logins
from rastroforge.models import AuthEvent

BASE = datetime(2026, 11, 27, 14, tzinfo=timezone.utc)


def event(number, seconds, user="ana", ip="192.0.2.10", action="login_failed"):
    return AuthEvent(f"EVT-{number}", BASE + timedelta(seconds=seconds), user, ip, action)


class DetectorTests(unittest.TestCase):
    def test_five_failures_generate_one_alert(self):
        alerts = detect_failed_logins([event(i, i * 30) for i in range(5)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].mitre_attack_technique, "T1110")
        self.assertEqual(len(alerts[0].event_ids), 5)

    def test_below_threshold_does_not_alert(self):
        self.assertEqual(detect_failed_logins([event(i, i * 30) for i in range(4)]), [])

    def test_failures_outside_window_do_not_accumulate(self):
        self.assertEqual(detect_failed_logins([event(i, i * 301) for i in range(5)]), [])

    def test_exact_window_boundary_is_inclusive(self):
        self.assertEqual(len(detect_failed_logins([event(i, i * 75) for i in range(5)])), 1)

    def test_duplicate_event_is_only_counted_once(self):
        items = [event(i, i * 30) for i in range(4)]
        self.assertEqual(detect_failed_logins(items + [items[0]]), [])

    def test_conflicting_event_ids_raise_an_error(self):
        with self.assertRaisesRegex(ValueError, "Conflicting events"):
            detect_failed_logins([event(1, 0), event(1, 30)])

    def test_successes_are_not_counted(self):
        items = [event(i, i * 30) for i in range(4)] + [event(10, 150, action="login_success")]
        self.assertEqual(detect_failed_logins(items), [])

    def test_different_ips_are_separate_groups(self):
        items = [event(i, i * 20, ip="192.0.2.10" if i % 2 == 0 else "192.0.2.11") for i in range(8)]
        self.assertEqual(detect_failed_logins(items), [])

    def test_out_of_order_input_is_sorted(self):
        items = [event(i, i * 30) for i in range(5)]
        self.assertEqual(len(detect_failed_logins(items[::-1])), 1)

    def test_long_continuous_burst_generates_one_alert(self):
        items = [event(i, i * 30) for i in range(10)]
        self.assertEqual(len(detect_failed_logins(items)), 1)

    def test_two_separate_bursts_generate_two_alerts(self):
        items = [event(i, i * 30) for i in range(5)]
        items += [event(i + 10, 1000 + i * 30) for i in range(5)]
        self.assertEqual(len(detect_failed_logins(items)), 2)

    def test_invalid_configuration_raises(self):
        with self.assertRaises(ValueError):
            detect_failed_logins([], threshold=1)
        with self.assertRaises(ValueError):
            detect_failed_logins([], window_seconds=0)


if __name__ == "__main__":
    unittest.main()
