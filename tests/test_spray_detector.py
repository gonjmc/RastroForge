
import unittest
from datetime import datetime, timedelta, timezone

from rastroforge.models import AuthEvent
from rastroforge.spray_detector import detect_password_spraying

BASE = datetime(2026, 11, 27, 15, 31, 24, tzinfo=timezone.utc)


def login(number, seconds, user):
    return AuthEvent(
        f"SPR-{number}",
        BASE + timedelta(seconds=seconds),
        user,
        "192.0.2.10",
        "login_failed",
    )


class SprayDetectorTests(unittest.TestCase):

    def test_five_different_users_generate_alert(self):
        users = ["ana", "pedro", "maria", "laura", "carlos"]
        seconds = [0, 5, 13, 21, 34]

        events = [
            login(i, seconds[i], users[i])
            for i in range(5)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "AUTH-002")

    def test_same_user_does_not_generate_alert(self):
        events = [login(i, i * 5, "ana") for i in range(5)]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
