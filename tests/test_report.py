"""2.7: the weekly report."""

from datetime import datetime, timedelta
from unittest import mock

import app as app_module
import db
import main
import report
from tests.helpers import TempDatabaseTestCase

NOW = datetime(2026, 12, 10, 12, 0)


def hours(conn, mac, start, count, step=1):
    for i in range(count):
        h = (start + timedelta(hours=i * step)).isoformat(timespec="hours")
        conn.execute("INSERT OR IGNORE INTO presence (mac, hour) VALUES (?, ?)", (mac, h))


class WeeklyReportTests(TempDatabaseTestCase):
    def setUp(self):
        super().setUp()
        with db.get_connection() as conn:
            for mac, name in (("aa:00:00:00:00:01", "TV"), ("aa:00:00:00:00:02", ""), ("aa:00:00:00:00:03", "NAS")):
                conn.execute("INSERT INTO devices (mac, ip, vendor, first_seen, last_seen, name) VALUES (?, ?, ?, ?, ?, ?)",
                             (mac, "192.168.1." + mac[-1], "Maker", "2026-10-01T00:00:00", "2026-12-10T11:00:00", name))
            day = lambda d, h=0: NOW - timedelta(days=d) + timedelta(hours=h)  # noqa: E731
            # TV: 30 h the week before, 5 h this week (less); daytime only
            hours(conn, "aa:00:00:00:00:01", day(12).replace(hour=14), 30, 2)
            hours(conn, "aa:00:00:00:00:01", day(3).replace(hour=14), 5)
            # NAS: the same every day, but this week also at 03:00 for the first time
            for d in range(1, 28):
                hours(conn, "aa:00:00:00:00:03", day(d).replace(hour=10), 4)
            hours(conn, "aa:00:00:00:00:03", day(2).replace(hour=3), 1)
            db._log(conn, db.NEW_DEVICE, "aa:00:00:00:00:02", "192.168.1.2", ts=(NOW - timedelta(days=2)).isoformat())
            db._log(conn, db.NEW_DEVICE, "aa:00:00:00:00:09", "192.168.1.9", ts=(NOW - timedelta(days=9)).isoformat())
            db._log(conn, db.PORT_OPENED, "aa:00:00:00:00:03", "", "8080/http", ts=(NOW - timedelta(days=1)).isoformat())
            db._log(conn, db.PORT_OPENED, "aa:00:00:00:00:03", "", "23/telnet", ts=(NOW - timedelta(days=1)).isoformat())
            db._log(conn, db.PORT_CLOSED, "aa:00:00:00:00:01", "", "80/http", ts=(NOW - timedelta(days=4)).isoformat())

    def test_week(self):
        rep = report.week(NOW)
        self.assertEqual([d["ip"] for d in rep["new_devices"]], ["192.168.1.2"], "the one from 9 days ago is out")
        self.assertEqual([p["detail"] for p in rep["ports_opened"]], ["23/telnet", "8080/http"], "risky first")
        self.assertEqual(rep["risky_opened"], 1)
        self.assertEqual(rep["ports_closed"][0]["name"], "TV")
        habits = {h["name"]: h for h in rep["habits"]}
        self.assertEqual(set(habits), {"TV", "NAS"})
        self.assertEqual(habits["TV"]["reasons"], ["less"])
        self.assertEqual((habits["TV"]["hours"], habits["TV"]["hours_before"]), (5, 30))
        self.assertEqual(habits["NAS"]["reasons"], ["night"])
        self.assertEqual(habits["NAS"]["night_hours"], [3])
        out = report.text(rep)
        self.assertIn("! NAS  23/telnet", out)
        self.assertIn("TV: online 5 h this week, 30 h the week before", out)
        self.assertIn("online at night (03:00) for the first time in a month", out)

    def test_quiet_week(self):
        rep = report.week(NOW + timedelta(days=60))
        self.assertIn("A quiet week", report.text(rep))
        self.assertEqual(rep["habits"], [])

    def test_api_and_cli(self):
        client = app_module.create_app().test_client()
        res = client.get("/api/report/week")
        self.assertEqual(res.status_code, 200)
        self.assertIn("habits", res.get_json())
        with mock.patch("builtins.print") as printed:
            self.assertEqual(main.main(["--week"]), 0)
        self.assertTrue(printed.call_args[0][0].startswith("Lynceus weekly report"))
