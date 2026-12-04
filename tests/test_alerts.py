"""Unit tests for maintenance alert and summary helpers."""

from datetime import date, timedelta
import unittest

from services.alerts import get_inventory_summary, get_maintenance_alerts


class AlertsAndSummaryTests(unittest.TestCase):
    def test_alerts_and_summary_counts(self):
        today = date(2026, 11, 26)
        equipment = [
            {
                "id": "1",
                "name": "Ventilator",
                "department": "ICU",
                "status": "Available",
                "maintenance_date": (today - timedelta(days=3)).isoformat(),
            },
            {
                "id": "2",
                "name": "ECG Monitor",
                "department": "Cardiology",
                "status": "Maintenance",
                "maintenance_date": today.isoformat(),
            },
            {
                "id": "3",
                "name": "X-Ray",
                "department": "Radiology",
                "status": "Missing",
                "maintenance_date": (today + timedelta(days=7)).isoformat(),
            },
            {
                "id": "4",
                "name": "Wheelchair",
                "department": "General Medicine",
                "status": "Available",
                "maintenance_date": (today + timedelta(days=8)).isoformat(),
            },
            {
                "id": "5",
                "name": "Bed",
                "department": "General Medicine",
                "status": "Available",
                "maintenance_date": "invalid-date",
            },
        ]

        alerts = get_maintenance_alerts(equipment, today=today)
        self.assertEqual([a["type"] for a in alerts], ["overdue", "today", "soon"])
        self.assertEqual(alerts[0]["days"], 3)
        self.assertEqual(alerts[2]["days"], 7)

        summary = get_inventory_summary(equipment, alerts)
        self.assertEqual(summary["total_equipment"], 5)
        self.assertEqual(summary["available_count"], 3)
        self.assertEqual(summary["maintenance_count"], 1)
        self.assertEqual(summary["missing_count"], 1)
        self.assertEqual(summary["overdue_count"], 1)
        self.assertEqual(summary["today_count"], 1)
        self.assertEqual(summary["soon_count"], 1)
        self.assertEqual(summary["total_alerts"], 3)


if __name__ == "__main__":
    unittest.main()
