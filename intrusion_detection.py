import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone


# ==========================================
# DATABASE CONFIGURATION
# ==========================================

PROJECT_DIR = Path(__file__).resolve().parent
DATABASE = PROJECT_DIR / "users.db"


# ==========================================
# LOAD USER ACTIVITY LOGS
# ==========================================

def load_activity_logs():

    conn = sqlite3.connect(DATABASE)

    try:
        rows = conn.execute("""
            SELECT user_id, action, status, timestamp
            FROM activity_logs
            ORDER BY timestamp
        """).fetchall()

        return rows

    finally:
        conn.close()


# ==========================================
# INTRUSION DETECTION
# ==========================================

def detect_intrusions():

    logs = load_activity_logs()

    alerts = []
    failed_events = []

    # Collect failed activities
    for user_id, action, status, timestamp in logs:

        if status != "failed":
            continue

        try:
            event_time = datetime.fromisoformat(timestamp)

            if event_time.tzinfo is None:
                event_time = event_time.replace(
                    tzinfo=timezone.utc
                )

            failed_events.append({
                "user_id": user_id,
                "action": action,
                "timestamp": event_time
            })

        except (ValueError, TypeError):
            continue

    # Intrusion detection rules
    rules = {
        "login": {
            "limit": 5,
            "minutes": 10,
            "message": "Multiple failed login attempts detected",
            "severity": "High"
        },

        "download": {
            "limit": 3,
            "minutes": 10,
            "message": "Multiple failed download attempts detected",
            "severity": "Medium"
        }
    }

    # Analyze each user separately
    for user_id in set(
        event["user_id"] for event in failed_events
    ):

        user_events = [
            event for event in failed_events
            if event["user_id"] == user_id
        ]

        for action, rule in rules.items():

            action_events = sorted([
                event["timestamp"]
                for event in user_events
                if event["action"] == action
            ])

            for index, event_time in enumerate(action_events):

                window_start = (
                    event_time - timedelta(
                        minutes=rule["minutes"]
                    )
                )

                matching_events = [
                    t for t in action_events
                    if window_start <= t <= event_time
                ]

                if len(matching_events) >= rule["limit"]:

                    alerts.append({
                        "user_id": user_id,
                        "action": action,
                        "message": rule["message"],
                        "severity": rule["severity"],
                        "attempts": len(matching_events),

                        "timestamp": event_time.astimezone(
                            timezone(
                                timedelta(hours=5, minutes=30)
                            )
                        ).strftime("%d-%m-%Y %I:%M:%S %p")
                    })

                    # One alert per user and action
                    break

    return alerts


# ==========================================
# SAVE SECURITY ALERTS
# ==========================================

def save_security_alerts(alerts):

    conn = sqlite3.connect(DATABASE)

    try:

        # Create security alerts table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'Medium',
                attempts INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                UNIQUE(user_id, action, timestamp)
            )
        """)

        # Check existing table columns
        columns = [
            row[1] for row in conn.execute(
                "PRAGMA table_info(security_alerts)"
            ).fetchall()
        ]

        # Add severity column if missing
        if "severity" not in columns:

            conn.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN severity TEXT NOT NULL DEFAULT 'Medium'
            """)

        # Save alerts without duplicates
        for alert in alerts:

            conn.execute("""
                INSERT OR IGNORE INTO security_alerts
                (
                    user_id,
                    action,
                    message,
                    severity,
                    attempts,
                    timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                alert["user_id"],
                alert["action"],
                alert["message"],
                alert["severity"],
                alert["attempts"],
                alert["timestamp"]
            ))

        conn.commit()

    finally:
        conn.close()


# ==========================================
# LOAD SAVED SECURITY ALERTS
# ==========================================

def load_security_alerts(user_id):

    conn = sqlite3.connect(DATABASE)

    conn.row_factory = sqlite3.Row

    try:

        rows = conn.execute("""
            SELECT
                id,
                user_id,
                action,
                message,
                severity,
                attempts,
                timestamp
            FROM security_alerts
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


# ==========================================
# TEST INTRUSION DETECTION
# ==========================================

if __name__ == "__main__":

    alerts = detect_intrusions()

    print("\nINTRUSION DETECTION RESULTS\n")

    if not alerts:

        print("No suspicious activity detected.")

    else:

        save_security_alerts(alerts)

        for alert in alerts:

            print("--------------------------------")

            print("User ID:", alert["user_id"])
            print("Action:", alert["action"])
            print("Alert:", alert["message"])
            print("Severity:", alert["severity"])
            print("Attempts:", alert["attempts"])
            print("Time (IST):", alert["timestamp"])

        print("\nSecurity alerts saved successfully.")