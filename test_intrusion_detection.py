import sqlite3
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timedelta, timezone

import intrusion_detection

PROJECT_DIR = Path(__file__).resolve().parent
ORIGINAL_DB = PROJECT_DIR / "users.db"

# Create a temporary database copy
temp_file = tempfile.NamedTemporaryFile(
    suffix=".db",
    delete=False
)
TEST_DB = Path(temp_file.name)
temp_file.close()

try:
    source = None
    target = None
    conn = None
    # Copy the original database safely
    with sqlite3.connect(ORIGINAL_DB) as source:
        with sqlite3.connect(TEST_DB) as target:
            source.backup(target)

    # Make the detection module use the test database
    intrusion_detection.DATABASE = TEST_DB

    # Find an existing user ID
    with sqlite3.connect(TEST_DB) as conn:
        user = conn.execute(
            "SELECT id FROM users LIMIT 1"
        ).fetchone()

        if user is None:
            raise RuntimeError("No test user found.")

        user_id = user[0]

        # Generate sample failed activities
        now = datetime.now(timezone.utc)

        sample_events = []

        # Five failed logins
        for i in range(5):
            sample_events.append((
                user_id,
                "login",
                "failed",
                (now - timedelta(minutes=i)).isoformat()
            ))

        # Three failed downloads
        for i in range(3):
            sample_events.append((
                user_id,
                "download",
                "failed",
                (now - timedelta(minutes=i)).isoformat()
            ))

        conn.executemany("""
            INSERT INTO activity_logs
            (user_id, action, status, timestamp)
            VALUES (?, ?, ?, ?)
        """, sample_events)

    # Run intrusion detection
    alerts = intrusion_detection.detect_intrusions()

    print("\nINTRUSION DETECTION TEST RESULTS\n")

    for alert in alerts:
        print("--------------------------------")
        print("Action:", alert["action"])
        print("Alert:", alert["message"])
        print("Attempts:", alert["attempts"])
        print("Time (IST):", alert["timestamp"])

    if len(alerts) >= 2:
        print("\nSUCCESS: Both detection rules generated alerts.")
    else:
        print("\nCHECK: Expected two alerts; review the output.")

finally:
    # Close all SQLite connections
    for db_connection in (conn, source, target):
        if db_connection is not None:
            db_connection.close()

    # Delete temporary test database
    if TEST_DB.exists():
        try:
            TEST_DB.unlink()
            print("\nTemporary test database deleted successfully.")
        except PermissionError:
            print("\nWarning: Close any program using the temporary database.")