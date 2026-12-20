import sqlite3
from pathlib import Path
from datetime import datetime

DATABASE = Path(__file__).resolve().parent / "users.db"

conn = sqlite3.connect(DATABASE)

try:
    now = datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")

    test_alerts = [
        (
            1,
            "login",
            "TEST ONLY: Multiple failed login attempts detected",
            "High",
            5,
            now
        ),
        (
            1,
            "download",
            "TEST ONLY: Multiple failed download attempts detected",
            "Medium",
            3,
            now
        )
    ]

    conn.executemany("""
        INSERT INTO security_alerts
        (user_id, action, message, severity, attempts, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
    """, test_alerts)

    conn.commit()
    print("SUCCESS: Two temporary test alerts added.")

finally:
    conn.close()