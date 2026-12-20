import sqlite3
from pathlib import Path

DATABASE = Path(__file__).resolve().parent / "users.db"

conn = sqlite3.connect(DATABASE)

try:
    cursor = conn.cursor()

    cursor.execute(
        """
        DELETE FROM security_alerts
        WHERE message LIKE ?
        AND user_id = ?
        """,
        ("TEST ONLY:%", 1)
    )

    deleted_count = cursor.rowcount
    conn.commit()

    print("Test alerts cleaned up successfully!")
    print("Records deleted:", deleted_count)

finally:
    conn.close()