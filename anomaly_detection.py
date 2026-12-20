import sqlite3
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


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

        df = pd.read_sql_query("""
            SELECT
                user_id,
                action,
                timestamp AS activity_time,
                status
            FROM activity_logs
            ORDER BY timestamp
        """, conn)

        return df

    finally:

        conn.close()


# ==========================================
# PREPARE MACHINE LEARNING FEATURES
# ==========================================

def prepare_features(df):

    df = df.copy()

    df["activity_time"] = pd.to_datetime(
        df["activity_time"],
        errors="coerce",
        utc=True
    )

    df = df.dropna(
        subset=["activity_time", "action", "status", "user_id"]
    ).copy()

    df = df.sort_values(
        ["user_id", "activity_time"]
    ).reset_index(drop=True)

    # Extract activity timing
    hour = df["activity_time"].dt.hour
    day = df["activity_time"].dt.dayofweek

    # Cyclical time features
    df["hour_sin"] = np.sin(2 * np.pi * hour / 24)
    df["hour_cos"] = np.cos(2 * np.pi * hour / 24)

    df["day_sin"] = np.sin(2 * np.pi * day / 7)
    df["day_cos"] = np.cos(2 * np.pi * day / 7)

    # Time gap between consecutive activities
    df["time_gap_seconds"] = (
        df.groupby("user_id")["activity_time"]
        .diff()
        .dt.total_seconds()
        .fillna(0)
        .clip(lower=0)
    )

    # Log transformation reduces the effect of very long gaps
    df["log_time_gap"] = np.log1p(
        df["time_gap_seconds"]
    )

    # Only timing and frequency-related features are used.
    # Action and status remain available for displaying results.
    features = df[
        [
            "hour_sin",
            "hour_cos",
            "day_sin",
            "day_cos",
            "log_time_gap"
        ]
    ].copy()

    return df, features


# ==========================================
# ISOLATION FOREST ANOMALY DETECTION
# ==========================================

def detect_anomalies():

    df = load_activity_logs()

    if len(df) < 10:

        return None, (
            "At least 10 activity records are required "
            "for the initial model."
        )

    df, features = prepare_features(df)

    if len(df) < 10:

        return None, (
            "Not enough valid activity records "
            "after data preparation."
        )

    model = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42
    )

    predictions = model.fit_predict(features)

    df["anomaly"] = predictions

    df["anomaly_status"] = df["anomaly"].map({
        1: "Normal",
        -1: "Anomaly"
    })

    df["anomaly_score"] = model.decision_function(
        features
    )

    return df, "Anomaly detection completed successfully."


# ==========================================
# TEST THE MODEL
# ==========================================

if __name__ == "__main__":

    results, message = detect_anomalies()

    print(message)

    if results is not None:

        print("\nACTIVITY ANALYSIS RESULTS\n")

        print(
            results[
                [
                    "user_id",
                    "action",
                    "activity_time",
                    "status",
                    "anomaly_status",
                    "anomaly_score"
                ]
            ].to_string(index=False)
        )

        print("\nANOMALY SUMMARY")

        print(
            results["anomaly_status"].value_counts()
        )