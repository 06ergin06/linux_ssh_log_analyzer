import os

import joblib
import pandas as pd
import psycopg
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

DB_DSN = os.getenv(
    "DB_DSN",
    "postgresql://ssh_admin:ssh_secret_password@localhost:5432/ssh_analyzer",
)

MODEL_PATH = os.getenv(
    "MODEL_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.joblib"),
)

NUMERIC_FEATURES = [
    "is_failed",
    "hour_of_day",
    "day_of_week",
    "seconds_since_last_ip_event",
    "ip_events_5m",
    "ip_failures_5m",
    "user_events_5m",
]
FEATURE_COLUMNS = NUMERIC_FEATURES
BURST_USER_EVENTS = 2

FEATURE_EXPR = """
    CASE WHEN status ILIKE '%fail%' OR event_type ILIKE '%fail%' THEN 1 ELSE 0 END AS is_failed,
    EXTRACT(HOUR FROM timestamp) AS hour_of_day,
    EXTRACT(DOW FROM timestamp) AS day_of_week,
    COALESCE(
        EXTRACT(EPOCH FROM (
            timestamp - LAG(timestamp) OVER (
                PARTITION BY source_ip ORDER BY timestamp
            )
        )),
        3600.0
    ) AS seconds_since_last_ip_event,
    COUNT(*) OVER (
        PARTITION BY source_ip
        ORDER BY timestamp
        RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
    ) AS ip_events_5m,
    SUM(CASE WHEN LOWER(status) LIKE '%fail%' THEN 1 ELSE 0 END) OVER (
        PARTITION BY source_ip
        ORDER BY timestamp
        RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
    ) AS ip_failures_5m,
    COUNT(*) OVER (
        PARTITION BY username
        ORDER BY timestamp
        RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
    ) AS user_events_5m
"""

TRAIN_QUERY = f"""
WITH feats AS (
    SELECT log_id, {FEATURE_EXPR}, label
    FROM ssh_logs
)
SELECT * FROM feats WHERE label IS NOT NULL;
"""

PREDICT_QUERY = f"""
WITH feats AS (
    SELECT log_id, {FEATURE_EXPR}
    FROM ssh_logs
)
SELECT * FROM feats WHERE log_id = {{log_id}};
"""


def classify_risk(probability):
    if probability >= 0.90:
        return "CRITICAL"
    if probability >= 0.75:
        return "HIGH"
    if probability >= 0.50:
        return "MEDIUM"
    return "LOW"


def make_prediction(probability, user_events_5m):
    if probability >= 0.5 or user_events_5m > BURST_USER_EVENTS:
        return "anomaly"
    return "normal"


def build_model():
    return Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=100,
                    max_depth=6,
                    min_samples_leaf=20,
                    class_weight="balanced",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )


def fetch_training_data():
    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(TRAIN_QUERY)
            columns = [desc.name for desc in cur.description]
            df = pd.DataFrame(cur.fetchall(), columns=columns)

    df["target"] = (df["label"].str.lower().str.strip() != "normal").astype(int)
    return df[FEATURE_COLUMNS], df["target"]


def train_and_save():
    X, y = fetch_training_data()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    model = build_model()
    model.fit(X_train, y_train)
    probability = model.predict_proba(X_test)[:, 1]
    user_events = X_test["user_events_5m"].to_numpy()
    y_pred = ((probability >= 0.5) | (user_events > BURST_USER_EVENTS)).astype(int)

    metrics = {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1": float(f1_score(y_test, y_pred, zero_division=0)),
    }

    joblib.dump(model, MODEL_PATH)

    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ml_model_runs
                    (model_name, train_rows, test_rows, accuracy, precision_score, recall_score, f1_score)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING run_id;
                """,
                (
                    "RandomForestClassifier",
                    len(X_train),
                    len(X_test),
                    metrics["accuracy"],
                    metrics["precision"],
                    metrics["recall"],
                    metrics["f1"],
                ),
            )
            run_id = cur.fetchone()[0]
        conn.commit()

    return metrics, run_id


def load_model():
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError("Model henüz eğitilmedi. Önce POST /api/ml/run çağırın.")
    return joblib.load(MODEL_PATH)


def predict_log(log_id):
    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(PREDICT_QUERY.format(log_id=int(log_id)))
            columns = [desc.name for desc in cur.description]
            row = cur.fetchone()

    if row is None:
        raise ValueError(f"log_id={log_id} bulunamadı")

    model = load_model()
    sample = pd.DataFrame([row], columns=columns)
    probability = float(model.predict_proba(sample[FEATURE_COLUMNS])[:, 1][0])
    user_events_5m = float(sample["user_events_5m"].iloc[0])
    prediction = make_prediction(probability, user_events_5m)
    risk_level = classify_risk(probability)
    if prediction == "anomaly" and risk_level == "LOW":
        risk_level = "MEDIUM"

    return {
        "prediction": prediction,
        "anomaly_probability": round(probability, 4),
        "risk_level": risk_level,
    }


if __name__ == "__main__":
    metrics, run_id = train_and_save()
    print(f"Model egitildi: run_id={run_id}, F1={metrics['f1']:.4f}.")
