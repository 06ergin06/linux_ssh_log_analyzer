import ipaddress
import os
import zlib

import joblib
import pandas as pd
import psycopg
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

DB_DSN = os.getenv(
    "DB_DSN",
    "postgresql://ssh_admin:ssh_secret_password@localhost:5432/ssh_analyzer",
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.getenv(
    "MODEL_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.joblib"),
)
TEST_DATA_PATH = os.path.join(BASE_DIR, "data", "test_dataset.csv")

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


def normalize_ip(value):
    text = str(value).strip()
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return "198.51.100." + str(zlib.crc32(text.encode()) % 250 + 1)


def load_test_data():
    df = pd.read_csv(TEST_DATA_PATH)
    timestamps = pd.to_datetime(
        df["timestamp"], format="%m/%d/%y %H:%M", errors="coerce", utc=True
    )
    timestamps = timestamps.fillna(pd.to_datetime(df["ts"], unit="s", utc=True))
    df["timestamp"] = timestamps
    df["source_ip"] = df["source_ip"].map(normalize_ip)
    df["username"] = df["user"].fillna("unknown").astype(str)
    df["event_type"] = "ssh"
    df["status"] = df["is_failure"].apply(
        lambda value: "auth_fail" if int(value) == 1 else "ok"
    )
    df["label"] = df["class"].astype(int)
    return df[["timestamp", "source_ip", "username", "event_type", "status", "label"]]


def evaluate_external(model):
    df = load_test_data()
    rows = list(df.itertuples(index=False, name=None))

    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TEMP TABLE test_logs (
                    timestamp TIMESTAMPTZ,
                    source_ip INET,
                    username VARCHAR(128),
                    event_type VARCHAR(64),
                    status VARCHAR(128),
                    label INT
                );
                """
            )
            cur.executemany(
                """
                INSERT INTO test_logs (timestamp, source_ip, username, event_type, status, label)
                VALUES (%s, %s, %s, %s, %s, %s);
                """,
                rows,
            )
            cur.execute(f"SELECT {FEATURE_EXPR}, label FROM test_logs;")
            columns = [desc.name for desc in cur.description]
            records = cur.fetchall()
        conn.commit()

    features = pd.DataFrame(records, columns=columns)
    y_true = features["label"].astype(int)
    y_pred = model.predict(features[FEATURE_COLUMNS]).astype(int)

    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
    }
    return metrics, len(df)


def train_and_save():
    X, y = fetch_training_data()
    model = build_model()
    model.fit(X, y)
    joblib.dump(model, MODEL_PATH)

    metrics, test_rows = evaluate_external(model)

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
                    len(X),
                    test_rows,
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
    prediction = "anomaly" if probability >= 0.5 else "normal"

    return {
        "prediction": prediction,
        "anomaly_probability": round(probability, 4),
        "risk_level": classify_risk(probability),
    }


if __name__ == "__main__":
    metrics, run_id = train_and_save()
    print(f"Model egitildi: run_id={run_id}, F1={metrics['f1']:.4f}.")
