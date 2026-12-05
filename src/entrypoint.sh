#!/bin/sh
set -e

MODEL_PATH="${MODEL_PATH:-/app/src/model.joblib}"

echo "[entrypoint] PostgreSQL hazir olana kadar bekleniyor..."
python - <<'PY'
import os
import time

import psycopg

dsn = os.getenv("DB_DSN", "postgresql://ssh_admin:ssh_secret_password@localhost:5432/ssh_analyzer")
for _ in range(60):
    try:
        with psycopg.connect(dsn) as conn:
            conn.execute("SELECT 1")
        break
    except psycopg.OperationalError:
        time.sleep(2)
else:
    raise SystemExit("[entrypoint] PostgreSQL 120 saniye icinde hazir olmadi.")
PY
echo "[entrypoint] PostgreSQL hazir."

echo "[entrypoint] Veri seti yukleniyor..."
python src/db_loader.py

if [ ! -f "$MODEL_PATH" ]; then
    echo "[entrypoint] Model egitiliyor..."
    python src/anomaly_detector.py
else
    echo "[entrypoint] Model mevcut, egitim atlaniyor."
fi

echo "[entrypoint] Flask baslatiliyor..."
exec python src/app.py
