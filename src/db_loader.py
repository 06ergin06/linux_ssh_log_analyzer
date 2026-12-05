import io
import os

import pandas as pd
import psycopg

DB_DSN = os.getenv(
    "DB_DSN",
    "postgresql://ssh_admin:ssh_secret_password@localhost:5432/ssh_analyzer",
)

COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "status",
    "label",
    "detail",
]


def load_csv_to_postgres(csv_path):
    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM ssh_logs;")
            if cur.fetchone()[0] > 0:
                return 0

    df = pd.read_csv(csv_path)[COLUMNS]
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)

    buffer = io.StringIO()
    df.to_csv(buffer, index=False, header=False)
    buffer.seek(0)

    copy_sql = """
        COPY ssh_logs (timestamp, source_ip, username, event_type, status, label, detail)
        FROM STDIN WITH (FORMAT CSV, NULL '')
    """

    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            with cur.copy(copy_sql) as copy:
                copy.write(buffer.read())
            conn.commit()

    return len(df)


if __name__ == "__main__":
    rows = load_csv_to_postgres("data/ssh_anomaly_dataset.csv")
    if rows:
        print(f"{rows} satir yuklendi.")
    else:
        print("Veri zaten mevcut, yukleme atlandi.")
