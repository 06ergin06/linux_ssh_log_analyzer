import io
import ipaddress
import os
import zlib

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


def normalize_ip(value):
    text = str(value).strip()
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return "198.51.100." + str(zlib.crc32(text.encode()) % 250 + 1)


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


def load_test_csv_to_postgres(csv_path):
    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM test_logs;")
            if cur.fetchone()[0] > 0:
                return 0

    df = pd.read_csv(csv_path)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    df["source_ip"] = df["source_ip"].map(normalize_ip)

    buffer = io.StringIO()
    df[
        [
            "timestamp",
            "source_ip",
            "username",
            "event_type",
            "status",
            "detail",
            "actual_label",
        ]
    ].to_csv(buffer, index=False, header=False)
    buffer.seek(0)

    copy_sql = """
        COPY test_logs (timestamp, source_ip, username, event_type, status, detail, actual_label)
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
    print(f"{rows} satir ssh_logs'a yuklendi." if rows else "ssh_logs zaten dolu, atlandi.")

    test_rows = load_test_csv_to_postgres("data/test_dataset.csv")
    print(f"{test_rows} satir test_logs'a yuklendi." if test_rows else "test_logs zaten dolu, atlandi.")
