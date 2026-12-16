import os

import psycopg

DB_DSN = os.getenv(
    "DB_DSN",
    "postgresql://ssh_admin:ssh_secret_password@localhost:5432/ssh_analyzer",
)

TABLE_COLUMNS = {
    "ssh_logs": "timestamp, source_ip, username, event_type, status, label, detail",
    "test_logs": "timestamp, source_ip, username, event_type, status, detail, actual_label",
}


def load_csv_to_table(table, csv_path):
    with psycopg.connect(DB_DSN) as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM {table};")
            if cur.fetchone()[0] > 0:
                return 0

            cur.execute("SET TIME ZONE 'UTC';")
            copy_sql = (
                f"COPY {table} ({TABLE_COLUMNS[table]}) "
                "FROM STDIN WITH (FORMAT CSV, HEADER true, NULL '')"
            )
            with open(csv_path, "rb") as file:
                with cur.copy(copy_sql) as copy:
                    copy.write(file.read())
            conn.commit()

            cur.execute(f"SELECT COUNT(*) FROM {table};")
            return cur.fetchone()[0]


if __name__ == "__main__":
    rows = load_csv_to_table("ssh_logs", "data/ssh_anomaly_dataset.csv")
    print(f"{rows} satir ssh_logs'a yuklendi." if rows else "ssh_logs zaten dolu, atlandi.")

    test_rows = load_csv_to_table("test_logs", "data/test_dataset.csv")
    print(f"{test_rows} satir test_logs'a yuklendi." if test_rows else "test_logs zaten dolu, atlandi.")
