import os
from datetime import datetime, timezone

from flasgger import Swagger
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
import psycopg
from psycopg.rows import dict_row

try:
    import anomaly_detector
except ImportError:
    from src import anomaly_detector

DB_DSN = os.getenv(
    "DB_DSN",
    "postgresql://ssh_admin:ssh_secret_password@localhost:5432/ssh_analyzer",
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend", "dist")

app = Flask(__name__)
CORS(app)
Swagger(app)


def get_conn():
    return psycopg.connect(DB_DSN, row_factory=dict_row)


SSH_EVENT_KEYWORDS = (
    "Failed password",
    "Accepted password",
    "Accepted publickey",
    "Invalid user",
    "Connection closed",
)


def token_after(tokens, word):
    if word in tokens:
        index = tokens.index(word)
        if index + 1 < len(tokens):
            return tokens[index + 1]
    return None


def extract_timestamp(line):
    parts = line.split()
    if not parts:
        return None

    candidate = parts[0]
    if len(candidate) == 10 and len(parts) > 1 and ":" in parts[1]:
        candidate = candidate + " " + parts[1]

    if "T" in candidate or "t" in candidate or " " in candidate:
        try:
            ts = datetime.fromisoformat(
                candidate.replace("t", "T")
                .replace("Z", "+00:00")
                .replace("z", "+00:00")
            )
            return ts.astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            pass

    if len(parts) >= 3:
        try:
            ts = datetime.strptime(" ".join(parts[:3]), "%b %d %H:%M:%S")
            return ts.replace(year=datetime.now().year)
        except ValueError:
            pass

    return None


def parse_single_log(line):
    tokens = line.split()
    source_ip = "127.0.0.1"
    username = "unknown"
    event_type = "SSH event"
    status = "auth_fail"

    ip = token_after(tokens, "from")
    if ip:
        source_ip = ip

    lower = [token.lower() for token in tokens]
    if "invalid" in lower and "user" in lower:
        index = lower.index("invalid")
        if index + 2 < len(tokens) and lower[index + 1] == "user":
            username = tokens[index + 2]
    if username == "unknown" and "for" in lower:
        index = lower.index("for")
        if index + 1 < len(tokens):
            username = tokens[index + 1]

    if "Failed password" in line:
        event_type = "Failed password"
        status = "auth_fail"
    elif "Accepted password" in line or "Accepted publickey" in line:
        event_type = "Accepted password"
        status = "success"
    elif "Invalid user" in line:
        event_type = "Invalid user"
        status = "auth_fail"
    elif "Connection closed" in line or "Disconnected" in line:
        event_type = "Connection closed"
        status = "auth_fail"

    return {
        "timestamp": extract_timestamp(line),
        "source_ip": source_ip,
        "username": username,
        "event_type": event_type,
        "status": status,
        "detail": line,
    }


def parse_raw_log(raw_log):
    lines = [line.strip() for line in raw_log.splitlines() if line.strip()]
    event_lines = [
        line
        for line in lines
        if "pam_unix" not in line
        and "pam_faillock" not in line
        and any(keyword in line for keyword in SSH_EVENT_KEYWORDS)
    ]
    if not event_lines:
        event_lines = [raw_log.strip()]
    return [parse_single_log(line) for line in event_lines]


@app.route("/")
def index():
    if not os.path.exists(os.path.join(FRONTEND_DIR, "index.html")):
        return "Frontend build bulunamadı. cd frontend && npm install && npm run build", 500
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/assets/<path:filename>")
def frontend_assets(filename):
    return send_from_directory(os.path.join(FRONTEND_DIR, "assets"), filename)


@app.route("/api/stats", methods=["GET"])
def get_stats():
    """
    ---
    responses:
      200:
        description: Toplam log, risk dağılımı ve son model metrikleri
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS total_logs FROM ssh_logs;")
        total_logs = cur.fetchone()["total_logs"]

        cur.execute(
            """
            SELECT risk_level, COUNT(*) AS count
            FROM security_alerts
            GROUP BY risk_level
            ORDER BY risk_level;
            """
        )
        risk_breakdown = cur.fetchall()

        cur.execute(
            """
            SELECT run_id, model_name, train_rows, test_rows,
                   accuracy::float, precision_score::float,
                   recall_score::float, f1_score::float, executed_at
            FROM ml_model_runs
            ORDER BY run_id DESC
            LIMIT 1;
            """
        )
        latest_run = cur.fetchone()

    return jsonify(
        {
            "total_logs": total_logs,
            "risk_breakdown": risk_breakdown,
            "latest_model_run": latest_run,
        }
    )


@app.route("/api/tests", methods=["GET"])
def get_tests():
    """
    ---
    parameters:
      - name: only_anomalies
        in: query
        type: boolean
        required: false
      - name: risk_level
        in: query
        type: string
        required: false
      - name: limit
        in: query
        type: integer
        required: false
        default: 100
    responses:
      200:
        description: Son test kayıtları
    """
    only_anomalies = request.args.get("only_anomalies", "").lower() in ("1", "true", "yes")
    risk_level = request.args.get("risk_level")
    limit = min(int(request.args.get("limit", 100)), 200)

    query = """
        SELECT log_id, timestamp, HOST(source_ip) AS source_ip,
               username, event_type, status, model_prediction,
               anomaly_probability::float AS anomaly_probability, risk_level, label
        FROM ssh_logs
        WHERE is_realtime = TRUE
    """
    params = []
    if only_anomalies:
        query += " AND model_prediction = 'anomaly'"
    if risk_level:
        query += " AND risk_level = %s"
        params.append(risk_level.upper())

    query += " ORDER BY log_id DESC LIMIT %s;"
    params.append(limit)

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()

    return jsonify(rows)


@app.route("/api/logs", methods=["POST"])
def add_log():
    """
    ---
    parameters:
      - in: body
        name: body
        required: true
        schema:
          type: object
          properties:
            raw_log: {type: string, example: "Jun 15 09:00:01 sunucu sshd[1234]: Failed password for invalid user root from 203.0.113.99 port 22 ssh2"}
            timestamp: {type: string, example: "2026-12-05T19:00:00Z"}
            source_ip: {type: string, example: "203.0.113.99"}
            username: {type: string, example: "root"}
            event_type: {type: string, example: "Failed password"}
            status: {type: string, example: "auth_fail"}
            detail: {type: string, example: "Invalid user root"}
    responses:
      201:
        description: Log eklendi ve tahmin edildi
      400:
        description: Eksik alan veya model henüz eğitilmedi
    """
    data = request.get_json(silent=True) or {}

    if data.get("raw_log"):
        parsed_list = parse_raw_log(data["raw_log"])
    else:
        parsed_list = [
            {
                "timestamp": data.get("timestamp"),
                "source_ip": data.get("source_ip"),
                "username": data.get("username"),
                "event_type": data.get("event_type"),
                "status": data.get("status"),
                "detail": data.get("detail"),
            }
        ]

    required = ["source_ip", "username", "event_type", "status"]
    for parsed in parsed_list:
        missing = [field for field in required if not parsed.get(field)]
        if missing:
            return jsonify({"error": f"Eksik alanlar: {', '.join(missing)}"}), 400

    results = []
    for parsed in parsed_list:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ssh_logs (timestamp, source_ip, username, event_type, status, detail, is_realtime)
                VALUES (COALESCE(%s, NOW()), %s::inet, %s, %s, %s, %s, TRUE)
                RETURNING log_id;
                """,
                (
                    parsed.get("timestamp"),
                    parsed["source_ip"],
                    parsed["username"],
                    parsed["event_type"],
                    parsed["status"],
                    parsed.get("detail"),
                ),
            )
            new_id = cur.fetchone()["log_id"]
            conn.commit()

        try:
            result = anomaly_detector.predict_log(new_id)
        except FileNotFoundError as exc:
            return jsonify({"error": str(exc)}), 400

        result["log_id"] = new_id

        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE ssh_logs
                SET model_prediction = %s, anomaly_probability = %s, risk_level = %s
                WHERE log_id = %s;
                """,
                (
                    result["prediction"],
                    result["anomaly_probability"],
                    result["risk_level"],
                    new_id,
                ),
            )
            if result["prediction"] == "anomaly":
                cur.execute(
                    "SELECT run_id FROM ml_model_runs ORDER BY run_id DESC LIMIT 1;"
                )
                run = cur.fetchone()
                if run:
                    cur.execute(
                        """
                        INSERT INTO security_alerts
                            (log_id, run_id, predicted_label, anomaly_probability, risk_level)
                        VALUES (%s, %s, %s, %s, %s);
                        """,
                        (
                            new_id,
                            run["run_id"],
                            result["prediction"],
                            result["anomaly_probability"],
                            result["risk_level"],
                        ),
                    )
            conn.commit()

        results.append(result)

    if len(results) == 1:
        return jsonify(results[0]), 201
    return jsonify({"processed": len(results), "results": results}), 201


@app.route("/api/ml/run", methods=["POST"])
def trigger_ml():
    """
    ---
    responses:
      200:
        description: Eğitim tamamlandı
    """
    metrics, run_id = anomaly_detector.train_and_save()
    return jsonify(
        {
            "status": "completed",
            "run_id": run_id,
            "metrics": {
                "accuracy": round(metrics["accuracy"], 4),
                "precision": round(metrics["precision"], 4),
                "recall": round(metrics["recall"], 4),
                "f1": round(metrics["f1"], 4),
            },
        }
    )


@app.route("/api/logs/<int:log_id>", methods=["DELETE"])
def delete_log(log_id):
    """
    ---
    parameters:
      - name: log_id
        in: path
        type: integer
        required: true
    responses:
      200:
        description: Test kaydı silindi
      404:
        description: Kayıt bulunamadı
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "DELETE FROM ssh_logs WHERE log_id = %s AND is_realtime = TRUE;",
            (log_id,),
        )
        deleted = cur.rowcount
        conn.commit()

    if deleted == 0:
        return jsonify({"error": "Kayıt bulunamadı"}), 404
    return jsonify({"status": "deleted", "log_id": log_id})


@app.route("/api/logs/realtime", methods=["DELETE"])
def delete_realtime_logs():
    """
    ---
    responses:
      200:
        description: Gerçek zamanlı test logları ve alarmları silindi
    """
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM ssh_logs WHERE is_realtime = TRUE;")
        logs_removed = cur.rowcount
        conn.commit()

    return jsonify({"status": "deleted", "logs_removed": logs_removed})


@app.route("/api/logs/<int:log_id>/label", methods=["PATCH"])
def label_log(log_id):
    """
    ---
    parameters:
      - name: log_id
        in: path
        type: integer
        required: true
      - in: body
        name: body
        required: true
        schema:
          type: object
          required: [label]
          properties:
            label: {type: string, enum: [normal, brute_force], example: "brute_force"}
    responses:
      200:
        description: Etiket güncellendi
      400:
        description: Geçersiz label
      404:
        description: Kayıt bulunamadı
    """
    data = request.get_json(silent=True) or {}
    new_label = data.get("label")
    if new_label not in ("normal", "brute_force"):
        return jsonify({"error": "label 'normal' veya 'brute_force' olmalı"}), 400

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT anomaly_probability, risk_level FROM ssh_logs
            WHERE log_id = %s AND is_realtime = TRUE;
            """,
            (log_id,),
        )
        row = cur.fetchone()
        if row is None:
            return jsonify({"error": "Kayıt bulunamadı"}), 404

        cur.execute(
            "UPDATE ssh_logs SET label = %s WHERE log_id = %s;", (new_label, log_id)
        )

        if new_label == "brute_force":
            cur.execute(
                "SELECT run_id FROM ml_model_runs ORDER BY run_id DESC LIMIT 1;"
            )
            run = cur.fetchone()
            if run:
                probability = (
                    row["anomaly_probability"]
                    if row["anomaly_probability"] is not None
                    else 0.5
                )
                risk = row["risk_level"] or "MEDIUM"
                if risk == "LOW":
                    risk = "MEDIUM"
                cur.execute(
                    """
                    INSERT INTO security_alerts
                        (log_id, run_id, predicted_label, anomaly_probability, risk_level)
                    VALUES (%s, %s, 'anomaly', %s, %s)
                    ON CONFLICT (log_id, run_id) DO NOTHING;
                    """,
                    (log_id, run["run_id"], probability, risk),
                )
        else:
            cur.execute("DELETE FROM security_alerts WHERE log_id = %s;", (log_id,))

        conn.commit()

    return jsonify({"status": "updated", "log_id": log_id, "label": new_label})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
