import os

from flasgger import Swagger
from flask import Flask, jsonify, render_template, request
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

app = Flask(__name__)
CORS(app)
Swagger(app)


def get_conn():
    return psycopg.connect(DB_DSN, row_factory=dict_row)


@app.route("/")
def index():
    return render_template("index.html")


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


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    """
    ---
    parameters:
      - name: risk_level
        in: query
        type: string
        required: false
      - name: limit
        in: query
        type: integer
        required: false
        default: 20
    responses:
      200:
        description: Alarm listesi
    """
    risk_level = request.args.get("risk_level")
    limit = min(int(request.args.get("limit", 20)), 200)

    query = """
        SELECT a.alert_id, l.timestamp, HOST(l.source_ip) AS source_ip,
               l.username, l.event_type, l.status,
               a.anomaly_probability::float AS anomaly_probability, a.risk_level
        FROM security_alerts a
        JOIN ssh_logs l ON l.log_id = a.log_id
    """
    params = []
    if risk_level:
        query += " WHERE a.risk_level = %s"
        params.append(risk_level.upper())

    query += " ORDER BY a.anomaly_probability DESC LIMIT %s;"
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
          required: [source_ip, username, event_type, status]
          properties:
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
    required = ["source_ip", "username", "event_type", "status"]
    missing = [field for field in required if not data.get(field)]
    if missing:
        return jsonify({"error": f"Eksik alanlar: {', '.join(missing)}"}), 400

    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO ssh_logs (timestamp, source_ip, username, event_type, status, label, detail)
            VALUES (COALESCE(%s, NOW()), %s::inet, %s, %s, %s, NULL, %s)
            RETURNING log_id;
            """,
            (
                data.get("timestamp"),
                data["source_ip"],
                data["username"],
                data["event_type"],
                data["status"],
                data.get("detail"),
            ),
        )
        new_id = cur.fetchone()["log_id"]
        conn.commit()

    try:
        result = anomaly_detector.predict_log(new_id)
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 400

    if result["prediction"] == "anomaly":
        with get_conn() as conn, conn.cursor() as cur:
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

    return (
        jsonify(
            {
                "log_id": new_id,
                "prediction": result["prediction"],
                "anomaly_probability": result["anomaly_probability"],
                "risk_level": result["risk_level"],
            }
        ),
        201,
    )


@app.route("/api/ml/run", methods=["POST"])
def trigger_ml():
    """
    ---
    responses:
      200:
        description: Eğitim tamamlandı
    """
    metrics, run_id, alert_count = anomaly_detector.train_and_save()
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
            "alerts_created": alert_count,
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
