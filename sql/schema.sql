CREATE TABLE IF NOT EXISTS ssh_logs (
    log_id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    source_ip INET NOT NULL,
    username VARCHAR(128) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    status VARCHAR(128) NOT NULL,
    label VARCHAR(64),
    detail TEXT,
    is_realtime BOOLEAN NOT NULL DEFAULT FALSE,
    model_prediction VARCHAR(32),
    anomaly_probability NUMERIC(5,4),
    risk_level VARCHAR(16),
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ssh_logs_source_ip_timestamp ON ssh_logs (source_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_ssh_logs_username_timestamp ON ssh_logs (username, timestamp);
CREATE INDEX IF NOT EXISTS idx_ssh_logs_is_realtime ON ssh_logs (is_realtime);

CREATE TABLE IF NOT EXISTS test_logs (
    log_id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    source_ip INET NOT NULL,
    username VARCHAR(128) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    status VARCHAR(128) NOT NULL,
    detail TEXT,
    actual_label INT NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_test_logs_source_ip_timestamp ON test_logs (source_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_test_logs_username_timestamp ON test_logs (username, timestamp);

CREATE TABLE IF NOT EXISTS ml_model_runs (
    run_id SERIAL PRIMARY KEY,
    model_name VARCHAR(64) NOT NULL,
    train_rows INT NOT NULL,
    test_rows INT NOT NULL,
    accuracy NUMERIC(5,4) NOT NULL,
    precision_score NUMERIC(5,4) NOT NULL,
    recall_score NUMERIC(5,4) NOT NULL,
    f1_score NUMERIC(5,4) NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    log_id BIGINT NOT NULL REFERENCES ssh_logs(log_id) ON DELETE CASCADE,
    run_id INT NOT NULL REFERENCES ml_model_runs(run_id) ON DELETE CASCADE,
    predicted_label VARCHAR(32) NOT NULL,
    anomaly_probability NUMERIC(5,4) NOT NULL,
    risk_level VARCHAR(16) NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (log_id, run_id)
);

CREATE INDEX IF NOT EXISTS idx_security_alerts_risk_level ON security_alerts (risk_level);
CREATE INDEX IF NOT EXISTS idx_security_alerts_log_id ON security_alerts (log_id);
