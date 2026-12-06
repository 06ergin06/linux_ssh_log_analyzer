# SSH Log Anomali Tespit Sistemi

PostgreSQL'deki SSH loglarını normal/anomali olarak sınıflandıran Flask uygulaması.

## Tech Stack

| Katman | Teknolojiler |
|---|---|
| Backend | Python 3.12, Flask 3.1, Flasgger (Swagger), Flask-CORS |
| Veritabanı | PostgreSQL 16, psycopg 3 |
| ML | scikit-learn (RandomForest, StandardScaler), pandas, NumPy, joblib |
| Frontend | React 18, Vite 5, Tailwind CSS 3 |
| Altyapı | Docker, Docker Compose, pgAdmin 4 |

## 1. Mimari

```mermaid
flowchart TD
    A[ssh_anomaly_dataset.csv] -->|db_loader| B[(PostgreSQL)]
    B -->|SQL pencere fonksiyonları| C[Öznitelikler]
    C -->|eğitim| D[Random Forest]
    D -->|joblib.dump| E[model.joblib]
    E -->|predict| F[POST /api/logs]
    F -->|anomali ise| G[security_alerts]
```

Akış kısaca şöyle. CSV, `db_loader.py` ile `ssh_logs` tablosuna yüklenir. Her log için `LAG` ve 5 dakikalık `RANGE` ile öznitelikler üretilir. Model eğitilir ve metrikler `ml_model_runs` tablosuna yazılır. Yeni log aynı özniteliklerle tahmin edilir. Anomali çıkarsa `security_alerts` tablosuna kaydedilir.

Model `ssh_logs` ile eğitilir. Değerlendirme, `test_logs` tablosuna yüklenen 12.023 satırlık harici set ile yapılır. Son sonuçlar: **F1 = 0.7367**, Precision = 1.0000, Recall = 0.5832, Accuracy = 0.9160.

## 2. Veritabanı Şeması ve İndeksler

Dört tablo var. `ssh_logs` logları ve model çıktılarını tutar; `is_realtime`, `model_prediction`, `anomaly_probability` ve `risk_level` sütunlarını içerir. `ml_model_runs` eğitim metriklerini saklar. `security_alerts` tespit edilen anomalileri tutar. `test_logs` ise 12.023 satırlık harici test setini ve `actual_label` etiketini içerir.

İndeksler pencere fonksiyonlarını hızlandırır. `ssh_logs` ve `test_logs` üzerinde `(source_ip, timestamp)` ile `(username, timestamp)` indeksleri var. `ssh_logs (is_realtime)` test kayıtlarını filtreler. `security_alerts (risk_level)` risk filtresini hızlandırır.

Eğitim yalnızca `label IS NOT NULL` kayıtlarını kullanır. Arayüzden yapılan etiketlemeler yeniden eğitime katılır.

**İndeks kazanımı:** `ssh_logs (source_ip, timestamp)` ile öznitelik sorgusu ortalama **80.4 ms → 42.9 ms** oldu. Bu yaklaşık %47 hızlanma demek.

## 3. Docker ile Kurulum

```bash
docker compose up --build -d
```

PostgreSQL, pgAdmin ve web servisi başlar. Entrypoint veriyi yükler, modeli eğitir ve Flask'ı başlatır. Arayüz React + Tailwind (Vite) ile yazıldı. `Dockerfile` çok aşamalıdır.

Panel http://localhost:5000 adresinde. Swagger http://localhost:5000/apidocs adresinde. pgAdmin http://localhost:5050 adresinde.

Kapatmak için `docker compose down` çalıştırılır. Sıfırlamak için `docker compose down -v` kullanılır. `DB_DSN` Docker içinde `@postgres:5432`, yerelde `@localhost:5432` olur.

Yerel çalıştırma için:

```bash
pip install -r requirements.txt
python src/db_loader.py
python src/anomaly_detector.py
python src/app.py
```

## 4. API

Tüm endpointler http://localhost:5000/apidocs üzerinden test edilebilir.

| Metod | Endpoint | Açıklama |
|---|---|---|
| GET | / | Arayüzü sunar |
| GET | /api/stats | Log sayısı, risk dağılımı ve son model metrikleri |
| GET | /api/tests | Son test kayıtlarını listeler (`only_anomalies`, `risk_level`, `limit`) |
| POST | /api/logs | Yeni log ekler, anlık tahmin yapar |
| POST | /api/ml/run | Modeli yeniden eğitir |
| PATCH | /api/logs/&lt;log_id&gt;/label | Test kaydını `normal`/`brute_force` olarak etiketler |
| DELETE | /api/logs/&lt;log_id&gt; | Tek test kaydını siler |
| DELETE | /api/logs/realtime | Tüm gerçek zamanlı test kayıtlarını siler |

Örnek istek:

```bash
curl -X POST http://localhost:5000/api/logs \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "203.0.113.99", "username": "root", "event_type": "Failed password", "status": "auth_fail", "detail": "Invalid user root"}'
```

## Veri Seti ve Kaynakça

Eğitim verisi Kaggle'daki `mdwiraputradananjaya/ssh-anomaly-dataset` setinden geliyor. Harici test seti Kaggle'daki `lnorbaci/linux-auth-log-anomalies` setinden alındı; MIT lisanslı ve sentetik. Bu setten yalnızca `service == "ssh"` satırları kullanıldı. IP bazlı örnekleme ile 12.023 satıra indirildi: 9.600 normal ve 2.423 anomali. Seçilen her IP'nin tüm olayları korundu; böylece 5 dakikalık pencereler bozulmadı. Etiket `anomaly_label != "normal"` kuralıyla üretildi.

**Kaynakça:** M. W. P. Dananjaya, N. L. P. I. Candrawengi, I. W. A. Suranata, and I. G. N. D. Paramartha, "Towards Robust SSH Anomaly Detection: A Deep Learning Comparative Analysis," in 2025 IEEE 2nd International Conference on Cryptography, Informatics, and Cybersecurity (ICoCICs), 2025, pp. 440–445, doi: 10.1109/ICOCICS68032.2025.11383897.
