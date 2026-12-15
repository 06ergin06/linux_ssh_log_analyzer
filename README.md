# SSH Log Anomali Tespit Sistemi

PostgreSQL'deki SSH loglarını normal veya anomali olarak sınıflandıran Flask uygulaması.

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
    A[ssh_anomaly_dataset.csv] -->|db_loader.py| B[(PostgreSQL - ssh_logs)]
    T[test_dataset.csv] -->|db_loader.py| TL[(PostgreSQL - test_logs)]
    B -->|SQL pencere fonksiyonları| C[7 öznitelik]
    TL -->|FEATURE_EXPR| C
    C -->|eğitim| D[RandomForest Pipeline]
    D -->|joblib.dump| E[model.joblib]
    D -->|metrikler| MR[(ml_model_runs)]
    UI[React Arayüzü] -->|HTTP /api/*| API[Flask API]
    API -->|INSERT / log_id| B
    API -->|FEATURE_EXPR| C
    E -->|predict_proba| API
    API -->|tahmin ve olasılık| B
    API -->|anomali ise| G[(security_alerts)]
```

Akış kısaca şöyle. Eğitim CSV'si `ssh_logs` tablosuna, test CSV'si `test_logs` tablosuna yüklenir. Her log için SQL pencere fonksiyonlarıyla 7 öznitelik üretilir. `LAG`, aynı IP'nin bir önceki olayından geçen süreyi hesaplar. 5 dakikalık `RANGE`, aynı IP'nin son 5 dakikadaki olay ve hatalı giriş sayısını veritabanı içinde sayar.

Model bu özniteliklerle eğitilir ve `model.joblib` olarak kaydedilir. Eğitim metrikleri `ml_model_runs` tablosuna yazılır. Yeni bir log geldiğinde Flask API aynı öznitelikleri hesaplar ve tahmin yapar. Sonuç `ssh_logs` tablosuna, anomali ise ayrıca `security_alerts` tablosuna yazılır.

Model, `ssh_logs` tablosundaki etiketli kayıtlarla eğitilir: 41.825 satır. Hedef ikilidir: `label != 'normal'` olan kayıtlar anomali (1), diğerleri normal (0) kabul edilir. Dış test, `test_logs` tablosuna yüklenen 12.023 satırlık set ile yapılır: 9.600 normal ve 2.423 anomali. Bu dış test sonuçları: **Accuracy: 0.9160**, **Precision: 1.0000**, **Recall: 0.5832**, **F1: 0.7367**.

## 2. Veritabanı Şeması ve İndeksler

Dört tablo var. `ssh_logs` logları ve modelin canlı tahminlerini (`model_prediction`, `anomaly_probability`, `risk_level`) tutar. `test_logs` harici test setini ve gerçek etiketi (`actual_label`) saklar. `ml_model_runs` her eğitimin metriklerini tutar. `security_alerts` anomali çıkan loglar için alarm kaydı oluşturur.

`security_alerts` içindeki `log_id` ve `run_id` yabancı anahtarları `ON DELETE CASCADE` ile tanımlıdır. Bir log veya model çalıştırması silinince ona bağlı alarmlar da otomatik silinir.

İndeksler, aynı IP veya kullanıcıya ait son 5 dakikalık sayımları hızlandırır. `ssh_logs` ve `test_logs` tablolarında `(source_ip, timestamp)` ve `(username, timestamp)` indeksleri var. `ssh_logs (is_realtime)` arayüzden eklenen test kayıtlarını filtreler. `security_alerts (risk_level)` riske göre alarm filtrelemeyi hızlandırır.

Eğitim yalnızca `label IS NOT NULL` kayıtlarını kullanır; arayüzden yapılan etiketlemeler yeniden eğitime katılır.

**İndeks ölçümü:** `TRAIN_QUERY` (FEATURE_EXPR) üzerinde `EXPLAIN ANALYZE` ile 5'er çalıştırma yapıldı. `(source_ip, timestamp)` indeksi varken medyan **164,4 ms**, indeks geçici kaldırıldığında **163,8 ms** ölçüldü. Sorgu planlayıcısı kullanıcı indeksini seçtiği için IP indeksinin tek başına süreyi değiştirmediği görüldü; plan, `source_ip, timestamp` için yaklaşık 3,7 MB'lık geçici bir sıralama kullandı.

## 3. Docker ile Kurulum

```bash
docker compose up --build -d
```

PostgreSQL, pgAdmin ve web servisi başlar. Konteyner başlarken çalışan script veriyi yükler (tablolar doluysa atlar), model yoksa eğitir ve Flask'ı başlatır. Arayüz React + Tailwind (Vite) ile yazıldı; Dockerfile çok aşamalıdır.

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

Eğitim verisi Kaggle'daki `mdwiraputradananjaya/ssh-anomaly-dataset` setinden geliyor (41.825 satır). Harici test seti Kaggle'daki `lnorbaci/linux-auth-log-anomalies` setinden alındı; MIT lisanslı ve sentetik. Bu setten yalnızca `service == "ssh"` satırları kullanıldı. IP bazlı örnekleme ile 12.023 satıra indirildi: 9.600 normal ve 2.423 anomali. Seçilen her IP'nin tüm olayları korundu; böylece 5 dakikalık pencereler bozulmadı. Etiket `anomaly_label != "normal"` kuralıyla üretildi.

**Kaynakça:**

[1] M. W. P. Dananjaya, N. L. P. I. Candrawengi, I. W. A. Suranata, and I. G. N. D. Paramartha, "Towards Robust SSH Anomaly Detection: A Deep Learning Comparative Analysis," in *2025 IEEE 2nd International Conference on Cryptography, Informatics, and Cybersecurity (ICoCICs)*, 2025, pp. 440–445, doi: 10.1109/ICOCICS68032.2025.11383897.

[2] "SSH Anomaly Dataset," Kaggle. [Online]. Available: https://www.kaggle.com/datasets/mdwiraputradananjaya/ssh-anomaly-dataset

[3] "linux_auth_log-anomalies," Kaggle, MIT Lisansı. [Online]. Available: https://www.kaggle.com/datasets/lnorbaci/linux-auth-log-anomalies
