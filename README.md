# SSH Log Anomali Tespit Sistemi

PostgreSQL'deki SSH loglarını analiz edip yeni gelen logları normal/anomali olarak
sınıflandıran bir Flask uygulaması.

## 1. Proje Mimarisi ve End-to-End İş Akış Diyagramı

```mermaid
flowchart TD
    A[ssh_anomaly_dataset.csv] -->|db_loader| B[(PostgreSQL)]
    B -->|SQL pencere fonksiyonları| C[Öznitelikler]
    C -->|eğitim| D[Random Forest]
    D -->|joblib.dump| E[model.joblib]
    E -->|predict| F[POST /api/logs]
    F -->|anomali ise| G[security_alerts]
```

Adımlar:

1. CSV dosyası `db_loader.py` ile `ssh_logs` tablosuna yüklenir.
2. Her log için `LAG` ve 5 dakikalık `RANGE` pencere fonksiyonlarıyla öznitelikler türetilir.
3. Model eğitilir, `model.joblib` olarak kaydedilir, metrikler `ml_model_runs`'a yazılır.
4. Yeni log geldiğinde aynı öznitelikler o log için hesaplanır ve model tahmin yapar.
5. Anomali tespit edilirse `security_alerts` tablosuna kaydedilir.

Model, `ssh_logs` tablosundaki etiketli kayıtlar (orijinal makale veri seti + arayüzden elle etiketlenenler) ile eğitilir. Değerlendirme ise modelin hiç görmediği `data/test_dataset.csv` (960 satır) dış test seti üzerinde yapılır: dosya `test_logs` tablosuna yüklenir (`db_loader.py`, IP normalizasyonu ile), aynı pencere öznitelikleri SQL ile çıkarılır ve `actual_label` etiketleriyle karşılaştırılır. Son eğitim çalıştırmasının dış test sonuçları: **F1 = 0.7866**, Precision = 0.6919, Recall = 0.9114, Accuracy = 0.6688.

## 2. Veritabanı Şeması ve İndeks Optimizasyonu Özeti

Dört tablo kullanılıyor:

- `ssh_logs`: log kayıtları (`log_id`, `timestamp`, `source_ip`, `username`, `event_type`, `status`, `label`, `detail`). Ayrıca `is_realtime` (test kaydı mı), `model_prediction` (normal/anomaly), `anomaly_probability` ve `risk_level` sütunları modelin canlı çıktılarını tutar.
- `ml_model_runs`: her eğitim çalıştırmasının metrikleri (`accuracy`, `precision_score`, `recall_score`, `f1_score`)
- `security_alerts`: tespit edilen anomaliler (`anomaly_probability`, `risk_level`)
- `test_logs`: harici test seti (`data/test_dataset.csv`, 960 satır). `ssh_logs` ile uyumlu sütunlar + gerçek etiket `actual_label`.

İndeksler:

- `ssh_logs (source_ip, timestamp)` ve `ssh_logs (username, timestamp)`: pencere fonksiyonları
  kaynak IP ve kullanıcıya göre bölümleyip zamana göre sıraladığından sorguları hızlandırır.
- `ssh_logs (is_realtime)`: test kayıtlarını filtrelemeyi hızlandırır.
- `test_logs (source_ip, timestamp)` ve `test_logs (username, timestamp)`: harici test değerlendirmesindeki pencere fonksiyonlarını hızlandırır.
- `security_alerts (risk_level)`: alarmları risk seviyesine göre filtrelerken kullanılır.

`label` sütunu CSV'den gelen eğitim verisinde doludur; gerçek zamanlı test kayıtlarında başlangıçta `NULL`'dır ve arayüzden "Normal/Anomali" ile işaretlenir. Eğitim yalnızca etiketli kayıtları (`label IS NOT NULL`) kullanır, böylece kullanıcı işaretlemeleri yeniden eğitime katılır.

**İndeks kazanımı:** `ssh_logs (source_ip, timestamp)` indeksi eklendiğinde pencere fonksiyonlu öznitelik sorgusu ortalama **80.4 ms'den 42.9 ms'ye** düştü (yaklaşık %47 hızlanma).

## 3. Docker ile Tek Komutta Kurulum ve Çalıştırma Adımları

```bash
docker compose up --build -d
```

Bu komut PostgreSQL, pgAdmin ve web uygulamasını başlatır. Web servisi `healthcheck` ile
PostgreSQL hazır olana kadar bekler; entrypoint veri setini yükler (boşsa), modeli eğitir
(yoksa) ve Flask'ı başlatır.

Arayüz **React + Tailwind CSS (Vite)** ile yazılmıştır. `Dockerfile` çok aşamalıdır: Node aşamasında
`vite build` alınır, üretilen `frontend/dist/` Python imajına kopyalanır ve Flask tarafından sunulur.

Erişim adresleri:

- Panel: http://localhost:5000
- Swagger: http://localhost:5000/apidocs
- pgAdmin: http://localhost:5050

Kapatma: `docker compose down`. Sıfırlama: `docker compose down -v`.

`DB_DSN` Docker içinde `@postgres:5432`, yerelde `@localhost:5432` kullanır.

Yerel geliştirme (Docker'sız):

```bash
pip install -r requirements.txt
python src/db_loader.py
python src/anomaly_detector.py
python src/app.py
```

## 4. API Uç Noktaları ve Swagger Kullanımı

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

- **Veri seti kaynağı:** Kaggle — `mdwiraputradananjaya/ssh-anomaly-dataset`
- **Kaynakça:** M. W. P. Dananjaya, N. L. P. I. Candrawengi, I. W. A. Suranata, and I. G. N. D. Paramartha, "Towards Robust SSH Anomaly Detection: A Deep Learning Comparative Analysis," in 2025 IEEE 2nd International Conference on Cryptography, Informatics, and Cybersecurity (ICoCICs), 2025, pp. 440–445, doi: 10.1109/ICOCICS68032.2025.11383897.
