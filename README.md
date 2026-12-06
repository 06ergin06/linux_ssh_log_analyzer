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

Model, `ssh_logs` tablosundaki etiketli kayıtlar (orijinal makale veri seti + arayüzden elle etiketlenenler) ile eğitilir. Değerlendirme ise modelin hiç görmediği `data/test_dataset.csv` (4.997 satır) dış test seti üzerinde yapılır. Bu set yalnızca **Loghub Linux** ham loglarındaki (`Linux.log`, sunucu `combo`, 2005) **`sshd` satırlarından** `src/build_test_dataset.py` ile üretilir; kernel, cron, su, logrotate gibi SSH dışı satırlar elenir. Bir kaynak IP 5 dakikada en az 10 başarısız giriş yapıyorsa o IP'nin satırları anomali (1), diğerleri normal (0) etiketlenir. Dosya `test_logs` tablosuna yüklenir (`db_loader.py`, IP normalizasyonu ile), aynı pencere öznitelikleri SQL ile çıkarılır ve `actual_label` etiketleriyle karşılaştırılır. Son eğitim çalıştırmasının dış test sonuçları: **F1 = 0.9088**, Precision = 0.8472, Recall = 0.9800, Accuracy = 0.8405.

## 2. Veritabanı Şeması ve İndeks Optimizasyonu Özeti

Dört tablo kullanılıyor:

- `ssh_logs`: log kayıtları (`log_id`, `timestamp`, `source_ip`, `username`, `event_type`, `status`, `label`, `detail`). Ayrıca `is_realtime` (test kaydı mı), `model_prediction` (normal/anomaly), `anomaly_probability` ve `risk_level` sütunları modelin canlı çıktılarını tutar.
- `ml_model_runs`: her eğitim çalıştırmasının metrikleri (`accuracy`, `precision_score`, `recall_score`, `f1_score`)
- `security_alerts`: tespit edilen anomaliler (`anomaly_probability`, `risk_level`)
- `test_logs`: harici test seti (`data/test_dataset.csv`, 4.997 satır). `ssh_logs` ile uyumlu sütunlar + gerçek etiket `actual_label`.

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

- **Eğitim veri seti kaynağı:** Kaggle — `mdwiraputradananjaya/ssh-anomaly-dataset`
- **Harici test seti kaynağı:** Loghub Linux logları (`logpai/loghub`; Kaggle: `omduggineni/loghub-linux-log-data`). Ham `Linux.log` 25.567 satır içerir; bunlardan yalnızca 4.997 standart `sshd[...]` satırı kullanılır (kernel, cron, su, logrotate gibi SSH dışı satırlar elenir). `data/test_dataset.csv`, `src/build_test_dataset.py` ile bu tek kaynaktan üretilir ve 4.051 anomali / 946 normal satır içerir. Yeniden üretmek için: `python src/build_test_dataset.py Linux.log data/test_dataset.csv`
- **Neden Loghub SSH değil?** Loghub'un ayrı `SSH.log` seti 655 bin satırın yalnızca 553'ü normal olduğu için (~900:1) ana test seti olarak kullanılmadı; Linux.log'un `sshd` alt kümesi SSH odaklı ve değerlendirilebilir bir sınıf dengesi sunuyor.
- **Kaynakça:** M. W. P. Dananjaya, N. L. P. I. Candrawengi, I. W. A. Suranata, and I. G. N. D. Paramartha, "Towards Robust SSH Anomaly Detection: A Deep Learning Comparative Analysis," in 2025 IEEE 2nd International Conference on Cryptography, Informatics, and Cybersecurity (ICoCICs), 2025, pp. 440–445, doi: 10.1109/ICOCICS68032.2025.11383897.
