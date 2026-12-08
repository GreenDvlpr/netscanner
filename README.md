# netscanner

Multi-threaded TCP port tarayıcı ve banner grabber. Harici bağımlılık kullanmaz; yalnızca Python standart kütüphaneleri ile çalışır.

## Özellikler

- `socket` + `concurrent.futures.ThreadPoolExecutor` ile hızlı TCP connect taraması
- Açık portlarda pasif banner okuma (SSH/FTP/SMTP gibi)
- Yanıt yoksa aktif probe (HTTP `HEAD`, genel `\r\n\r\n`)
- 443/8443 veya TLS gerektiren servislerde SSL/TLS fallback (`CERT_NONE`)
- `signatures.json` içindeki regex imzalarıyla servis/ürün/versiyon tespiti
- Hizalı terminal çıktısı ve opsiyonel JSON raporu
- `Ctrl+C` ile güvenli durdurma

## Gereksinimler

- Python 3.10+
- Ek paket gerekmez (stdlib only)

## Proje Yapısı

```text
netscanner/
├── main.py          # CLI giriş noktası
├── scanner.py       # Port tarama motoru (ThreadPoolExecutor)
├── grabber.py       # Pasif/aktif banner okuma + SSL/TLS fallback
├── analyzer.py      # Regex imza eşleştirme
├── signatures.json  # Servis/versiyon imzaları
└── utils.py         # Hedef çözümleme ve port ayrıştırma
```

## Kullanım

Proje kök dizininden:

```bash
# Temel tarama (varsayılan: 1-1024)
python -m netscanner.main -t scanme.nmap.org

# Belirli portlar
python -m netscanner.main -t 192.168.1.10 -p 22,80,443,8000-8080

# Daha fazla thread ve özel timeout
python -m netscanner.main -t example.com -p 1-65535 -w 300 --timeout 1.0

# JSON raporu kaydet
python -m netscanner.main -t scanme.nmap.org -p 1-1024 -o results.json
```

Alternatif (modül klasörü içinden):

```bash
cd netscanner
python main.py -t scanme.nmap.org -p 22,80,443
```

## CLI Argümanları

| Argüman | Açıklama | Varsayılan |
|---|---|---|
| `-t, --target` | Hedef IP veya alan adı (zorunlu) | - |
| `-p, --ports` | Port listesi/aralığı | `1-1024` |
| `-w, --workers` | Eşzamanlı thread sayısı | `100` |
| `--timeout` | Soket zaman aşımı (saniye) | `1.5` |
| `-o, --output` | JSON çıktı dosyası | - |

## Çıktı

Terminal çıktısı şu sütunları içerir:

- `PORT`
- `STATE`
- `SERVICE`
- `VERSION`
- `BANNER`

Tarama sonunda açık port sayısı ve toplam süre raporlanır.

## Notlar

- Yalnızca yetkiniz olan sistemlerde tarama yapın.
- SSL/TLS fallback sırasında sertifika doğrulaması bilinçli olarak devre dışıdır (`CERT_NONE`), çünkü amaç servis banner/başlık bilgisini okuyabilmektir.
- Sonuçlar hedef servisin yapılandırmasına bağlıdır; tüm servisler versiyon bilgisi döndürmeyebilir.
