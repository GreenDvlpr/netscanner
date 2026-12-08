# NetScanner

Python standart kütüphaneleriyle yazılmış, çok iş parçacıklı (multi-threaded) bir **TCP port tarayıcı** ve **banner grabbing** aracıdır.

Harici bağımlılık yoktur (`nmap`, `scapy` vb. gerektirmez). Hedefte açık portları tespit eder, servis banner'ını okumaya çalışır ve regex imzalarıyla servis/versiyon tahmini yapar.

## Öne Çıkanlar

- **Hızlı tarama:** `concurrent.futures.ThreadPoolExecutor` ile eşzamanlı TCP connect taraması
- **Banner grabbing:** Pasif dinleme + aktif probe (`HTTP HEAD`, genel `\r\n\r\n`)
- **SSL/TLS desteği:** 443/8443 ve TLS dönen servislerde otomatik TLS fallback (`CERT_NONE`)
- **Servis/versiyon tespiti:** `signatures.json` içindeki regex imzaları ile analiz
- **CLI deneyimi:** Hizalı tablo çıktısı, toplam süre raporu, JSON dışa aktarma
- **Güvenli durdurma:** `Ctrl+C` ile taramayı kontrollü şekilde sonlandırma
- **Saf Python:** Sadece standart kütüphaneler (`socket`, `threading`, `ssl`, `re`, `json`, `argparse` vb.)

## Mimari

```text
netscanner/
├── main.py          # CLI giriş noktası, argümanlar, tablo/JSON çıktı
├── scanner.py       # PortScanner: thread havuzu, connect_ex, sonuç yönetimi
├── grabber.py       # BannerGrabber: pasif okuma, aktif probe, SSL/TLS fallback
├── analyzer.py      # BannerAnalyzer: signatures.json ile regex eşleştirme
├── signatures.json  # Servis/ürün/versiyon imza veritabanı
├── utils.py         # resolve_target() ve parse_ports()
└── __init__.py
```

## Gereksinimler

- Python **3.10+**
- Ek paket kurulumu gerekmez

## Kurulum

```bash
git clone https://github.com/GreenDvlpr/netscanner.git
cd netscanner
```

> İsteğe bağlı: Sanal ortam gerekmez; proje yalnızca standart kütüphaneleri kullanır.

## Kullanım

Repo kök dizininden çalıştırın:

```bash
# Varsayılan tarama (1-1024)
python -m netscanner.main -t scanme.nmap.org

# Belirli portlar / aralıklar
python -m netscanner.main -t 192.168.1.10 -p 22,80,443,8000-8080

# Yüksek eşzamanlılık + kısa timeout
python -m netscanner.main -t example.com -p 1-65535 -w 300 --timeout 1.0

# JSON raporu kaydet
python -m netscanner.main -t scanme.nmap.org -p 1-1024 -o results.json
```

Alternatif (paket klasörü içinden):

```bash
cd netscanner
python main.py -t scanme.nmap.org -p 22,80,443
```

## CLI Argümanları

| Argüman | Açıklama | Varsayılan |
|---|---|---|
| `-t`, `--target` | Hedef IP adresi veya alan adı (**zorunlu**) | - |
| `-p`, `--ports` | Port listesi/aralığı (`80`, `1-1024`, `22,80,443`) | `1-1024` |
| `-w`, `--workers` | Eşzamanlı thread sayısı | `100` |
| `--timeout` | Soket zaman aşımı (saniye) | `1.5` |
| `-o`, `--output` | JSON çıktı dosyası yolu | - |

## Örnek Çıktı

```text
========================================================================
netscanner - Multi-Threaded Port Tarayıcı ve Banner Grabber
========================================================================
Hedef      : 127.0.0.1
IP         : 127.0.0.1
Port sayısı: 1
Thread     : 100
Timeout    : 1.0 sn
------------------------------------------------------------------------
Tarama başlıyor... (Ctrl+C ile güvenli şekilde durdurabilirsiniz)

[+] 22/tcp    open    SSH    OpenSSH 8.9p1    SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6

------------------------------------------------------------------------
PORT  STATE  SERVICE  VERSION        BANNER
----  -----  -------  -------------  -----------------------------------------
22    open   SSH      OpenSSH 8.9p1  SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
------------------------------------------------------------------------
Açık port sayısı : 1
Toplam süre      : 0.02 saniye
Durum            : Tamamlandı
```

## JSON Çıktı Örneği

```json
{
  "target": "127.0.0.1",
  "ip": "127.0.0.1",
  "scanned_ports": [22],
  "elapsed_seconds": 0.02,
  "open_port_count": 1,
  "results": [
    {
      "port": 22,
      "state": "open",
      "service": "SSH",
      "product": "OpenSSH",
      "version": "8.9p1",
      "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    }
  ]
}
```

## Nasıl Çalışır?

1. **Hedef çözümleme:** Alan adı IPv4 adresine çözümlenir (`utils.resolve_target`).
2. **Port ayrıştırma:** `22,80,8000-8010` gibi girdiler normalize edilir (`utils.parse_ports`).
3. **TCP tarama:** Her port için `connect_ex` ile bağlantı denemesi yapılır (`scanner.PortScanner`).
4. **Banner grabbing:** Açık soket kapatılmadan `BannerGrabber`'a verilir.
   - Önce pasif banner okunur.
   - Yanıt yoksa HTTP `HEAD` ve genel probe gönderilir.
   - TLS gerekiyorsa soket SSL context ile sarılır.
5. **Analiz:** Banner metni `signatures.json` regex kurallarıyla eşleştirilir (`BannerAnalyzer`).
6. **Raporlama:** Sonuçlar terminalde gösterilir, istenirse JSON dosyasına yazılır.

## Desteklenen İmza Örnekleri

`signatures.json` içinde aşağıdaki servisler için örnek kurallar bulunur:

- OpenSSH (SSH)
- vsFTPd / ProFTPD / FileZilla Server (FTP)
- Postfix / Exim / Microsoft ESMTP (SMTP)
- Nginx / Apache / Microsoft-IIS / LiteSpeed (HTTP)
- MySQL / MariaDB
- Redis
- Dovecot (POP3/IMAP)

Yeni servis eklemek için `netscanner/signatures.json` dosyasına regex kuralı eklemeniz yeterlidir.

## Geliştirme Notları

- Kod modüler OOP yapısındadır ve genişletmeye uygundur.
- Ağ hataları tek portu etkiler; tüm tarama çökmez.
- SSL/TLS doğrulaması banner okuma amacıyla bilinçli olarak kapalıdır (`CERT_NONE`).

## Yasal Uyarı

Bu araç yalnızca **yetkiniz olan** sistemlerde eğitim, test ve güvenlik denetimi amacıyla kullanılmalıdır. İzinsiz tarama yapmak yasalara ve hizmet koşullarına aykırı olabilir.

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile lisanslanmıştır.
