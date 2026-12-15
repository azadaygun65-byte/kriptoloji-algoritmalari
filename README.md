# Kriptoloji Algoritmaları 🔐

[![Testler](https://github.com/azadaygun65-byte/kriptoloji-algoritmalari/actions/workflows/test.yml/badge.svg)](https://github.com/azadaygun65-byte/kriptoloji-algoritmalari/actions/workflows/test.yml)
[![Lisans: MIT](https://img.shields.io/badge/lisans-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)

Sezar'dan AES'e, kriptolojinin temel algoritmalarının **Python ile sıfırdan** yazılmış, okunabilir uygulamaları. Harici paket kullanılmaz. Klasik şifreler 29 harfli Türk alfabesiyle çalışır.

> ⚠️ **Eğitim amaçlıdır.** Gerçek verileri korumak için [`cryptography`](https://cryptography.io) gibi denetlenmiş bir kütüphane kullanın. Nedenleri [aşağıda](#neden-gerçek-projede-kullanılmamalı).

## Algoritmalar

| Algoritma | Tür | Temel fikir | Dosya |
|---|---|---|---|
| Sezar | Klasik, yerine koyma | `C = P + k (mod 29)` | [klasik.py](kripto/klasik.py) |
| Sezar kırma | Kriptanaliz | Harf sıklığı analizi | [klasik.py](kripto/klasik.py) |
| Afin | Klasik, yerine koyma | `C = aP + b (mod 29)` | [klasik.py](kripto/klasik.py) |
| Vigenère | Klasik, çok alfabeli | Her harfe farklı kaydırma | [klasik.py](kripto/klasik.py) |
| Ray Çiti | Klasik, yer değiştirme | Zikzak yazım | [klasik.py](kripto/klasik.py) |
| SHA-256 | Özet fonksiyonu | FIPS 180-4 | [sha256.py](kripto/sha256.py) |
| AES-128/192/256, CBC | Simetrik blok şifre | FIPS 197 | [aes.py](kripto/aes.py) |
| RSA | Asimetrik: şifreleme ve imza | Çarpanlara ayırmanın zorluğu | [rsa.py](kripto/rsa.py) |
| Diffie-Hellman | Anahtar değişimi | Ayrık logaritmanın zorluğu | [diffie_hellman.py](kripto/diffie_hellman.py) |
| Miller-Rabin, genişletilmiş Öklid | Sayılar teorisi | RSA'nın altyapısı | [sayilar.py](kripto/sayilar.py) |

## Çalıştırmak

```bash
git clone https://github.com/azadaygun65-byte/kriptoloji-algoritmalari.git
cd kriptoloji-algoritmalari
python3 ornek.py                                  # tüm algoritmaların gösterimi
python3 -m unittest discover -s testler -t . -v   # testler
```

## Kullanım

```python
from kripto import klasik

sifreli = klasik.sezar_sifrele("Kriptoloji, bilgiyi gizleme ve bu gizliliği kırma bilimidir.", 3)
# Ntlşvrorml, dloılbl ılcoğöğ ağ dy ılcololil nktöç dlolölglt.

klasik.sezar_kir(sifreli)   # anahtarı bilmeden
# (3, 'Kriptoloji, bilgiyi gizleme ve bu gizliliği kırma bilimidir.')
```

```python
from kripto import rsa

acik, ozel = rsa.anahtar_uret(2048)
sifreli = rsa.sifrele("Gizli mesaj".encode(), acik)
rsa.coz(sifreli, ozel).decode()          # 'Gizli mesaj'

imza = rsa.imzala(b"100 TL gonder", ozel)
rsa.dogrula(b"900 TL gonder", imza, acik)  # False
```

## Algoritmalar birlikte nasıl çalışır?

`ornek.py` son bölümde, internetteki güvenli bağlantılara benzer bir akış kurar: ortak anahtar Diffie-Hellman ile belirlenir, mesaj AES ile şifrelenir.

```mermaid
sequenceDiagram
    actor A as Ayşe
    actor M as Mehmet
    A->>M: Açık değer: g^a mod p
    M->>A: Açık değer: g^b mod p
    Note over A,M: İkisi de g^(ab) mod p değerini hesaplar.<br/>SHA-256 özeti, AES-256 anahtarı olur.
    A->>M: IV + AES-256-CBC(mesaj)
    M->>M: Aynı anahtarla çözer
```

## Doğruluk nasıl sınandı?

- **AES:** FIPS 197 (128, 192 ve 256 bit) ve NIST SP 800-38A test vektörleri
- **SHA-256:** 0-199 byte arası her uzunlukta Python'un `hashlib` çıktısıyla karşılaştırma
- **Diffie-Hellman:** RFC 3526 grubunun güvenli asal olduğunun doğrulanması
- **Miller-Rabin:** Fermat testini kandıran Carmichael sayıları
- **Klasik şifreler:** şifrele-çöz (Sezar için tüm anahtarlar), Türkçe karakterler ve büyük/küçük harf

Testler her push'ta Python 3.9 ve 3.13 ile GitHub Actions'ta çalışır.

## Neden gerçek projede kullanılmamalı?

- **Klasik şifreler** kolayca kırılır. `sezar_kir` bunu gösterir.
- **RSA** dolgusuzdur (OAEP/PSS yok). Aynı mesaj hep aynı şifreli metni verir.
- **AES-CBC** tek başına bütünlük sağlamaz, veri fark edilmeden değiştirilebilir. Pratikte AES-GCM tercih edilir.
- **Diffie-Hellman** karşı tarafın kimliğini doğrulamaz, ortadaki adam saldırısına açıktır.
- **Yan kanal koruması yoktur.** İşlem süreleri gizli değerlere göre değişebilir.

## Lisans

[MIT](LICENSE) © 2026 Azad Aygün
