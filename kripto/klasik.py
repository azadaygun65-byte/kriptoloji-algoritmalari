"""Klasik şifreler: Sezar, Afin, Vigenère ve Ray Çiti.

29 harfli Türk alfabesiyle çalışır. Büyük/küçük harf korunur; alfabede
olmayan karakterler (boşluk, rakam, q, w, x) olduğu gibi bırakılır.
"""

from math import gcd, log

BUYUK = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ"
KUCUK = "abcçdefgğhıijklmnoöprsştuüvyz"
N = len(BUYUK)

# Türkçede harflerin yaklaşık görülme sıklığı (%), alfabe sırasıyla.
SIKLIK = [
    11.92, 2.84, 0.96, 1.16, 4.71, 8.91, 0.46, 1.25, 1.13, 1.21, 5.11, 8.60,
    0.03, 4.68, 5.92, 3.75, 7.49, 2.48, 0.78, 0.89, 6.72, 3.01, 1.78, 3.31,
    3.24, 1.85, 0.96, 3.34, 1.50,
]


def _harf_donustur(metin, islem):
    """Her harfin alfabedeki sırasına `islem` uygular."""
    sonuc = []
    for harf in metin:
        for alfabe in (BUYUK, KUCUK):
            if harf in alfabe:
                harf = alfabe[islem(alfabe.index(harf)) % N]
                break
        sonuc.append(harf)
    return "".join(sonuc)


# --- Sezar: C = P + k (mod 29) ---

def sezar_sifrele(metin, kaydirma):
    return _harf_donustur(metin, lambda x: x + kaydirma)


def sezar_coz(metin, kaydirma):
    return sezar_sifrele(metin, -kaydirma)


def sezar_kir(sifreli):
    """Anahtarı bilmeden, harf sıklığı analiziyle kırar: (kaydırma, metin).

    29 anahtarın hepsini dener ve Türkçe olma olasılığı en yüksek metni seçer
    (harf sıklıklarının log-olabilirliği). Çok kısa metinlerde yanılabilir.
    """
    def puan(metin):
        return sum(
            (metin.count(b) + metin.count(k)) * log(s)
            for b, k, s in zip(BUYUK, KUCUK, SIKLIK)
        )

    en_iyi = max(range(N), key=lambda k: puan(sezar_coz(sifreli, k)))
    return en_iyi, sezar_coz(sifreli, en_iyi)


# --- Afin: C = a*P + b (mod 29) ---

def _afin_kontrol(a):
    if gcd(a, N) != 1:
        raise ValueError(f"a ile {N} aralarında asal olmalı")


def afin_sifrele(metin, a, b):
    _afin_kontrol(a)
    return _harf_donustur(metin, lambda x: a * x + b)


def afin_coz(metin, a, b):
    _afin_kontrol(a)
    # Fermat'nın küçük teoremi: 29 asal olduğu için a^-1 = a^27 (mod 29)
    ters = pow(a, N - 2, N)
    return _harf_donustur(metin, lambda y: ters * (y - b))


# --- Vigenère: her harf, anahtarın sıradaki harfi kadar kaydırılır ---

def _vigenere(metin, anahtar, yon):
    kaydirmalar = []
    for harf in anahtar:
        if harf in BUYUK:
            kaydirmalar.append(BUYUK.index(harf))
        elif harf in KUCUK:
            kaydirmalar.append(KUCUK.index(harf))
        else:
            raise ValueError("Anahtar yalnızca Türk alfabesindeki harflerden oluşmalı")
    if not kaydirmalar:
        raise ValueError("Anahtar boş olamaz")

    sonuc, sira = [], 0
    for harf in metin:
        if harf in BUYUK or harf in KUCUK:
            harf = sezar_sifrele(harf, yon * kaydirmalar[sira % len(kaydirmalar)])
            sira += 1
        sonuc.append(harf)
    return "".join(sonuc)


def vigenere_sifrele(metin, anahtar):
    return _vigenere(metin, anahtar, 1)


def vigenere_coz(metin, anahtar):
    return _vigenere(metin, anahtar, -1)


# --- Ray Çiti: harfler değişmez, zikzak çizilerek yerleri değişir ---

def _ray_sirasi(uzunluk, ray):
    if ray < 2:
        raise ValueError("Ray sayısı en az 2 olmalı")
    periyot = 2 * (ray - 1)
    satir = lambda i: min(i % periyot, periyot - i % periyot)
    return sorted(range(uzunluk), key=satir)


def ray_citi_sifrele(metin, ray):
    return "".join(metin[i] for i in _ray_sirasi(len(metin), ray))


def ray_citi_coz(metin, ray):
    sonuc = [""] * len(metin)
    for harf, konum in zip(metin, _ray_sirasi(len(metin), ray)):
        sonuc[konum] = harf
    return "".join(sonuc)
