"""RSA: anahtar üretimi, şifreleme ve dijital imza (ders kitabı sürümü).

Gerçek RSA, OAEP ve PSS gibi dolgular kullanır. Buradaki sürümde aynı mesaj
her zaman aynı şifreli metni verir, bu yüzden gerçek veride kullanılmamalıdır.
"""

from collections import namedtuple

from .sayilar import asal_uret, mod_ters
from .sha256 import sha256

AcikAnahtar = namedtuple("AcikAnahtar", "n e")
OzelAnahtar = namedtuple("OzelAnahtar", "n d")


def anahtar_uret(bit=2048):
    """(açık anahtar, özel anahtar) çifti üretir."""
    if bit < 512 or bit % 2:
        raise ValueError("Anahtar uzunluğu en az 512 ve çift olmalı")
    e = 65537
    while True:
        p, q = asal_uret(bit // 2), asal_uret(bit // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:  # e asal: phi'yi bölmüyorsa aralarında asallar
            n = p * q
            return AcikAnahtar(n, e), OzelAnahtar(n, mod_ters(e, phi))


def sifrele(mesaj, acik):
    """c = m^e mod n"""
    # Baştaki 0x01, mesajın başındaki sıfır byte'ların kaybolmasını önler.
    m = int.from_bytes(b"\x01" + mesaj, "big")
    if m >= acik.n:
        raise ValueError("Mesaj bu anahtar için çok uzun")
    return pow(m, acik.e, acik.n)


def coz(sifreli, ozel):
    """m = c^d mod n"""
    m = pow(sifreli, ozel.d, ozel.n)
    veri = m.to_bytes((m.bit_length() + 7) // 8, "big")
    if veri[:1] != b"\x01":
        raise ValueError("Çözülemedi: anahtar yanlış ya da veri bozuk")
    return veri[1:]


def imzala(mesaj, ozel):
    """Mesajın SHA-256 özetini özel anahtarla imzalar."""
    return pow(int(sha256(mesaj), 16), ozel.d, ozel.n)


def dogrula(mesaj, imza, acik):
    return 0 <= imza < acik.n and pow(imza, acik.e, acik.n) == int(sha256(mesaj), 16)
