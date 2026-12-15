"""Açık anahtarlı kriptografinin dayandığı sayılar teorisi araçları."""

import secrets


def genisletilmis_oklid(a, b):
    """a*x + b*y = ebob(a, b) eşitliğini sağlayan (ebob, x, y) döndürür."""
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        bolum, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - bolum * x1
        y0, y1 = y1, y0 - bolum * y1
    return a, x0, y0


def mod_ters(a, m):
    """a * x = 1 (mod m) olan x sayısını bulur."""
    ebob, x, _ = genisletilmis_oklid(a % m, m)
    if ebob != 1:
        raise ValueError("Modüler ters yok: sayılar aralarında asal değil")
    return x % m


def asal_mi(n, tur=40):
    """Miller-Rabin testi. Yanılma olasılığı en fazla 4^-tur."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p

    # n - 1 = d * 2^s, d tek
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(tur):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def asal_uret(bit):
    """Tam olarak `bit` uzunluğunda rastgele bir asal sayı üretir."""
    if bit < 8:
        raise ValueError("En az 8 bit olmalı")
    while True:
        # En üstteki iki bit 1: iki asalın çarpımı tam 2*bit uzunluğunda olur.
        aday = secrets.randbits(bit) | (3 << (bit - 2)) | 1
        if asal_mi(aday):
            return aday
