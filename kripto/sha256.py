"""SHA-256 özet fonksiyonu (FIPS 180-4), sıfırdan."""

from math import isqrt

MASKE = 0xFFFFFFFF


def _ilk_asallar(adet):
    asallar = []
    aday = 2
    while len(asallar) < adet:
        if all(aday % p for p in asallar):
            asallar.append(aday)
        aday += 1
    return asallar


def _kup_kok(n):
    """Tam sayı küp kök (aşağı yuvarlanmış)."""
    alt, ust = 0, 1 << (n.bit_length() // 3 + 1)
    while alt < ust:
        orta = (alt + ust + 1) // 2
        if orta ** 3 <= n:
            alt = orta
        else:
            ust = orta - 1
    return alt


# Sabitler rastgele değildir: ilk asalların karekök ve küp köklerinin
# kesirli kısımlarının ilk 32 bitidir.
_ASALLAR = _ilk_asallar(64)
H0 = [isqrt(p << 64) & MASKE for p in _ASALLAR[:8]]
K = [_kup_kok(p << 96) & MASKE for p in _ASALLAR]


def _sag_dondur(x, n):
    return ((x >> n) | (x << (32 - n))) & MASKE


def sha256(veri):
    """bytes alır, 64 haneli onaltılık özet döndürür."""
    # Dolgu: 1 biti, sıfırlar ve sonda 64 bitlik mesaj uzunluğu
    dolgu = b"\x80" + b"\x00" * ((55 - len(veri)) % 64)
    mesaj = veri + dolgu + (len(veri) * 8).to_bytes(8, "big")

    h = H0[:]
    for bas in range(0, len(mesaj), 64):
        blok = mesaj[bas:bas + 64]
        w = [int.from_bytes(blok[i:i + 4], "big") for i in range(0, 64, 4)]
        for i in range(16, 64):
            s0 = _sag_dondur(w[i-15], 7) ^ _sag_dondur(w[i-15], 18) ^ (w[i-15] >> 3)
            s1 = _sag_dondur(w[i-2], 17) ^ _sag_dondur(w[i-2], 19) ^ (w[i-2] >> 10)
            w.append((w[i-16] + s0 + w[i-7] + s1) & MASKE)

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            s1 = _sag_dondur(e, 6) ^ _sag_dondur(e, 11) ^ _sag_dondur(e, 25)
            secim = (e & f) ^ (~e & g)
            t1 = (hh + s1 + secim + K[i] + w[i]) & MASKE
            s0 = _sag_dondur(a, 2) ^ _sag_dondur(a, 13) ^ _sag_dondur(a, 22)
            cogunluk = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + cogunluk) & MASKE
            a, b, c, d, e, f, g, hh = (t1 + t2) & MASKE, a, b, c, (d + t1) & MASKE, e, f, g

        h = [(x + y) & MASKE for x, y in zip(h, (a, b, c, d, e, f, g, hh))]

    return "".join(f"{x:08x}" for x in h)
