"""AES-128/192/256 blok şifresi (FIPS 197) ve CBC modu, sıfırdan."""

import secrets


def _carp(a, b):
    """GF(2^8) cisminde çarpma (x^8 + x^4 + x^3 + x + 1 ile indirgenir)."""
    sonuc = 0
    while b:
        if b & 1:
            sonuc ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return sonuc


def _s_kutusu_uret():
    """S-kutusu: GF(2^8)'de çarpmaya göre ters + afin dönüşüm."""
    kutu = []
    for x in range(256):
        ters = next((y for y in range(256) if _carp(x, y) == 1), 0)
        deger = 0x63
        for kaydir in range(5):
            deger ^= ((ters << kaydir) | (ters >> (8 - kaydir))) & 0xFF
        kutu.append(deger)
    return kutu


S = _s_kutusu_uret()
S_TERS = [S.index(x) for x in range(256)]


def _anahtar_genislet(anahtar):
    """Ana anahtardan her tur için 16 byte'lık bir tur anahtarı üretir."""
    nk = len(anahtar) // 4
    if len(anahtar) not in (16, 24, 32):
        raise ValueError("Anahtar 16, 24 ya da 32 byte olmalı")
    tur = nk + 6
    w = [list(anahtar[i:i + 4]) for i in range(0, len(anahtar), 4)]
    rcon = 1
    for i in range(nk, 4 * (tur + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = [S[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _carp(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = [S[b] for b in t]
        w.append([x ^ y for x, y in zip(w[i - nk], t)])
    return [sum(w[i:i + 4], []) for i in range(0, len(w), 4)]


def _xor(a, b):
    return [x ^ y for x, y in zip(a, b)]


def _satir_kaydir(d, yon=1):
    # Durum sütun sütun tutulur: d[satir + 4 * sutun]
    return [d[(i + 4 * yon * (i % 4)) % 16] for i in range(16)]


def _sutun_karistir(d, katsayilar):
    sonuc = []
    for bas in range(0, 16, 4):
        for satir in range(4):
            deger = 0
            for j in range(4):
                deger ^= _carp(d[bas + j], katsayilar[(j - satir) % 4])
            sonuc.append(deger)
    return sonuc


def blok_sifrele(blok, anahtar):
    if len(blok) != 16:
        raise ValueError("Blok 16 byte olmalı")
    turlar = _anahtar_genislet(anahtar)
    d = _xor(blok, turlar[0])
    for no, tur_anahtari in enumerate(turlar[1:], 1):
        d = _satir_kaydir([S[b] for b in d])
        if no < len(turlar) - 1:  # son turda sütun karıştırma yok
            d = _sutun_karistir(d, (2, 3, 1, 1))
        d = _xor(d, tur_anahtari)
    return bytes(d)


def blok_coz(blok, anahtar):
    if len(blok) != 16:
        raise ValueError("Blok 16 byte olmalı")
    turlar = _anahtar_genislet(anahtar)
    d = list(blok)
    for no in range(len(turlar) - 1, 0, -1):
        d = _xor(d, turlar[no])
        if no < len(turlar) - 1:
            d = _sutun_karistir(d, (14, 11, 13, 9))
        d = [S_TERS[b] for b in _satir_kaydir(d, -1)]
    return bytes(_xor(d, turlar[0]))


def cbc_sifrele(veri, anahtar, iv=None):
    """PKCS#7 dolgusu ekler, CBC ile şifreler. IV + şifreli veri döndürür."""
    iv = secrets.token_bytes(16) if iv is None else iv
    if len(iv) != 16:
        raise ValueError("IV 16 byte olmalı")
    dolgu = 16 - len(veri) % 16
    veri += bytes([dolgu]) * dolgu
    sonuc, onceki = iv, iv
    for i in range(0, len(veri), 16):
        onceki = blok_sifrele(_xor(veri[i:i + 16], onceki), anahtar)
        sonuc += onceki
    return sonuc


def cbc_coz(sifreli, anahtar):
    if len(sifreli) < 32 or len(sifreli) % 16:
        raise ValueError("Şifreli verinin uzunluğu geçersiz")
    sonuc = b""
    for i in range(16, len(sifreli), 16):
        sonuc += bytes(_xor(blok_coz(sifreli[i:i + 16], anahtar), sifreli[i - 16:i]))
    dolgu = sonuc[-1]
    if not 1 <= dolgu <= 16 or sonuc[-dolgu:] != bytes([dolgu]) * dolgu:
        raise ValueError("Dolgu geçersiz: anahtar yanlış ya da veri bozuk")
    return sonuc[:-dolgu]
