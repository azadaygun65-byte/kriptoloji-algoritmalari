import hashlib
import unittest

from kripto import aes, diffie_hellman as dh, klasik, rsa, sayilar
from kripto.sha256 import sha256

METIN = "Pijamalı hasta yağız şoföre çabucak güvendi. IĞDIR, İzmir 2026 qwx!"


class KlasikTestleri(unittest.TestCase):
    def test_sezar(self):
        self.assertEqual(klasik.sezar_sifrele("ABC xyz", 3), "ÇDE xbc")
        for k in range(-30, 31):
            self.assertEqual(klasik.sezar_coz(klasik.sezar_sifrele(METIN, k), k), METIN)

    def test_sezar_kirma(self):
        metinler = [
            "Kriptoloji, bilgiyi gizleme ve bu gizliliği kırma bilimidir.",
            "Yarın sabah erkenden yola çıkıp akşama kadar orada olacağız.",
            "Bu mesajı okuyan kişi anahtarı bilmeden şifreyi çözebilir mi?",
        ]
        for metin in metinler:
            for k in range(klasik.N):
                self.assertEqual(klasik.sezar_kir(klasik.sezar_sifrele(metin, k)), (k, metin))

    def test_afin(self):
        for a in range(1, klasik.N):
            self.assertEqual(klasik.afin_coz(klasik.afin_sifrele(METIN, a, 8), a, 8), METIN)
        with self.assertRaises(ValueError):
            klasik.afin_sifrele(METIN, 29, 3)

    def test_vigenere(self):
        self.assertEqual(klasik.vigenere_sifrele("AAAA", "ABC"), "ABCA")
        self.assertEqual(klasik.vigenere_coz(klasik.vigenere_sifrele(METIN, "Gizli"), "Gizli"), METIN)
        for hatali in ("", "abc1"):
            with self.assertRaises(ValueError):
                klasik.vigenere_sifrele(METIN, hatali)

    def test_ray_citi(self):
        self.assertEqual(klasik.ray_citi_sifrele("WEAREDISCOVEREDFLEEATONCE", 3), "WECRLTEERDSOEEFEAOCAIVDEN")
        for ray in range(2, 100):
            self.assertEqual(klasik.ray_citi_coz(klasik.ray_citi_sifrele(METIN, ray), ray), METIN)


class SayiTestleri(unittest.TestCase):
    def test_mod_ters(self):
        self.assertEqual(sayilar.mod_ters(17, 3120), 2753)
        with self.assertRaises(ValueError):
            sayilar.mod_ters(6, 9)

    def test_asallik(self):
        kucuk = [n for n in range(60) if sayilar.asal_mi(n)]
        self.assertEqual(kucuk, [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59])
        self.assertTrue(sayilar.asal_mi(2**127 - 1))
        # Carmichael sayıları basit Fermat testini kandırır, Miller-Rabin'i kandıramaz.
        self.assertFalse(any(sayilar.asal_mi(n) for n in (561, 1105, 1729, 2465, 101957401)))
        self.assertEqual(sayilar.asal_uret(128).bit_length(), 128)


class Sha256Testleri(unittest.TestCase):
    def test_hashlib_ile_ayni(self):
        # Dolgunun tüm sınır durumlarını kapsayan uzunluklar
        for uzunluk in range(200):
            veri = bytes(i % 251 for i in range(uzunluk))
            self.assertEqual(sha256(veri), hashlib.sha256(veri).hexdigest())


class AesTestleri(unittest.TestCase):
    def test_fips197_vektorleri(self):
        blok = bytes.fromhex("00112233445566778899aabbccddeeff")
        beklenen = {
            16: "69c4e0d86a7b0430d8cdb78070b4c55a",
            24: "dda97ca4864cdfe06eaf70a0ec0d7191",
            32: "8ea2b7ca516745bfeafc49904b496089",
        }
        for boy, sonuc in beklenen.items():
            anahtar = bytes(range(boy))
            self.assertEqual(aes.blok_sifrele(blok, anahtar).hex(), sonuc)
            self.assertEqual(aes.blok_coz(bytes.fromhex(sonuc), anahtar), blok)

    def test_cbc_nist_vektoru(self):
        # NIST SP 800-38A, F.2.1 (ilk blok)
        anahtar = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        veri = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        sonuc = aes.cbc_sifrele(veri, anahtar, iv=bytes(range(16)))
        self.assertEqual(sonuc[16:32].hex(), "7649abac8119b246cee98e9b12e9197d")

    def test_cbc_gidis_donus(self):
        anahtar = bytes(range(32))
        for uzunluk in range(50):
            veri = bytes(uzunluk)
            self.assertEqual(aes.cbc_coz(aes.cbc_sifrele(veri, anahtar), anahtar), veri)
        # Rastgele IV: aynı mesaj her seferinde farklı görünür.
        self.assertNotEqual(aes.cbc_sifrele(b"ayni", anahtar), aes.cbc_sifrele(b"ayni", anahtar))

    def test_hatali_girdi(self):
        with self.assertRaises(ValueError):
            aes.blok_sifrele(bytes(16), bytes(15))
        with self.assertRaises(ValueError):
            aes.cbc_coz(bytes(17), bytes(16))


class RsaTestleri(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.acik, cls.ozel = rsa.anahtar_uret(1024)

    def test_sifreleme(self):
        self.assertEqual(self.acik.n.bit_length(), 1024)
        for mesaj in (b"", b"\x00\x00sifir", "Gizli şifre 🔐".encode()):
            self.assertEqual(rsa.coz(rsa.sifrele(mesaj, self.acik), self.ozel), mesaj)
        with self.assertRaises(ValueError):
            rsa.sifrele(bytes(200), self.acik)

    def test_imza(self):
        imza = rsa.imzala(b"100 TL gonder", self.ozel)
        self.assertTrue(rsa.dogrula(b"100 TL gonder", imza, self.acik))
        self.assertFalse(rsa.dogrula(b"900 TL gonder", imza, self.acik))
        self.assertFalse(rsa.dogrula(b"100 TL gonder", imza + 1, self.acik))


class DiffieHellmanTestleri(unittest.TestCase):
    def test_grup_gecerli(self):
        # P güvenli asal olmalı: hem P hem (P-1)/2 asal
        self.assertEqual(dh.P.bit_length(), 2048)
        self.assertTrue(sayilar.asal_mi(dh.P, 5) and sayilar.asal_mi((dh.P - 1) // 2, 5))

    def test_ortak_anahtar(self):
        a_gizli, a_acik = dh.anahtar_uret()
        b_gizli, b_acik = dh.anahtar_uret()
        anahtar = dh.ortak_anahtar(a_gizli, b_acik)
        self.assertEqual(anahtar, dh.ortak_anahtar(b_gizli, a_acik))
        self.assertEqual(len(anahtar), 32)
        for kotu in (0, 1, dh.P - 1, dh.P):
            with self.assertRaises(ValueError):
                dh.ortak_anahtar(a_gizli, kotu)


if __name__ == "__main__":
    unittest.main()
