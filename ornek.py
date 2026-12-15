"""Tüm algoritmaların kısa gösterimi: python3 ornek.py"""

from kripto import aes, diffie_hellman as dh, klasik, rsa
from kripto.sha256 import sha256


def baslik(metin):
    print(f"\n=== {metin} ===")


mesaj = "Kriptoloji, bilgiyi gizleme ve bu gizliliği kırma bilimidir."
print("Mesaj:", mesaj)

baslik("Sezar (kaydırma 3)")
sifreli = klasik.sezar_sifrele(mesaj, 3)
print("Şifreli:", sifreli)
anahtar, kirilan = klasik.sezar_kir(sifreli)
print(f"Anahtarsız kırıldı (kaydırma {anahtar}):", kirilan)

baslik("Afin (a=5, b=8)")
print("Şifreli:", klasik.afin_sifrele(mesaj, 5, 8))

baslik("Vigenère (anahtar: GİZLİ)")
print("Şifreli:", klasik.vigenere_sifrele(mesaj, "GİZLİ"))

baslik("Ray Çiti (3 ray)")
print("Şifreli:", klasik.ray_citi_sifrele(mesaj, 3))

baslik("SHA-256")
print("Özet   :", sha256(mesaj.encode()))
print("1 harf :", sha256(mesaj.replace("K", "k", 1).encode()), "(tamamen değişti)")

baslik("RSA-1024: şifreleme ve imza")
acik, ozel = rsa.anahtar_uret(1024)
c = rsa.sifrele(mesaj.encode(), acik)
print("Şifreli:", hex(c)[:50] + "...")
print("Çözülen:", rsa.coz(c, ozel).decode())
imza = rsa.imzala(mesaj.encode(), ozel)
print("İmza geçerli mi?", rsa.dogrula(mesaj.encode(), imza, acik))
print("Mesaj değişirse?", rsa.dogrula(b"sahte mesaj", imza, acik))

baslik("Diffie-Hellman + AES-256: Ayşe, Mehmet'e mesaj gönderiyor")
ayse_gizli, ayse_acik = dh.anahtar_uret()
mehmet_gizli, mehmet_acik = dh.anahtar_uret()
ayse_anahtar = dh.ortak_anahtar(ayse_gizli, mehmet_acik)
mehmet_anahtar = dh.ortak_anahtar(mehmet_gizli, ayse_acik)
print("Anahtarlar aynı mı?", ayse_anahtar == mehmet_anahtar)
paket = aes.cbc_sifrele(mesaj.encode(), ayse_anahtar)
print("Hatta giden:", paket.hex()[:50] + "...")
print("Mehmet okudu:", aes.cbc_coz(paket, mehmet_anahtar).decode())
