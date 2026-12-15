"""Diffie-Hellman anahtar değişimi (RFC 3526, 2048 bitlik grup 14).

İki taraf, herkesin dinlediği bir hat üzerinden ortak bir gizli anahtarda
anlaşır. Kimlik doğrulaması yoktur: tek başına ortadaki adam saldırısına açıktır.
"""

import secrets

from .sha256 import sha256

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
G = 2


def anahtar_uret():
    """(gizli, açık) değerleri üretir. Yalnızca açık olan karşıya gönderilir."""
    gizli = secrets.randbelow(P - 3) + 2
    return gizli, pow(G, gizli, P)


def ortak_anahtar(gizli, karsi_acik):
    """İki tarafta da aynı çıkan 32 byte'lık anahtar (AES-256 için uygun)."""
    if not 2 <= karsi_acik <= P - 2:
        raise ValueError("Karşı tarafın açık değeri geçersiz")
    ortak = pow(karsi_acik, gizli, P)
    return bytes.fromhex(sha256(ortak.to_bytes(256, "big")))
