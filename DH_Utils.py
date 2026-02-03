import secrets
import hashlib

# RFC 3526 Group 14 (2048-bit Diffie-Hellman prime)
P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)

P = int(P_HEX, 16)
G = 2

def dh_generate_private() -> int:
    # Generate random private exponent
    return secrets.randbits(256)

def dh_generate_public(priv: int) -> int:
    # Compute public value: g^priv mod p
    return pow(G, priv, P)

def dh_compute_shared(their_pub: int, priv: int) -> int:
    # Basic validation against invalid public keys
    if their_pub <= 1 or their_pub >= P - 1:
        raise ValueError("Invalid DH public key")
    # Compute shared secret
    return pow(their_pub, priv, P)

def derive_aes_key(shared_int: int) -> bytes:
    # Derive a fixed 32-byte AES key from the shared secret
    shared_bytes = shared_int.to_bytes(
        (shared_int.bit_length() + 7) // 8, "big"
    )
    return hashlib.sha256(shared_bytes).digest()
