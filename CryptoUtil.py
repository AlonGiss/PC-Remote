from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

class CryptoUtils:
    def __init__(self, key: bytes):
        # AES key must be 16/24/32 bytes
        if not isinstance(key, (bytes, bytearray)) or len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16/24/32 bytes")
        self.key = bytes(key)

    def encrypt(self, data: bytes) -> bytes:
        # AES-GCM provides encryption + integrity
        nonce = get_random_bytes(12)
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        ct, tag = cipher.encrypt_and_digest(data)
        # nonce + tag + ciphertext
        return nonce + tag + ct

    def decrypt(self, data: bytes) -> bytes:
        # Split received data into nonce, tag and ciphertext
        if len(data) < 28:
            raise ValueError("Ciphertext too short")
        nonce = data[:12]
        tag = data[12:28]
        ct = data[28:]
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ct, tag)
