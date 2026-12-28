"""Tiny AES facade so fixtures need only `cryptography`."""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AES:
    MODE_ECB, MODE_GCM, MODE_CFB = "ecb", "gcm", "cfb"

    def __init__(self, key, mode, nonce=None, iv=None):
        self.key, self.mode, self.nonce, self.iv, self.tag = key, mode, nonce, iv, b""

    @classmethod
    def new(cls, key, mode, nonce=None, iv=None, segment_size=None):
        return cls(key, mode, nonce, iv)

    def encrypt(self, data):
        if self.mode == self.MODE_GCM:
            sealed = AESGCM(self.key).encrypt(self.nonce, data, None)
            self.tag = sealed[-16:]
            return sealed[:-16]
        if self.mode == self.MODE_ECB:
            ctx = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
            return ctx.update(data) + ctx.finalize()
        out, previous = b"", self.iv
        for i in range(0, len(data), 16):
            ctx = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
            block = bytes(a ^ b for a, b in zip(data[i:i + 16], ctx.update(previous)))
            out, previous = out + block, block
        return out

    def digest(self):
        return self.tag
