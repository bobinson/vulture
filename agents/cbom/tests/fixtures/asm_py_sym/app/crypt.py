import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def digest(data):
    return hashlib.sha256(data).hexdigest()


def new_key():
    return AESGCM.generate_key(bit_length=128)
