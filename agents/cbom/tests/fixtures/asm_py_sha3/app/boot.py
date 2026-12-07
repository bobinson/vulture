import hashlib


def image_digest(image):
    return hashlib.sha3_384(image).digest()
