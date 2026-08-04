from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SHA256 = hashlib.sha256

def sha256_hex(data: bytes) -> str:
    return SHA256(data).hexdigest()

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def load_private_key_pem(path: Path) -> ec.EllipticCurvePrivateKey:
    data = path.read_bytes()
    return serialization.load_pem_private_key(data, password=None)

def load_public_key_pem(path: Path) -> ec.EllipticCurvePublicKey:
    data = path.read_bytes()
    return serialization.load_pem_public_key(data)

def save_private_key_pem(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

def save_public_key_pem(key: ec.EllipticCurvePublicKey, path: Path) -> None:
    path.write_bytes(
        key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

def generate_ecdsa_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()

def sign_ecdsa_p256(private_key: ec.EllipticCurvePrivateKey, msg: bytes) -> bytes:
    return private_key.sign(msg, ec.ECDSA(hashes.SHA256()))

def verify_ecdsa_p256(public_key: ec.EllipticCurvePublicKey, msg: bytes, sig: bytes) -> bool:
    try:
        public_key.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
