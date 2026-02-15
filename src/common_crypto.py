from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def load_private_key(path: Path, password: str | None = None):
    key_data = path.read_bytes()
    return serialization.load_pem_private_key(
        key_data,
        password=password.encode("utf-8") if password else None,
    )


def load_public_key(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


def save_private_key(path: Path, private_key, password: str | None = None) -> None:
    enc = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)


def save_public_key(path: Path, public_key) -> None:
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)


@dataclass
class SecureContainer:
    ciphertext_b64: str
    nonce_b64: str
    enc_key_b64: str
    signature_b64: str
    sender_pubkey_pem_b64: str
    meta: Dict[str, Any]

    def to_json_bytes(self) -> bytes:
        obj = {
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "enc_key_b64": self.enc_key_b64,
            "signature_b64": self.signature_b64,
            "sender_pubkey_pem_b64": self.sender_pubkey_pem_b64,
            "meta": self.meta,
        }
        return json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")

    @staticmethod
    def from_json_bytes(data: bytes) -> "SecureContainer":
        obj = json.loads(data.decode("utf-8"))
        return SecureContainer(
            ciphertext_b64=obj["ciphertext_b64"],
            nonce_b64=obj["nonce_b64"],
            enc_key_b64=obj["enc_key_b64"],
            signature_b64=obj["signature_b64"],
            sender_pubkey_pem_b64=obj["sender_pubkey_pem_b64"],
            meta=obj.get("meta", {}),
        )


def generate_rsa_keypair(bits: int = 2048):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    public_key = private_key.public_key()
    return private_key, public_key


def encrypt_and_sign(
    plaintext: bytes,
    filename: str,
    sender_private_key,
    sender_public_key,
    recipient_public_key,
) -> SecureContainer:
    # AES-256-GCM
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)  # GCM nonce must be 12 bytes
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    # RSA-OAEP encrypt AES key
    enc_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # RSA-PSS signature of ciphertext
    signature = sender_private_key.sign(
        ciphertext,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    sender_pub_pem = sender_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    meta = {
        "filename": filename,
        "cipher": "AES-256-GCM",
        "key_wrap": "RSA-OAEP-SHA256",
        "signature": "RSA-PSS-SHA256",
    }

    return SecureContainer(
        ciphertext_b64=b64e(ciphertext),
        nonce_b64=b64e(nonce),
        enc_key_b64=b64e(enc_key),
        signature_b64=b64e(signature),
        sender_pubkey_pem_b64=b64e(sender_pub_pem),
        meta=meta,
    )


def decrypt_and_verify(
    container: SecureContainer,
    recipient_private_key,
) -> tuple[bytes, bool, Dict[str, Any]]:
    ciphertext = b64d(container.ciphertext_b64)
    nonce = b64d(container.nonce_b64)
    enc_key = b64d(container.enc_key_b64)
    signature = b64d(container.signature_b64)
    sender_pub_pem = b64d(container.sender_pubkey_pem_b64)

    sender_public_key = serialization.load_pem_public_key(sender_pub_pem)

    # verify signature
    sig_ok = True
    try:
        sender_public_key.verify(
            signature,
            ciphertext,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except Exception:
        sig_ok = False

    # decrypt AES key
    aes_key = recipient_private_key.decrypt(
        enc_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # decrypt file
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)

    return plaintext, sig_ok, container.meta
