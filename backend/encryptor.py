import base64
import json
import os
from pathlib import Path
from typing import Any, Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from database import export_config_dict

SECRET_KEY = b"AF_TUNNEL_ULTRA_SECURE_KEY_2026!"  # Exact 32 bytes
OUTPUT_ENC_PATH = Path(__file__).resolve().parent / "data.enc"


def compile_and_encrypt() -> Dict[str, Any]:
    """Exports SQLite servers & hosts and encrypts them using ultra_encrypt.py logic."""
    data = export_config_dict()
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")

    aesgcm = AESGCM(SECRET_KEY)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    encoded = base64.b64encode(nonce + ciphertext)

    with open(OUTPUT_ENC_PATH, "wb") as f:
        f.write(encoded)

    server_count = sum(len(v) for v in data["servers"].values())
    host_count = sum(len(v) for v in data["hosts"].values())

    return {
        "status": "compiled",
        "servers": server_count,
        "hosts": host_count,
        "bytes": len(encoded),
        "path": str(OUTPUT_ENC_PATH),
    }
