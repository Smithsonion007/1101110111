"""FastAPI interface for the Quantum Chaos encryption toolkit."""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, validator

from encryption_engine import (
    EncryptedPayload,
    decrypt_data,
    encrypt_data,
    generate_ecc_keys,
    load_private_key,
    serialize_private_key,
)

try:
    from cryptography.hazmat.primitives import serialization
except ModuleNotFoundError as exc:  # pragma: no cover - import guard
    raise ModuleNotFoundError(
        "The 'cryptography' package is required for the web interface. Install it via 'pip install cryptography'."
    ) from exc

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = BASE_DIR / "templates" / "index.html"
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="Quantum Chaos Encryption Studio",
    description=(
        "Interactively explore authenticated ECIES workflows, manage keys, and "
        "run the AURUM Codex assistant from a web interface."
    ),
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class GenerateKeysRequest(BaseModel):
    password: Optional[str] = Field(
        default=None,
        description="Optional password to encrypt the private key PEM.",
        max_length=1024,
    )


class KeypairResponse(BaseModel):
    private_key_pem: str
    public_key_pem: str


class EncryptRequest(BaseModel):
    public_key_pem: str = Field(..., description="Recipient public key in PEM format.")
    plaintext: str = Field(..., description="Plaintext message to encrypt.")
    associated_data: Optional[str] = Field(
        default=None,
        description="Optional associated data bound to the ciphertext.",
    )
    author: str = Field(
        default="web-client",
        description="Author metadata persisted alongside the payload.",
        max_length=256,
    )


class EncryptResponse(BaseModel):
    payload: Dict[str, Any]
    record: Dict[str, Any]


class DecryptRequest(BaseModel):
    private_key_pem: str = Field(..., description="Recipient private key in PEM format.")
    password: Optional[str] = Field(
        default=None, description="Password protecting the private key PEM, if any.", max_length=1024
    )
    payload: Dict[str, Any] = Field(..., description="Encrypted payload JSON structure.")
    associated_data: Optional[str] = Field(
        default=None, description="Associated data expected to match the encrypted payload."
    )

    @validator("payload")
    def ensure_required_fields(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        required_fields = {"ephemeral_public_key", "salt", "nonce", "ciphertext"}
        if not required_fields.issubset(value.keys()):
            missing = required_fields.difference(value.keys())
            raise ValueError(f"Payload is missing required fields: {', '.join(sorted(missing))}")
        return value


class DecryptResponse(BaseModel):
    plaintext: str


@app.get("/", response_class=HTMLResponse)
def render_home() -> str:
    """Serve the immersive single-page interface."""

    if not TEMPLATE_PATH.exists():
        raise HTTPException(status_code=500, detail="Interface template missing")
    return TEMPLATE_PATH.read_text(encoding="utf-8")


@app.post("/api/generate-keys", response_model=KeypairResponse)
def generate_keys(request: GenerateKeysRequest) -> KeypairResponse:
    """Generate an ECC keypair and return PEM-encoded material."""

    private_key, public_key = generate_ecc_keys()
    password_bytes = request.password.encode("utf-8") if request.password else None
    private_pem = serialize_private_key(private_key, password=password_bytes).decode("utf-8")
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    return KeypairResponse(private_key_pem=private_pem, public_key_pem=public_pem)


@app.post("/api/encrypt", response_model=EncryptResponse)
def encrypt_message(request: EncryptRequest) -> EncryptResponse:
    """Encrypt plaintext using the recipient public key and return the payload."""

    try:
        public_key = serialization.load_pem_public_key(request.public_key_pem.encode("utf-8"))
    except ValueError as exc:  # pragma: no cover - defensive guard
        raise HTTPException(status_code=400, detail="Invalid public key PEM provided") from exc

    payload = encrypt_data(public_key, request.plaintext, associated_data=request.associated_data)
    record = {
        "author": request.author,
        "encryption_timestamp": iso_timestamp(),
        "payload": asdict(payload),
    }
    return EncryptResponse(payload=asdict(payload), record=record)


@app.post("/api/decrypt", response_model=DecryptResponse)
def decrypt_message(request: DecryptRequest) -> DecryptResponse:
    """Decrypt a payload using the supplied private key and optional password."""

    password_bytes = request.password.encode("utf-8") if request.password else None
    try:
        private_key = load_private_key(request.private_key_pem.encode("utf-8"), password=password_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid private key or password") from exc

    payload = EncryptedPayload(**request.payload)
    try:
        plaintext = decrypt_data(private_key, payload, associated_data=request.associated_data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return DecryptResponse(plaintext=plaintext.decode("utf-8"))







def iso_timestamp() -> str:
    """Return an ISO 8601 timestamp for record metadata."""

    return datetime.now(timezone.utc).isoformat()


