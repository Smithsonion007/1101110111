from typing import Dict

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("cryptography")

from fastapi.testclient import TestClient

from webapp.main import app


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def test_homepage_serves_interface(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "Quantum Chaos Encryption Studio" in response.text
    assert "Launch Workbench" in response.text


def test_round_trip_encryption_flow(client: TestClient) -> None:
    key_response = client.post("/api/generate-keys", json={"password": "top-secret"})
    assert key_response.status_code == 200
    keys = key_response.json()
    assert "PRIVATE KEY" in keys["private_key_pem"]
    assert "PUBLIC KEY" in keys["public_key_pem"]

    encrypt_payload: Dict[str, str] = {
        "public_key_pem": keys["public_key_pem"],
        "plaintext": "Launch artifact",
        "associated_data": "build:42",
        "author": "pytest",
    }
    encrypt_response = client.post("/api/encrypt", json=encrypt_payload)
    assert encrypt_response.status_code == 200
    body = encrypt_response.json()
    payload = body["payload"]

    decrypt_payload = {
        "private_key_pem": keys["private_key_pem"],
        "password": "top-secret",
        "associated_data": "build:42",
        "payload": payload,
    }
    decrypt_response = client.post("/api/decrypt", json=decrypt_payload)
    assert decrypt_response.status_code == 200
    assert decrypt_response.json()["plaintext"] == "Launch artifact"


def test_invalid_payload_validator(client: TestClient) -> None:
    key_response = client.post("/api/generate-keys", json={})
    keys = key_response.json()

    broken_payload = {
        "public_key_pem": keys["public_key_pem"],
        "plaintext": "data",
    }
    encrypt_response = client.post("/api/encrypt", json=broken_payload)
    # Encryption succeeds; now tamper with payload to trigger validator
    payload = encrypt_response.json()["payload"]
    payload.pop("nonce")

    decrypt_payload = {
        "private_key_pem": keys["private_key_pem"],
        "payload": payload,
    }
    response = client.post("/api/decrypt", json=decrypt_payload)
    assert response.status_code == 422
