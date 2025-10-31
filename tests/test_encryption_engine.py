import base64
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from encryption_engine import (
    EncryptedPayload,
    decrypt_data,
    encrypt_data,
    generate_ecc_keys,
    load_encrypted_file,
    load_private_key,
    main,
    save_encrypted_file,
    serialize_private_key,
)


@pytest.mark.parametrize("associated_data", [None, "audit:123"])
def test_encrypt_decrypt_round_trip(associated_data):
    private_key, public_key = generate_ecc_keys()
    payload = encrypt_data(public_key, "classified payload", associated_data=associated_data)

    decrypted = decrypt_data(private_key, payload)
    assert decrypted == b"classified payload"
    if associated_data:
        assert payload.associated_data == associated_data
    else:
        assert payload.associated_data is None


def test_encrypt_detects_ciphertext_tampering():
    private_key, public_key = generate_ecc_keys()
    payload = encrypt_data(public_key, "sensitive")

    raw_cipher = bytearray(base64.b64decode(payload.ciphertext))
    raw_cipher[0] ^= 0x01
    tampered = EncryptedPayload(
        ephemeral_public_key=payload.ephemeral_public_key,
        salt=payload.salt,
        nonce=payload.nonce,
        ciphertext=base64.b64encode(bytes(raw_cipher)).decode("utf-8"),
        associated_data=payload.associated_data,
    )

    with pytest.raises(ValueError):
        decrypt_data(private_key, tampered)


def test_save_and_load_round_trip(tmp_path):
    private_key, public_key = generate_ecc_keys()
    payload = encrypt_data(public_key, "persist me", associated_data="meta")
    out_file = tmp_path / "bundle.json"

    save_encrypted_file(payload, author="QA", filename=str(out_file))

    record = load_encrypted_file(out_file)
    assert record["author"] == "QA"
    assert "encryption_timestamp" in record
    rehydrated = EncryptedPayload(**record["payload"])
    plaintext = decrypt_data(private_key, rehydrated)
    assert plaintext == b"persist me"


def test_payload_json_conversion():
    payload = EncryptedPayload(
        ephemeral_public_key="AAEC",
        salt="AA==",
        nonce="AA==",
        ciphertext="AA==",
        associated_data=None,
    )
    encoded = payload.to_json()
    decoded = EncryptedPayload.from_json(encoded)
    assert decoded == payload


def test_cli_end_to_end(tmp_path, capsys):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    bundle_path = tmp_path / "cipher.json"

    # Generate key material via CLI
    exit_code = main(
        [
            "generate-keys",
            "--private-out",
            str(private_path),
            "--public-out",
            str(public_path),
            "--password",
            "passphrase",
        ]
    )
    assert exit_code == 0
    assert private_path.exists() and public_path.exists()

    # Encrypt via CLI
    exit_code = main(
        [
            "encrypt",
            "--public-key",
            str(public_path),
            "--plaintext",
            "CLI managed secret",
            "--aad",
            "cli-test",
            "--out",
            str(bundle_path),
        ]
    )
    assert exit_code == 0
    record = load_encrypted_file(bundle_path)
    assert record["payload"]["associated_data"] == "cli-test"

    # Decrypt via CLI
    exit_code = main(
        [
            "decrypt",
            "--private-key",
            str(private_path),
            "--password",
            "passphrase",
            "--input",
            str(bundle_path),
        ]
    )
    assert exit_code == 0
    output = capsys.readouterr().out.strip()
    assert output == "CLI managed secret"

    # Load password-protected private key using the helper
    pem_bytes = Path(private_path).read_bytes()
    recovered_key = load_private_key(pem_bytes, b"passphrase")
    payload = EncryptedPayload(**record["payload"])
    decrypted = decrypt_data(recovered_key, payload)
    assert decrypted == b"CLI managed secret"


def test_serialize_private_key_round_trip():
    private_key, _ = generate_ecc_keys()
    pem_bytes = serialize_private_key(private_key, b"secret")
    recovered = load_private_key(pem_bytes, b"secret")
    assert recovered.private_numbers() == private_key.private_numbers()
