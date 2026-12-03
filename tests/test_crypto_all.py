import base64

import pytest
from nacl.exceptions import CryptoError

from client.keystore import check_known, load_or_create, trust_key
from common.crypto import (
    KEEP,
    ROTATE_AFTER,
    PeerSession,
    decrypt,
    encrypt,
    fingerprint,
    generate_keypair,
    pub_from_str,
    pub_to_str,
)
from common.protocol import MAX_SIZE, pack


def test_keypair_si_serializare():
    priv, pub = generate_keypair()
    restored = pub_from_str(pub_to_str(pub))
    assert bytes(restored) == bytes(pub)
    assert len(bytes(priv)) == 32


def test_encrypt_decrypt_si_integritate():
    a_priv, a_pub = generate_keypair()
    b_priv, b_pub = generate_keypair()

    ct = encrypt("Mesaj secret 123!", a_priv, b_pub)
    assert "Mesaj secret" not in ct
    assert decrypt(ct, b_priv, a_pub) == "Mesaj secret 123!"

    # Modificarea unui singur bit trebuie sa arunce CryptoError
    raw = bytearray(base64.b64decode(ct))
    raw[-1] ^= 1
    tampered = base64.b64encode(bytes(raw)).decode("ascii")
    with pytest.raises(CryptoError):
        decrypt(tampered, b_priv, a_pub)


def test_fingerprint_format():
    _, pub = generate_keypair()
    fp = fingerprint(pub)
    parts = fp.split("-")
    assert len(parts) == 8
    assert all(len(p) == 4 for p in parts)


def test_keystore_tofu_si_mitm(tmp_path):
    priv = load_or_create("ana", base_dir=tmp_path)
    assert bytes(load_or_create("ana", base_dir=tmp_path)) == bytes(priv)

    _, bob_pub1 = generate_keypair()
    _, bob_pub2 = generate_keypair()
    k1 = pub_to_str(bob_pub1)
    k2 = pub_to_str(bob_pub2)

    assert check_known("ana", "bob", k1, base_dir=tmp_path) == "new"
    assert check_known("ana", "bob", k1, base_dir=tmp_path) == "same"
    # Cheie diferita -> detectie MITM
    assert check_known("ana", "bob", k2, base_dir=tmp_path) == "changed"
    # Acceptare explicita cu /trust
    trust_key("ana", "bob", k2, base_dir=tmp_path)
    assert check_known("ana", "bob", k2, base_dir=tmp_path) == "same"


def test_forward_secrecy_si_rotire():
    a_priv, a_pub = generate_keypair()
    b_priv, b_pub = generate_keypair()
    a = PeerSession(a_priv, b_pub)
    b = PeerSession(b_priv, a_pub)

    # Handshake
    assert b.accept(a.new_ephemeral()) is True
    assert a.accept(b.new_ephemeral()) is True
    assert a.ready() and b.ready()

    ct1 = a.encrypt("primul mesaj")
    assert ct1.startswith("fs1:")
    assert b.decrypt(ct1) == "primul mesaj"

    # Rotire automata dupa ROTATE_AFTER mesaje
    for _ in range(ROTATE_AFTER):
        a.encrypt("ping")
    assert a.needs_rotation()

    # Stergerea cheilor vechi dupa KEEP rotiri (forward secrecy)
    for _ in range(KEEP):
        b.accept(a.new_ephemeral())
        a.accept(b.new_ephemeral())

    with pytest.raises(ValueError):
        b.decrypt(ct1)


def test_protocol_limita_dimensiune():
    data = pack({"type": "PING"})
    assert len(data) > 4
    with pytest.raises(ValueError):
        pack({"data": "x" * (MAX_SIZE + 10)})