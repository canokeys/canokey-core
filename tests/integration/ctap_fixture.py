# SPDX-License-Identifier: Apache-2.0
"""Throwaway attestation material provisioned over the real ADMIN commands."""
import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, mldsa
from cryptography.x509.oid import NameOID, ObjectIdentifier
from fido2.attestation import PackedAttestation
from fido2.webauthn import AuthenticatorData

RFC9864_ALGORITHMS = [-9, -51, -19]
DEFAULT_SM2_CURVE = -65537
DEFAULT_SM2_ALGORITHM = -65537

AAGUID = bytes.fromhex("244eb29ee0904e4981fe1f20f8d3b8f4")
AAGUID_OID = ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")
ATTESTATION_ALGORITHM = -35
ATTESTATION_KEY_BYTES = 48
# Keep the certificate larger than one short response to exercise streaming.
CERTIFICATE_PADDING_BYTES = 384


def padded_request(command, parameters, length):
    """Valid CTAP request padded by an unknown byte-string parameter.

    The requested size includes the command byte, not transport framing.
    Known fields still execute and are checked with independent crypto oracles.
    """
    from fido2 import cbor
    for padding in range(length):
        encoded = bytes([command]) + cbor.encode(parameters | {127: bytes(padding)})
        if len(encoded) == length:
            return encoded
    raise AssertionError((command, length, "request cannot fit"))


def verify_packed_attestation(result, client_hash):
    assert result[1] == "packed"
    statement = result[3]
    assert statement["alg"] == ATTESTATION_ALGORITHM and len(statement["x5c"]) == 1
    PackedAttestation().verify(statement, AuthenticatorData(result[2]), client_hash)


def provision(card):
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CanoKeys"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
        x509.NameAttribute(NameOID.COMMON_NAME, "CanoKey test attestation"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            # The FIDO extension contains a DER OCTET STRING holding the AAGUID.
            .add_extension(x509.UnrecognizedExtension(AAGUID_OID, b"\x04\x10" + AAGUID), False)
            .add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.55555.1"),
                                                     bytes(CERTIFICATE_PADDING_BYTES)), False)
            .sign(key, hashes.SHA384()).public_bytes(serialization.Encoding.DER))
    assert 528 < len(cert) <= 1152
    card.cmd("admin", 0xa4, 4, data=bytes.fromhex("f000000000"))
    card.cmd("verify admin", 0x20, data=b"123456")
    card.cmd("attestation key", 1, data=key.private_numbers().private_value.to_bytes(ATTESTATION_KEY_BYTES, "big"))
    card.cmd("attestation cert", 2, data=cert)
    def verify(result, client_hash):
        assert result[3]["x5c"] == [cert]
        verify_packed_attestation(result, client_hash)
    return verify



def verify_credential(key, message, signature):
    """Verify the selected COSE key with an independent crypto implementation."""
    if key[3] in (-49, -48, -50):
        public_type, public_bytes, signature_bytes = {
            -49: (mldsa.MLDSA65PublicKey, 1952, 3309),
            -48: (mldsa.MLDSA44PublicKey, 1312, 2420),
            -50: (mldsa.MLDSA87PublicKey, 2592, 4627),
        }[key[3]]
        assert set(key) == {1, 3, -1} and key[1] == 7 and len(key[-1]) == public_bytes
        assert len(signature) == signature_bytes
        public_type.from_public_bytes(key[-1]).verify(signature, message)
    elif key[3] == -53:
        assert key[1] == 1 and key[-1] == 7 and len(key[-2]) == 57 and len(signature) == 114
        ed448.Ed448PublicKey.from_public_bytes(key[-2]).verify(signature, message)
    elif key[3] == -19:
        assert key[1] == 1 and key[-1] == 6 and len(key[-2]) == 32 and len(signature) == 64
        ed25519.Ed25519PublicKey.from_public_bytes(key[-2]).verify(signature, message)
    elif key[3] == -9:
        assert key[1] == 2 and key[-1] == 1
        assert len(key[-2]) == len(key[-3]) == 32
        ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), b"\x04" + key[-2] + key[-3]
        ).verify(signature, message, ec.ECDSA(hashes.SHA256()))
    elif key[3] in (-35, -51):
        assert key[1] == 2 and key[-1] == 2
        assert len(key[-2]) == len(key[-3]) == 48
        ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), b"\x04" + key[-2] + key[-3]
        ).verify(signature, message, ec.ECDSA(hashes.SHA384()))
    else:
        key.verify(message, signature)

def mixed_management(call, verify_attestation, curve=DEFAULT_SM2_CURVE,
                     algorithm=DEFAULT_SM2_ALGORITHM, cycle=lambda: None):
    """Exercise mixed streamed responses. The caller owns transport-specific reset."""
    import hashlib
    from fido2 import cbor
    from fido2.ctap2.base import AuthenticatorData
    from fido2.ctap2.pin import PinProtocolV1

    rp = "otherprotocol://myfidousingwebsite.hostingprovider.net"
    challenge = hashlib.sha256(b"mixed management").digest()
    expected = []
    algorithms = [algorithm, -49, -7, -48, -50, -8, -35, -53, *RFC9864_ALGORITHMS, algorithm]
    for i, alg in enumerate(algorithms):
        result = call(1, {1: challenge, 2: {"id": rp}, 3: {"id": bytes([i])},
                          4: [{"type": "public-key", "alg": alg}],
                          6: {"thirdPartyPayment": True} | ({"largeBlobKey": True} if i < 3 else {}),
                          7: {"rk": True}})
        verify_attestation(result, challenge)
        credential = AuthenticatorData(result[2]).credential_data
        key = credential.public_key
        assert key[3] == alg
        if alg in (-49, -48, -50):
            assert set(key) == {1, 3, -1} and key[1] == 7
            assert len(key[-1]) == {-49: 1952, -48: 1312, -50: 2592}[alg]
        elif alg in (-8, -19, -53):
            expected_curve, width = (7, 57) if alg == -53 else (6, 32)
            assert set(key) == {1, 3, -1, -2} and key[1] == 1
            assert key[-1] == expected_curve and len(key[-2]) == width
        else:
            expected_curve, width = {-7: (1, 32), -9: (1, 32),
                                     -35: (2, 48), -51: (2, 48)}.get(alg, (curve, 32))
            assert set(key) == {1, 3, -1, -2, -3} and key[1] == 2
            assert key[-1] == expected_curve and len(key[-2]) == len(key[-3]) == width
        blob_key = result.get(5)
        assert (blob_key is not None) == (i < 3)
        if blob_key is not None:
            assert len(blob_key) == 32
        expected.append(({"id": credential.credential_id, "type": "public-key"}, key, blob_key))
    # Omitted and explicitly empty allow lists both discover resident keys.
    for allow in ({}, {3: []}):
        for position, i in enumerate(reversed(range(len(expected)))):
            descriptor, key, blob_key = expected[i]
            cycle()
            answer = call(2, {1: rp, 2: challenge, 4: {"largeBlobKey": True}} | allow) if position == 0 else call(8)
            assert answer[1] == descriptor and answer[4] == {"id": bytes([i])}
            assert answer.get(5) == (len(expected) if position == 0 else None)
            assert answer.get(7) == blob_key
            if key[3] != algorithm:
                verify_credential(key, answer[2] + challenge, answer[3])
    call(2, {1: rp, 2: challenge, 3: [{"id": b"unknown", "type": "public-key"}]}, status=0x2e)
    protocol = PinProtocolV1()
    public, secret = protocol.encapsulate(call(6, {1: 1, 2: 2})[1])
    pin = b"12345678"
    encrypted = protocol.encrypt(secret, pin.ljust(64, b"\0"))
    call(6, {1: 1, 2: 3, 3: public, 4: protocol.authenticate(secret, encrypted), 5: encrypted})
    hashed = protocol.encrypt(secret, hashlib.sha256(pin).digest()[:16])
    token = protocol.decrypt(secret, call(6, {1: 1, 2: 9, 3: public, 6: hashed, 9: 4})[2])
    rp_entry = call(10, {1: 2, 3: 1, 4: protocol.authenticate(token, b"\x02")})
    assert rp_entry == {3: {"id": "otherprotocol:…ingprovider.net"},
                        4: hashlib.sha256(rp.encode()).digest(), 5: 1}
    params = {1: hashlib.sha256(rp.encode()).digest()}
    begin = {1: 4, 2: params, 3: 1, 4: protocol.authenticate(token, b"\x04" + cbor.encode(params))}
    # Repeat the scan to expose stale source/cursor state after the large keys.
    for _ in range(2):
        for i, (descriptor, key, blob_key) in enumerate(expected):
            cycle()
            result = call(10, begin if i == 0 else {1: 5})
            assert result[6] == {"id": bytes([i])}
            assert result[7] == descriptor and result[8] == key
            assert result.get(9) == (len(expected) if i == 0 else None)
            assert result.get(11) == blob_key
        call(10, {1: 5}, status=0x30)
