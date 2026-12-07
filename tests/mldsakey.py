"""
Tests for composite ML-DSA keys.

The ``mldsa44_ed25519*`` key fixtures are OpenSSH's own test keys (generated
by its ``ssh-keygen``; see ``regress/unittests/sshkey/testdata`` there), and
``mldsa44_ed25519-composite-sigs.json`` is the
``draft-ietf-lamps-pq-composite-sigs`` test vector OpenSSH tests its
implementation against (``regress/unittests/crypto/testdata``).
"""

import base64
import json

from pytest import fixture, mark, raises

from paramiko import (
    Ed25519Key,
    Message,
    MLDSA44Ed25519Key,
    PKey,
    PublicBlob,
    Transport,
)
from paramiko.ssh_exception import PasswordRequiredException, SSHException

from ._loop import LoopSocket
from ._util import _support, server

pytestmark = mark.skipif(
    not MLDSA44Ed25519Key.is_available(),
    reason="cryptography/backend lacks ML-DSA support",
)

KEY = _support("mldsa44_ed25519.key")
PASSPHRASED_KEY = _support("mldsa44_ed25519-passphrased.key")
PASSPHRASE = "mekmitasdigoat"
CERT = _support("mldsa44_ed25519.key-cert.pub")
# What OpenSSH's ssh-keygen -l says
FINGERPRINT = "SHA256:PwdCORll4fc1VZuqA0RN3k0MLS16G7vc0KffRBzIiHw"


def _blob_from_file(path):
    with open(path) as fd:
        return base64.b64decode(fd.read().split()[1])


def _public_key_message(public_bytes):
    m = Message()
    m.add_string("ssh-mldsa44-ed25519")
    m.add_string(public_bytes)
    return m.asbytes()


def _signature(blob, name="ssh-mldsa44-ed25519"):
    m = Message()
    m.add_string(name)
    m.add_string(blob)
    m.rewind()
    return m


def _signature_blob(key):
    sig = key.sign_ssh_data(b"data")
    sig.rewind()
    sig.get_text()
    return sig.get_binary()


@fixture(scope="module", name="key")
def _key():
    return MLDSA44Ed25519Key.from_private_key_file(KEY)


@fixture(scope="module", name="public_key")
def _public_key():
    return MLDSA44Ed25519Key(
        data=_blob_from_file(_support("mldsa44_ed25519.pub"))
    )


class MLDSA44Ed25519Key_:
    class loading:
        def private_key_matches_OpenSSH_public_key(self, key, public_key):
            assert key.can_sign()
            assert not public_key.can_sign()
            assert key == public_key
            assert key.asbytes() == public_key.asbytes()
            assert key.fingerprint == FINGERPRINT

        def passphrased_private_key(self, key):
            loaded = MLDSA44Ed25519Key.from_private_key_file(
                PASSPHRASED_KEY, password=PASSPHRASE
            )
            assert loaded.can_sign()
            assert loaded == key

        def passphrased_private_key_requires_password(self):
            with raises(PasswordRequiredException):
                MLDSA44Ed25519Key.from_private_key_file(PASSPHRASED_KEY)

        def wrong_password(self):
            with raises(SSHException):
                MLDSA44Ed25519Key.from_private_key_file(
                    PASSPHRASED_KEY, password="nope"
                )

        def from_file_obj(self, key):
            with open(KEY) as fd:
                assert MLDSA44Ed25519Key.from_private_key(fd) == key

        def via_PKey_from_path_with_certificate(self, key):
            loaded = PKey.from_path(KEY)
            assert isinstance(loaded, MLDSA44Ed25519Key)
            assert loaded == key
            assert loaded.public_blob == PublicBlob.from_file(CERT)

        def via_PKey_from_type_string(self, key):
            loaded = PKey.from_type_string(
                "ssh-mldsa44-ed25519", key.asbytes()
            )
            assert loaded == key

        def rejects_other_key_types(self):
            with raises(SSHException):
                MLDSA44Ed25519Key.from_private_key_file(
                    _support("ed25519.key")
                )
            with raises(SSHException):
                MLDSA44Ed25519Key.from_private_key_file(_support("rsa.key"))
            with raises(SSHException):
                Ed25519Key.from_private_key_file(KEY)

        def rejects_bad_public_key_lengths(self, key):
            public = key.asbytes()[len("ssh-mldsa44-ed25519") + 8 :]
            for bad in (public[:1312], public[:-1], public + b"\x00"):
                with raises(SSHException):
                    MLDSA44Ed25519Key(data=_public_key_message(bad))

        def rejects_inconsistent_private_key_file(self, key, tmp_path):
            # Swap in a different key's public half: the private key no
            # longer matches it.
            other = MLDSA44Ed25519Key.generate()
            with open(KEY) as fd:
                lines = fd.read().splitlines()
            data = base64.b64decode("".join(lines[1:-1]))
            data = data.replace(key.asbytes(), other.asbytes(), 1)
            body = base64.encodebytes(data).decode()
            path = tmp_path / "bad.key"
            path.write_text(f"{lines[0]}\n{body}{lines[-1]}\n")
            with raises(SSHException):
                MLDSA44Ed25519Key.from_private_key_file(str(path))

        def needs_a_key(self):
            with raises(ValueError):
                MLDSA44Ed25519Key()

    class certificates:
        def load_from_cert_blob(self, key):
            cert = MLDSA44Ed25519Key(data=_blob_from_file(CERT))
            assert cert == key
            assert cert.public_blob.key_type == "ssh-mldsa44-ed25519-cert"

        def load_certificate_onto_private_key(self):
            key = MLDSA44Ed25519Key.from_private_key_file(KEY)
            key.load_certificate(CERT)
            assert key.public_blob == PublicBlob.from_file(CERT)

    class composite_signature_draft_vectors:
        @fixture(name="vector")
        def _vector(self):
            with open(_support("mldsa44_ed25519-composite-sigs.json")) as fd:
                return {
                    k: base64.b64decode(v) for k, v in json.load(fd).items()
                }

        def public_key_derives_from_private_key_seeds(self, vector):
            # Private keys are the ML-DSA seed || the Ed25519 seed, both in
            # the draft and in OpenSSH key files.
            key = MLDSA44Ed25519Key.generate()
            key._set_private(vector["sk"])
            assert key._public_bytes() == vector["pk"]

        def verifies_signature(self, vector):
            key = MLDSA44Ed25519Key(data=_public_key_message(vector["pk"]))
            assert key.verify_ssh_sig(vector["m"], _signature(vector["s"]))

        def rejects_signature_made_with_a_context(self, vector):
            # SSH always uses an empty context, which is bound into the
            # signature.
            key = MLDSA44Ed25519Key(data=_public_key_message(vector["pk"]))
            sig = _signature(vector["sWithContext"])
            assert not key.verify_ssh_sig(vector["m"], sig)

    class signatures:
        def round_trip(self, key, public_key):
            sig = key.sign_ssh_data(b"data")
            sig.rewind()
            assert public_key.verify_ssh_sig(b"data", sig)

        def format(self, key):
            sig = key.sign_ssh_data(b"data")
            sig.rewind()
            assert sig.get_text() == "ssh-mldsa44-ed25519"
            # ML-DSA-44 signature, then Ed25519 signature
            assert len(sig.get_binary()) == 2420 + 64
            assert sig.get_remainder() == b""

        def wrong_data(self, key):
            sig = key.sign_ssh_data(b"data")
            sig.rewind()
            assert not key.verify_ssh_sig(b"other data", sig)

        def wrong_key(self, key):
            sig = MLDSA44Ed25519Key.generate().sign_ssh_data(b"data")
            sig.rewind()
            assert not key.verify_ssh_sig(b"data", sig)

        @mark.parametrize("offset", [0, 2420], ids=["mldsa", "ed25519"])
        def both_components_must_verify(self, key, offset):
            blob = bytearray(_signature_blob(key))
            blob[offset] ^= 1
            assert not key.verify_ssh_sig(b"data", _signature(bytes(blob)))

        @mark.parametrize("length", [0, 2420, 2420 + 63, 2420 + 65])
        def bad_signature_lengths(self, key, length):
            blob = (_signature_blob(key) + b"\x00")[:length]
            assert not key.verify_ssh_sig(b"data", _signature(blob))

        def wrong_algorithm_name(self, key):
            sig = _signature(_signature_blob(key), name="ssh-ed25519")
            assert not key.verify_ssh_sig(b"data", sig)

    class metadata:
        def names(self, key):
            assert key.get_name() == "ssh-mldsa44-ed25519"
            assert MLDSA44Ed25519Key.identifiers() == ["ssh-mldsa44-ed25519"]
            # As shown by OpenSSH
            assert key.algorithm_name == "MLDSA44-ED25519"

        def bits(self, key):
            # Mirrors OpenSSH
            assert key.get_bits() == 512

        def generate(self):
            key = MLDSA44Ed25519Key.generate()
            assert key.can_sign()
            assert key != MLDSA44Ed25519Key.generate()
            sig = key.sign_ssh_data(b"data")
            sig.rewind()
            assert key.verify_ssh_sig(b"data", sig)

        def hashable(self, key, public_key):
            assert hash(key) == hash(public_key)

    class transport:
        def preferred_by_default(self):
            assert Transport._preferred_keys[0] == "ssh-mldsa44-ed25519"
            assert Transport._preferred_pubkeys[0] == "ssh-mldsa44-ed25519"

        def host_key_and_pubkey_auth(self, key):
            with server(
                hostkey=key,
                pubkeys=[key],
                connect=dict(username="slowdive", pkey=key),
            ) as (tc, ts):
                assert tc.host_key_type == "ssh-mldsa44-ed25519"
                assert tc.get_remote_server_key() == key
                assert ts.is_authenticated()

        def certificate_pubkey_auth(self):
            key = PKey.from_path(KEY)
            assert key.public_blob is not None
            with server(
                pubkeys=[key],
                connect=dict(username="slowdive", pkey=key),
            ) as (tc, ts):
                assert ts.is_authenticated()

        def offers_host_certificate_under_OpenSSH_name(self):
            # Unlike older key types, this one's cert isn't "-cert-v01@..."
            names = Transport(LoopSocket()).preferred_keys
            assert "ssh-mldsa44-ed25519-cert" in names
            assert "ssh-mldsa44-ed25519-cert-v01@openssh.com" not in names
            assert "ssh-ed25519-cert-v01@openssh.com" in names
