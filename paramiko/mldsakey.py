# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1 of the License, or (at your option)
# any later version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.

"""
Composite (hybrid) ML-DSA signature keys, as implemented by OpenSSH.
"""

import functools
import hashlib
import os

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - cryptography without ML-DSA
    mldsa = None

from paramiko.message import Message
from paramiko.pkey import PKey, _parse_openssh_private_key
from paramiko.ssh_exception import SSHException

# Sizes from FIPS 204 (ML-DSA-44) and RFC 8032 (Ed25519). Private keys of
# both are stored as 32-byte seeds.
_MLDSA44_PUBLIC_KEY_SIZE = 1312
_MLDSA44_SIGNATURE_SIZE = 2420
_SEED_SIZE = 32
_PUBLIC_KEY_SIZE = _MLDSA44_PUBLIC_KEY_SIZE + 32
_SIGNATURE_SIZE = _MLDSA44_SIGNATURE_SIZE + 64

# From draft-ietf-lamps-pq-composite-sigs
_PREFIX = b"CompositeAlgorithmSignatures2025"
_LABEL = b"COMPSIG-MLDSA44-Ed25519-SHA512"


def _message_representative(data):
    # The draft's M', which both component algorithms sign; SSH always uses
    # an empty context string (hence the zero length byte). The label doubles
    # as the ML-DSA context.
    return _PREFIX + _LABEL + b"\x00" + hashlib.sha512(data).digest()


class MLDSA44Ed25519Key(PKey):
    """
    An ``ssh-mldsa44-ed25519`` key: ML-DSA-44 (FIPS 204) combined with Ed25519,
    per ``draft-ietf-sshm-composite-sigs``. Signatures only verify if both
    component signatures do.

    .. note::
        Requires a ``cryptography`` with ML-DSA support (which itself
        requires a recent OpenSSL, AWS-LC or BoringSSL); see `is_available`.

    .. versionadded:: 5.2
    """

    name = "ssh-mldsa44-ed25519"
    cert_name = "ssh-mldsa44-ed25519-cert"

    def __init__(
        self, msg=None, data=None, filename=None, password=None, file_obj=None
    ):
        self.public_blob = None
        self._mldsa_public = self._ed25519_public = None
        self._mldsa_private = self._ed25519_private = None
        if msg is None and data is not None:
            msg = Message(data)
        if msg is not None:
            self._check_type_and_load_cert(
                msg=msg, key_type=self.name, cert_type=self.cert_name
            )
            self._set_public(msg.get_binary())
        elif filename is not None:
            with open(filename, "r") as f:
                _, data = self._read_private_key("OPENSSH", f)
        elif file_obj is not None:
            _, data = self._read_private_key("OPENSSH", file_obj)

        if filename is not None or file_obj is not None:
            self._load_private_key_file(data, password)

        if self._mldsa_public is None:
            raise ValueError("need a key")

    @classmethod
    @functools.lru_cache(maxsize=None)
    def is_available(cls):
        """
        Whether the installed ``cryptography`` (and its backend) supports
        this key type.
        """
        if mldsa is None:
            return False
        try:
            mldsa.MLDSA44PrivateKey.generate()
            Ed25519PrivateKey.generate()
        except UnsupportedAlgorithm:
            return False
        return True

    @classmethod
    def generate(cls):
        """
        Generate a new private key.
        """
        key = cls.__new__(cls)
        key.public_blob = None
        key._set_private(os.urandom(2 * _SEED_SIZE))
        return key

    def _set_public(self, public):
        # ML-DSA public key || Ed25519 public key
        if len(public) != _PUBLIC_KEY_SIZE:
            raise SSHException("Invalid key")
        self._mldsa_public = mldsa.MLDSA44PublicKey.from_public_bytes(
            public[:_MLDSA44_PUBLIC_KEY_SIZE]
        )
        self._ed25519_public = Ed25519PublicKey.from_public_bytes(
            public[_MLDSA44_PUBLIC_KEY_SIZE:]
        )

    def _set_private(self, private):
        # ML-DSA seed || Ed25519 seed
        if len(private) != 2 * _SEED_SIZE:
            raise SSHException("Invalid key")
        self._mldsa_private = mldsa.MLDSA44PrivateKey.from_seed_bytes(
            private[:_SEED_SIZE]
        )
        self._ed25519_private = Ed25519PrivateKey.from_private_bytes(
            private[_SEED_SIZE:]
        )
        self._mldsa_public = self._mldsa_private.public_key()
        self._ed25519_public = self._ed25519_private.public_key()

    def _load_private_key_file(self, data, password):
        public_keys, message = _parse_openssh_private_key(data, password)
        if len(public_keys) != 1 or message.get_text() != self.name:
            raise SSHException("Invalid key")
        public = message.get_binary()
        self._set_private(message.get_binary())
        # The public keys stored alongside are redundant; make sure they agree
        # with what the private key actually is.
        if (
            public != self._public_bytes()
            or public_keys[0].asbytes() != self.asbytes()
        ):
            raise SSHException("Invalid key")

    def _public_bytes(self):
        return (
            self._mldsa_public.public_bytes_raw()
            + self._ed25519_public.public_bytes_raw()
        )

    def asbytes(self):
        m = Message()
        m.add_string(self.name)
        m.add_string(self._public_bytes())
        return m.asbytes()

    @property
    def _fields(self):
        return (self.get_name(), self._public_bytes())

    # TODO (backwards incompat): remove
    def get_name(self):
        return self.name

    @property
    def algorithm_name(self):
        # The default would truncate to "MLDSA44"; this matches OpenSSH.
        return "MLDSA44-ED25519"

    def get_bits(self):
        # Matches OpenSSH
        return 512

    def can_sign(self):
        return self._mldsa_private is not None

    def sign_ssh_data(self, data, algorithm=None):
        m_prime = _message_representative(data)
        m = Message()
        m.add_string(self.name)
        m.add_string(
            self._mldsa_private.sign(m_prime, _LABEL)
            + self._ed25519_private.sign(m_prime)
        )
        return m

    def verify_ssh_sig(self, data, msg):
        if msg.get_text() != self.name:
            return False
        sig = msg.get_binary()
        if len(sig) != _SIGNATURE_SIZE:
            return False
        m_prime = _message_representative(data)
        try:
            self._mldsa_public.verify(
                sig[:_MLDSA44_SIGNATURE_SIZE], m_prime, _LABEL
            )
            self._ed25519_public.verify(sig[_MLDSA44_SIGNATURE_SIZE:], m_prime)
        except InvalidSignature:
            return False
        return True
