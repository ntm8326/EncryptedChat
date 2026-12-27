###############################################################################
# CS 255
# 1/12/25
#
# messenger.py — v1: Authenticated Header AAD & Government Access (Sec 3.2-3.3)
# ______________
# Extends v0 with authenticated message headers (AES-GCM AAD over str(header))
# and per-message government key escrow (ephemeral-static ECDH + AES-GCM key
# wrapping). Still uses a static ECDH-derived key per peer without replay
# protection, forward secrecy, or break-in recovery.
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str,
)


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users
        self.username = None
        self.identity_key = None

    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        key_pair = generate_eg()
        self.username = username
        self.identity_key = key_pair
        certificate = {
            "username": username,
            "public_key": key_pair["public"],
        }
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        if (
            not isinstance(certificate, dict)
            or "username" not in certificate
            or "public_key" not in certificate
        ):
            raise ValueError("Tampering detected!")

        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")

        self.certs[certificate["username"]] = certificate["public_key"]

    def _encrypt_key_for_gov(self, mk: bytes) -> tuple[bytes, tuple[bytes, bytes], bytes]:
        """
        Wrap the per-message AES key for government escrow using a fresh
        ephemeral DH key pair and AES-GCM (Section 3.3).

        Inputs:
            mk: bytes (per-message AES-256 key)

        Returns:
            (v_gov, c_gov, iv_gov): tuple(bytes, tuple(bytes, bytes), bytes)
        """
        gov_ephemeral = generate_eg()
        gov_shared = compute_dh(gov_ephemeral["private"], self.gov_public_key)
        gov_aes_key = hmac_to_aes_key(gov_shared, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)
        return gov_ephemeral["public"], c_gov, iv_gov

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if self.identity_key is None or name not in self.certs:
            raise ValueError("Missing identity or peer certificate!")

        if name not in self.conns:
            rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
            self.conns[name] = {"rk": rk_0}

        mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
        receiver_iv = gen_random_salt()
        v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)
        header = {
            "dh": self.identity_key["public"],
            "receiver_iv": receiver_iv,
            "v_gov": v_gov,
            "c_gov": c_gov,
            "iv_gov": iv_gov,
        }
        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv, authenticated_data=str(header))
        return header, ciphertext

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        if self.identity_key is None or name not in self.certs:
            raise ValueError("Missing identity or peer certificate!")

        if name not in self.conns:
            rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
            self.conns[name] = {"rk": rk_0}

        header, ciphertext = message
        required_fields = {"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
        if not isinstance(header, dict) or not required_fields.issubset(header.keys()):
            raise ValueError("Malformed message header!")

        mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
        plaintext = decrypt_with_gcm(
            mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
        )
        return plaintext
