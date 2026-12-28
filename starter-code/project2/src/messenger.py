###############################################################################
# CS 255
# 1/12/25
#
# messenger.py — v2: Symmetric Ratchet (Sec 2.1)
# ______________
# Extends v1 with symmetric-key ratcheting for send and receive chains derived
# deterministically via HKDF from the initial DH shared secret (root key rk_0
# is discarded immediately after initialization). Provides replay protection and
# forward secrecy, but lacks DH ratcheting (break-in recovery / PCS) and
# out-of-order message delivery (skipped message key storage).
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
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

    def _init_session(self, name: str) -> None:
        """
        Initialize directional symmetric-ratchet chains for a peer from the
        initial DH shared secret, discarding root key rk_0 immediately
        (Section 2.1).

        Inputs:
            name: str (peer username)

        Returns:
            None
        """
        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
        chain_a, chain_b = hkdf(rk_0, rk_0, "v2-symmetric-chains")
        if (self.identity_key["public"] < self.certs[name]) or (
            self.identity_key["public"] == self.certs[name]
            and (self.username or "") < name
        ):
            ck_s, ck_r = chain_a, chain_b
        else:
            ck_s, ck_r = chain_b, chain_a
        self.conns[name] = {"ck_s": ck_s, "ck_r": ck_r}

    def _kdf_ck(self, ck: bytes) -> tuple[bytes, bytes]:
        """
        Advance a symmetric ratchet chain key by one step (Section 2.1).

        Inputs:
            ck: bytes (current chain key)

        Returns:
            (mk, next_ck): tuple(bytes, bytes)
        """
        mk = hmac_to_aes_key(ck, "v0-msg-key")
        next_ck = hmac_to_hmac_key(ck, "v2-chain-key")
        return mk, next_ck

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
            self._init_session(name)

        mk, self.conns[name]["ck_s"] = self._kdf_ck(self.conns[name]["ck_s"])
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

        header, ciphertext = message
        required_fields = {"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
        if not isinstance(header, dict) or not required_fields.issubset(header.keys()):
            raise ValueError("Malformed message header!")

        if name not in self.conns:
            self._init_session(name)

        mk, self.conns[name]["ck_r"] = self._kdf_ck(self.conns[name]["ck_r"])
        plaintext = decrypt_with_gcm(
            mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
        )
        return plaintext
