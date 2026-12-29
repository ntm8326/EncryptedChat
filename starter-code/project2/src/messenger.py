###############################################################################
# CS 255
# 1/12/25
#
# messenger.py — v4: Out-of-Order, Late, and Lost Messages (Sec 4.1 Bonus)
# ______________
# Extends v3 with Signal Double Ratchet message counters (ns, nr, pn) and a
# skipped-message-key cache (mkskipped) keyed by (dh_pub, n). Enables
# decryption of delayed and out-of-order messages both within a single chain
# and across DH ratchet turns, while permanently deleting each skipped key on
# use and rejecting stale/replayed counters. Still lacks atomic state rollback
# on decryption failure and a MAX_SKIP bound on mkskipped (addressed in v5).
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

    def _init_sender_session(self, name: str) -> None:
        """
        Initialize a DH Double Ratchet session as the initial sender by
        performing the first sending DH ratchet step against the peer's
        identity public key (Sections 2.2 - 2.3).

        Inputs:
            name: str (peer username)

        Returns:
            None
        """
        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
        dhs = generate_eg()
        dhr = self.certs[name]
        rk, ck_s = self._kdf_rk(rk_0, compute_dh(dhs["private"], dhr))
        self.conns[name] = {
            "rk": rk,
            "dhs": dhs,
            "dhr": dhr,
            "ck_s": ck_s,
            "ck_r": None,
            "ns": 0,
            "nr": 0,
            "pn": 0,
            "mkskipped": {},
        }

    def _init_receiver_session(self, name: str) -> None:
        """
        Initialize a DH Double Ratchet session as the initial receiver using a
        copied identity key pair as the initial DH ratchet key pair so
        self.identity_key is never mutated (Sections 2.2 - 2.3).

        Inputs:
            name: str (peer username)

        Returns:
            None
        """
        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
        dhs = {
            "public": self.identity_key["public"],
            "private": self.identity_key["private"],
        }
        self.conns[name] = {
            "rk": rk_0,
            "dhs": dhs,
            "dhr": None,
            "ck_s": None,
            "ck_r": None,
            "ns": 0,
            "nr": 0,
            "pn": 0,
            "mkskipped": {},
        }

    def _kdf_rk(self, rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
        """
        Advance the root key using a fresh Diffie-Hellman output and derive a
        new chain key (Sections 2.2 - 2.3).

        Inputs:
            rk: bytes (current root key)
            dh_out: bytes (DH shared secret)

        Returns:
            (next_rk, ck): tuple(bytes, bytes)
        """
        return hkdf(dh_out, rk, "v3-rk-ratchet")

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

    def _skip_message_keys(self, state: dict, until: int) -> None:
        """
        Advance the current receiving chain up to message index `until`,
        caching skipped per-message keys under (state["dhr"], nr) so delayed
        or out-of-order messages can be decrypted later (Section 4.1).

        Inputs:
            state: dict (connection state for peer)
            until: int (target message index to advance nr to)

        Returns:
            None
        """
        if state["ck_r"] is not None:
            while state["nr"] < until:
                mk, state["ck_r"] = self._kdf_ck(state["ck_r"])
                state["mkskipped"][(state["dhr"], state["nr"])] = mk
                state["nr"] += 1

    def _dh_ratchet(self, state: dict, peer_dh_public: bytes) -> None:
        """
        Perform a full Diffie-Hellman ratchet step in-place: record the
        previous sending chain length (pn), reset ns and nr, derive a new
        receiving chain using the current local DH key pair and the peer's new
        public key, then generate a fresh local DH key pair (discarding the old
        one) and derive a new sending chain (Sections 2.2 - 2.3, 4.1).

        Inputs:
            state: dict (connection state for peer)
            peer_dh_public: bytes (new DH public key from message header)

        Returns:
            None
        """
        if peer_dh_public == state["dhs"]["public"]:
            raise ValueError("Invalid peer DH public key!")

        state["pn"] = state["ns"]
        state["ns"] = 0
        state["nr"] = 0
        state["dhr"] = peer_dh_public
        state["rk"], state["ck_r"] = self._kdf_rk(
            state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
        )
        state["dhs"] = generate_eg()
        state["rk"], state["ck_s"] = self._kdf_rk(
            state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
        )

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
            self._init_sender_session(name)

        state = self.conns[name]
        msg_num = state["ns"]
        state["ns"] += 1
        mk, state["ck_s"] = self._kdf_ck(state["ck_s"])
        receiver_iv = gen_random_salt()
        v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)
        header = {
            "dh": state["dhs"]["public"],
            "pn": state["pn"],
            "n": msg_num,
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
        required_fields = {"dh", "pn", "n", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
        if (
            not isinstance(header, dict)
            or not required_fields.issubset(header.keys())
            or not isinstance(header["pn"], int)
            or isinstance(header["pn"], bool)
            or header["pn"] < 0
            or not isinstance(header["n"], int)
            or isinstance(header["n"], bool)
            or header["n"] < 0
        ):
            raise ValueError("Malformed message header!")

        if name not in self.conns:
            self._init_receiver_session(name)

        state = self.conns[name]
        skip_key = (header["dh"], header["n"])
        if skip_key in state["mkskipped"]:
            mk = state["mkskipped"].pop(skip_key)
            return decrypt_with_gcm(
                mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
            )

        if header["dh"] != state["dhr"]:
            self._skip_message_keys(state, header["pn"])
            self._dh_ratchet(state, header["dh"])

        if header["n"] < state["nr"]:
            raise ValueError("Replay or stale message detected!")

        self._skip_message_keys(state, header["n"])
        mk, state["ck_r"] = self._kdf_ck(state["ck_r"])
        state["nr"] += 1
        plaintext = decrypt_with_gcm(
            mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
        )
        return plaintext
