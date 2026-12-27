"""
E01-E04: Concise, deterministic experiments demonstrating what v0 lacks.

Exits with code 0 and prints clear [PASS]/[FAIL] lines for each experiment.
On v0 (Section 3.1 only), all four experiments are expected to report [FAIL].
"""

import copy
import os
import sys
from typing import Any

SRC_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "starter-code", "project2", "src")
)
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from lib import (
    compute_dh,
    decrypt_with_gcm,
    generate_ecdsa,
    generate_eg,
    gov_encryption_data_str,
    hmac_to_aes_key,
    sign_with_ecdsa,
)
from messenger import MessengerClient


def _setup_pair() -> tuple[dict, dict, MessengerClient, MessengerClient]:
    """Create a CA, Government key pair, and mutually verified Alice & Bob."""
    ca_kp = generate_ecdsa()
    gov_kp = generate_eg()

    alice = MessengerClient(ca_kp["public"], gov_kp["public"])
    bob = MessengerClient(ca_kp["public"], gov_kp["public"])

    alice_cert = alice.generate_certificate("alice")
    bob_cert = bob.generate_certificate("bob")

    alice_sig = sign_with_ecdsa(ca_kp["private"], str(alice_cert))
    bob_sig = sign_with_ecdsa(ca_kp["private"], str(bob_cert))

    alice.receive_certificate(bob_cert, bob_sig)
    bob.receive_certificate(alice_cert, alice_sig)
    return ca_kp, gov_kp, alice, bob


def gov_decrypt(secret: bytes, header_ct_tuple: tuple[dict, tuple[bytes, bytes]]) -> str:
    """Government escrow decryption logic matching tests/test_messenger.py."""
    header, ciphertext = header_ct_tuple
    if "v_gov" not in header or "c_gov" not in header or "iv_gov" not in header:
        raise ValueError("Header must have the fields 'v_gov', 'c_gov', and 'iv_gov'")
    gov_key = compute_dh(secret, header["v_gov"])
    gov_key = hmac_to_aes_key(gov_key, gov_encryption_data_str)
    master_key = decrypt_with_gcm(
        gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False
    )
    plaintext = decrypt_with_gcm(
        master_key, ciphertext, header["receiver_iv"], str(header)
    )
    return plaintext


def _collect_bytes(obj: Any) -> list[bytes]:
    """Recursively collect all bytes objects from nested containers."""
    found: list[bytes] = []
    seen: set[int] = set()

    def _walk(value: Any) -> None:
        obj_id = id(value)
        if obj_id in seen:
            return
        seen.add(obj_id)

        if isinstance(value, bytes):
            found.append(value)
        elif isinstance(value, dict):
            for k, v in value.items():
                _walk(k)
                _walk(v)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                _walk(item)

    _walk(obj)
    return found


def exp_01_government_escrow() -> tuple[bool, str]:
    """E01 Government Escrow (Section 3.3)."""
    _, gov_kp, alice, _ = _setup_pair()
    message = "Hello"
    packet = alice.send_message("bob", message)
    try:
        decrypted = gov_decrypt(gov_kp["private"], packet)
    except Exception as exc:
        return False, f"gov_decrypt raised {type(exc).__name__}: {exc}"

    if decrypted == message:
        return True, f"government decrypted {decrypted!r}"
    return False, f"unexpected plaintext {decrypted!r} (expected {message!r})"


def exp_02_header_tampering_aad() -> tuple[bool, str]:
    """E02 Header Tampering AAD (Section 3.2)."""
    _, _, alice, bob = _setup_pair()
    message = "Hello, Bob"
    header, ct = alice.send_message("bob", message)
    tampered = dict(header)
    tampered["attacker_note"] = "mallory"

    try:
        plaintext = bob.receive_message("alice", (tampered, ct))
    except Exception as exc:
        return True, f"rejected tampered header ({type(exc).__name__}: {exc})"

    return False, f"accepted tampered header and returned {plaintext!r}"


def exp_03_replay_attack() -> tuple[bool, str]:
    """E03 Replay Attack (Section 2.1)."""
    _, _, alice, bob = _setup_pair()
    message = "Transfer $100"
    packet = alice.send_message("bob", message)
    packet_copy = copy.deepcopy(packet)

    first = bob.receive_message("alice", packet)
    if first != message:
        return False, f"initial receive returned {first!r} (expected {message!r})"

    try:
        second = bob.receive_message("alice", packet_copy)
    except Exception as exc:
        return True, f"rejected replayed packet ({type(exc).__name__}: {exc})"

    return False, f"accepted replayed packet and returned {second!r}"


def exp_04_forward_secrecy() -> tuple[bool, str]:
    """E04 Forward Secrecy (Section 2.1)."""
    _, _, alice, bob = _setup_pair()
    messages = ["Message 1", "Message 2", "Locker code: 4071"]
    packets = [alice.send_message("bob", msg) for msg in messages]

    for expected, pkt in zip(messages, packets):
        got = bob.receive_message("alice", pkt)
        if got != expected:
            return False, f"setup decrypt mismatch: got {got!r}, expected {expected!r}"

    stolen_state = copy.deepcopy(bob.conns["alice"])
    header3, ct3 = packets[2]
    target = messages[2]

    for candidate in _collect_bytes(stolen_state):
        try:
            mk = hmac_to_aes_key(candidate, "v0-msg-key")
        except Exception:
            continue
        for aad in ("", str(header3)):
            try:
                recovered = decrypt_with_gcm(
                    mk, ct3, header3["receiver_iv"], authenticated_data=aad
                )
            except Exception:
                continue
            if recovered == target:
                return (
                    False,
                    f"cracked past message #3 using stolen state ({recovered!r})",
                )

    return True, "past message #3 could not be decrypted from stolen state"


def main() -> int:
    experiments = [
        ("E01 Government Escrow (Section 3.3)", exp_01_government_escrow),
        ("E02 Header Tampering AAD (Section 3.2)", exp_02_header_tampering_aad),
        ("E03 Replay Attack (Section 2.1)", exp_03_replay_attack),
        ("E04 Forward Secrecy (Section 2.1)", exp_04_forward_secrecy),
    ]

    passed = 0
    for name, fn in experiments:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, f"unexpected {type(exc).__name__}: {exc}"
        tag = "[PASS]" if ok else "[FAIL]"
        if ok:
            passed += 1
        print(f"{tag} {name}: {detail}")

    print(f"Summary: {passed}/{len(experiments)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
