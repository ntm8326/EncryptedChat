"""
E05-E07: Concise, deterministic experiments demonstrating v3 capabilities and limits.

Exits with code 0 and prints pure ASCII [PASS]/[FAIL] lines for each experiment.
On v3 (Section 2.2 Double Ratchet):
  - E05_Full_Break_In_Recovery: expected [PASS] (v2 expected [FAIL])
  - E06_Cross_Ratchet_Out_Of_Order: expected [FAIL] (motivates v4 pn/n/mkskipped)
  - E07_Forged_DH_State_Corruption: expected [FAIL] (motivates v5 atomic rollback)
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
    decrypt_with_gcm,
    gen_random_salt,
    generate_ecdsa,
    generate_eg,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    sign_with_ecdsa,
)
from messenger import MessengerClient


V2_CK_LABEL = "v2-chain-key"
V0_MK_LABEL = "v0-msg-key"


def _setup_pair() -> tuple[MessengerClient, MessengerClient]:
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
    return alice, bob


def _collect_bytes(obj: Any) -> list[bytes]:
    """Recursively collect unique bytes objects from nested containers."""
    found: list[bytes] = []
    seen_ids: set[int] = set()
    seen_vals: set[bytes] = set()

    def _walk(value: Any) -> None:
        obj_id = id(value)
        if obj_id in seen_ids:
            return
        seen_ids.add(obj_id)

        if isinstance(value, bytes):
            if value not in seen_vals:
                seen_vals.add(value)
                found.append(value)
        elif isinstance(value, (bytearray, memoryview)):
            raw = bytes(value)
            if raw not in seen_vals:
                seen_vals.add(raw)
                found.append(raw)
        elif isinstance(value, dict):
            for k, v in value.items():
                _walk(k)
                _walk(v)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                _walk(item)

    _walk(obj)
    return found


def _try_decrypt_packet(
    key: bytes,
    packet: tuple[dict, tuple[bytes, bytes]],
    expected: str,
) -> str | None:
    """Return matched AAD string if key decrypts packet to expected plaintext."""
    if len(key) not in (16, 24, 32):
        return None
    header, ct = packet
    iv = header.get("receiver_iv")
    if iv is None:
        return None
    for aad in ("", str(header)):
        try:
            recovered = decrypt_with_gcm(key, ct, iv, authenticated_data=aad)
        except Exception:
            continue
        if recovered == expected:
            return aad
    return None


def _scan_kdf_against_packet(
    byte_candidates: list[bytes],
    packet: tuple[dict, tuple[bytes, bytes]],
    expected: str,
    max_steps: int = 5,
) -> str | None:
    """Scan bytes with 0..max_steps of v2-chain-key + v0-msg-key against packet."""
    for candidate in byte_candidates:
        ck = candidate
        for step in range(0, max_steps + 1):
            if step > 0:
                try:
                    ck = hmac_to_hmac_key(ck, V2_CK_LABEL)
                except Exception:
                    break
            if step == 0 and _try_decrypt_packet(ck, packet, expected) is not None:
                return f"direct key hit at step {step}"
            try:
                mk = hmac_to_aes_key(ck, V0_MK_LABEL)
            except Exception:
                continue
            if _try_decrypt_packet(mk, packet, expected) is not None:
                return f"KDF hit at step {step} ({V2_CK_LABEL}/{V0_MK_LABEL})"
    return None


def exp_05_full_break_in_recovery() -> tuple[bool, str]:
    """E05_Full_Break_In_Recovery (Section 2.2)."""
    alice, bob = _setup_pair()

    pkt_init_a = alice.send_message("bob", "Hello Bob")
    if bob.receive_message("alice", pkt_init_a) != "Hello Bob":
        return False, "setup mismatch on initial A->B message"

    pkt_init_b = bob.send_message("alice", "Hello Alice")
    if alice.receive_message("bob", pkt_init_b) != "Hello Alice":
        return False, "setup mismatch on initial B->A message"

    stolen_bob = copy.deepcopy(bob)

    # Full post-compromise DH ratchet round-trip so Bob rotates to a fresh DH key pair.
    pkt_a = alice.send_message("bob", "Trigger ratchet A->B")
    if bob.receive_message("alice", copy.deepcopy(pkt_a)) != "Trigger ratchet A->B":
        return False, "setup mismatch on trigger ratchet A->B message"

    pkt_b = bob.send_message("alice", "Unintercepted healing B->A")
    if alice.receive_message("bob", copy.deepcopy(pkt_b)) != "Unintercepted healing B->A":
        return False, "setup mismatch on unintercepted healing B->A message"

    secret = "Post-compromise secret"
    pkt_secret = alice.send_message("bob", secret)

    real_got = bob.receive_message("alice", copy.deepcopy(pkt_secret))
    if real_got != secret:
        return False, f"real bob failed to decrypt secret: got {real_got!r}"

    # Strategy A: direct receive_message + KDF scan on stolen_1.conns["alice"].
    stolen_1 = copy.deepcopy(stolen_bob)
    if "alice" not in stolen_1.conns:
        return False, "stolen_1 missing connection state for alice"
    state_bytes = _collect_bytes(stolen_1.conns["alice"])

    breaches: list[str] = []
    try:
        got_a = stolen_1.receive_message("alice", copy.deepcopy(pkt_secret))
        if got_a == secret:
            breaches.append("Strategy A (receive_message) recovered secret")
    except Exception:
        pass

    scan_hit = _scan_kdf_against_packet(state_bytes, pkt_secret, secret, max_steps=5)
    if scan_hit is not None:
        breaches.append(f"Strategy A (byte scan) recovered secret: {scan_hit}")

    # Strategy B: feed pkt_a first, then pkt_secret.
    stolen_2 = copy.deepcopy(stolen_bob)
    try:
        stolen_2.receive_message("alice", copy.deepcopy(pkt_a))
    except Exception:
        pass
    try:
        got_b = stolen_2.receive_message("alice", copy.deepcopy(pkt_secret))
        if got_b == secret:
            breaches.append("Strategy B (replay pkt_a then pkt_secret) recovered secret")
    except Exception:
        pass

    if breaches:
        return False, "; ".join(breaches)

    return (
        True,
        f"real bob decrypted secret; Strategy A (receive + {len(state_bytes)} state bytes x steps 0..5) "
        "and Strategy B both failed to recover secret",
    )


def exp_06_cross_ratchet_out_of_order() -> tuple[bool, str]:
    """E06_Cross_Ratchet_Out_Of_Order (Section 4.1 Bonus)."""
    alice, bob = _setup_pair()

    pkt1 = alice.send_message("bob", "Msg 1")
    pkt2 = alice.send_message("bob", "Msg 2")

    if bob.receive_message("alice", pkt1) != "Msg 1":
        return False, "setup mismatch on Msg 1"

    pkt_r = bob.send_message("alice", "Reply")
    if alice.receive_message("bob", pkt_r) != "Reply":
        return False, "setup mismatch on Reply"

    pkt3 = alice.send_message("bob", "Msg 3")

    try:
        got3 = bob.receive_message("alice", pkt3)
    except Exception as exc:
        return False, f"pkt3 (Msg 3) raised {type(exc).__name__}: {exc}"

    if got3 != "Msg 3":
        return False, f"pkt3 mismatch: got {got3!r}, expected 'Msg 3'"

    try:
        got2 = bob.receive_message("alice", pkt2)
    except Exception as exc:
        return (
            False,
            f"pkt3 decrypted, but delayed pkt2 (Msg 2) raised {type(exc).__name__}: {exc}",
        )

    if got2 != "Msg 2":
        return False, f"pkt3 decrypted, but pkt2 mismatch: got {got2!r}, expected 'Msg 2'"

    return True, "both pkt3 ('Msg 3') and delayed pkt2 ('Msg 2') decrypted cleanly"


def exp_07_forged_dh_state_corruption() -> tuple[bool, str]:
    """E07_Forged_DH_State_Corruption (DoS Resilience)."""
    alice, bob = _setup_pair()

    pkt1 = alice.send_message("bob", "Hello Bob")
    if bob.receive_message("alice", pkt1) != "Hello Bob":
        return False, "setup mismatch on initial A->B message"

    pkt2 = bob.send_message("alice", "Hello Alice")
    if alice.receive_message("bob", pkt2) != "Hello Alice":
        return False, "setup mismatch on initial B->A message"

    forged_header = {
        "dh": generate_eg()["public"],
        "receiver_iv": gen_random_salt(),
        "v_gov": generate_eg()["public"],
        "c_gov": (b"x", b"y" * 16),
        "iv_gov": gen_random_salt(),
    }
    forged_ciphertext = (b"bad", b"z" * 16)

    forged_exc: Exception | None = None
    try:
        bob.receive_message("alice", (forged_header, forged_ciphertext))
    except Exception as exc:
        forged_exc = exc

    if forged_exc is None:
        return False, "forged packet did not raise an Exception"

    pkt_ok = alice.send_message("bob", "Still alive?")
    try:
        got_ok = bob.receive_message("alice", pkt_ok)
    except Exception as exc:
        return (
            False,
            f"forged packet rejected ({type(forged_exc).__name__}), "
            f"but subsequent genuine pkt_ok raised {type(exc).__name__}: {exc}",
        )

    if got_ok != "Still alive?":
        return (
            False,
            f"forged packet rejected ({type(forged_exc).__name__}), "
            f"but pkt_ok mismatch: got {got_ok!r}",
        )

    return (
        True,
        f"forged packet rejected ({type(forged_exc).__name__}) "
        "and subsequent genuine pkt_ok decrypted cleanly",
    )


def main() -> int:
    experiments = [
        ("E05_Full_Break_In_Recovery (Section 2.2)", exp_05_full_break_in_recovery),
        ("E06_Cross_Ratchet_Out_Of_Order (Section 4.1 Bonus)", exp_06_cross_ratchet_out_of_order),
        ("E07_Forged_DH_State_Corruption (DoS Resilience)", exp_07_forged_dh_state_corruption),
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
