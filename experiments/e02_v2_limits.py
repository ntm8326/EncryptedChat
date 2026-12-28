"""
E04-E06: Concise, deterministic experiments demonstrating v2 capabilities and limits.

Exits with code 0 and prints pure ASCII [PASS]/[FAIL] lines for each experiment.
On v2 (Section 2.1 symmetric ratchet):
  - E04_Rigorous_Forward_Secrecy: expected [PASS]
  - E05_Break_In_Recovery: expected [FAIL] (motivates v3 DH ratchet)
  - E06_Out_Of_Order_Delivery: expected [FAIL] (motivates v4 mkskipped)
"""

import copy
import os
import sys
import types
from typing import Any

SRC_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "starter-code", "project2", "src")
)
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

import messenger as messenger_mod
from lib import (
    decrypt_with_gcm,
    generate_ecdsa,
    generate_eg,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    sign_with_ecdsa,
)
from messenger import MessengerClient


EXTRA_KDF_LABELS = ("v0-msg-key", "v2-chain-key", "v2-mk", "v2-ck")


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


def _collect_str_constants(mod: types.ModuleType) -> list[str]:
    """Collect unique str constants from the messenger module plus extra labels."""
    labels: list[str] = []
    seen: set[str] = set()
    visited_code: set[int] = set()

    def _add(value: Any) -> None:
        if isinstance(value, str) and value not in seen:
            seen.add(value)
            labels.append(value)

    def _walk_code(code: types.CodeType) -> None:
        cid = id(code)
        if cid in visited_code:
            return
        visited_code.add(cid)
        for const in code.co_consts:
            if isinstance(const, str):
                _add(const)
            elif isinstance(const, types.CodeType):
                _walk_code(const)

    for value in vars(mod).values():
        if isinstance(value, str):
            _add(value)
        elif isinstance(value, types.FunctionType):
            if value.__code__ is not None:
                _walk_code(value.__code__)
        elif isinstance(value, type) and value.__module__ == mod.__name__:
            for attr in vars(value).values():
                if isinstance(attr, str):
                    _add(attr)
                elif isinstance(attr, types.FunctionType):
                    _walk_code(attr.__code__)
                elif isinstance(attr, (staticmethod, classmethod)):
                    func = attr.__func__
                    if isinstance(func, types.FunctionType):
                        _walk_code(func.__code__)

    for extra in EXTRA_KDF_LABELS:
        _add(extra)

    return labels


def _try_decrypt_any(
    key: bytes,
    packets: list[tuple[dict, tuple[bytes, bytes]]],
    messages: list[str],
) -> tuple[int, str, str] | None:
    """Return (msg_index, aad, plaintext) if key decrypts any recorded packet."""
    if len(key) not in (16, 24, 32):
        return None
    for idx, ((header, ct), expected) in enumerate(zip(packets, messages)):
        iv = header.get("receiver_iv")
        if iv is None:
            continue
        for aad in ("", str(header)):
            try:
                recovered = decrypt_with_gcm(key, ct, iv, authenticated_data=aad)
            except Exception:
                continue
            if recovered == expected:
                return idx + 1, aad, recovered
    return None


def exp_04_rigorous_forward_secrecy() -> tuple[bool, str]:
    """E04_Rigorous_Forward_Secrecy (Section 2.1)."""
    alice, bob = _setup_pair()
    messages = ["Message 1", "Message 2", "Locker code: 4071"]
    packets = [alice.send_message("bob", msg) for msg in messages]

    for idx, (expected, pkt) in enumerate(zip(messages, packets), start=1):
        got = bob.receive_message("alice", copy.deepcopy(pkt))
        if got != expected:
            return (
                False,
                f"setup decrypt mismatch on msg #{idx}: got {got!r}, expected {expected!r}",
            )

    stolen_state = copy.deepcopy(bob.conns["alice"])
    byte_candidates = _collect_bytes(stolen_state)
    labels = _collect_str_constants(messenger_mod)

    for candidate in byte_candidates:
        hit = _try_decrypt_any(candidate, packets, messages)
        if hit is not None:
            msg_num, aad, recovered = hit
            return (
                False,
                f"decrypted past msg #{msg_num} ({recovered!r}) directly with aad={aad!r}",
            )

        for mk_label in labels:
            try:
                mk = hmac_to_aes_key(candidate, mk_label)
            except Exception:
                continue
            hit = _try_decrypt_any(mk, packets, messages)
            if hit is not None:
                msg_num, aad, recovered = hit
                return (
                    False,
                    f"decrypted past msg #{msg_num} ({recovered!r}) at step 0 with mk_label={mk_label!r}",
                )

        for ck_label in labels:
            ck = candidate
            for step in range(1, 6):
                try:
                    ck = hmac_to_hmac_key(ck, ck_label)
                except Exception:
                    break
                hit = _try_decrypt_any(ck, packets, messages)
                if hit is not None:
                    msg_num, aad, recovered = hit
                    return (
                        False,
                        f"decrypted past msg #{msg_num} ({recovered!r}) at step {step} with ck_label={ck_label!r}",
                    )
                for mk_label in labels:
                    try:
                        mk = hmac_to_aes_key(ck, mk_label)
                    except Exception:
                        continue
                    hit = _try_decrypt_any(mk, packets, messages)
                    if hit is not None:
                        msg_num, aad, recovered = hit
                        return (
                            False,
                            f"decrypted past msg #{msg_num} ({recovered!r}) at step {step} "
                            f"with ck_label={ck_label!r}, mk_label={mk_label!r}",
                        )

    return (
        True,
        f"no past message decrypted from {len(byte_candidates)} state bytes "
        f"x {len(labels)} labels across steps 0..5",
    )


def exp_05_break_in_recovery() -> tuple[bool, str]:
    """E05_Break_In_Recovery (Section 2.2)."""
    alice, bob = _setup_pair()

    pkt1 = alice.send_message("bob", "Hello Bob")
    got1 = bob.receive_message("alice", pkt1)
    if got1 != "Hello Bob":
        return False, f"setup mismatch on msg 1: got {got1!r}"

    pkt2 = bob.send_message("alice", "Hello Alice")
    got2 = alice.receive_message("bob", pkt2)
    if got2 != "Hello Alice":
        return False, f"setup mismatch on msg 2: got {got2!r}"

    stolen_bob = copy.deepcopy(bob)

    pkt3 = bob.send_message("alice", "Unintercepted reply")
    got3 = alice.receive_message("bob", pkt3)
    if got3 != "Unintercepted reply":
        return False, f"setup mismatch on unintercepted reply: got {got3!r}"

    secret = "Post-compromise secret"
    pkt_future = alice.send_message("bob", secret)

    real_got = bob.receive_message("alice", copy.deepcopy(pkt_future))
    if real_got != secret:
        return False, f"real bob failed to decrypt future message: got {real_got!r}"

    try:
        stolen_got = stolen_bob.receive_message("alice", copy.deepcopy(pkt_future))
    except Exception as exc:
        return (
            True,
            f"stolen_bob failed to decrypt future message ({type(exc).__name__}: {exc})",
        )

    if stolen_got == secret:
        return (
            False,
            f"stolen_bob recovered post-compromise secret {stolen_got!r}",
        )
    return (
        False,
        f"stolen_bob did not raise Exception; returned {stolen_got!r}",
    )


def exp_06_out_of_order_delivery() -> tuple[bool, str]:
    """E06_Out_Of_Order_Delivery (Section 4.1 Bonus)."""
    alice, bob = _setup_pair()

    pkt1 = alice.send_message("bob", "First")
    pkt2 = alice.send_message("bob", "Second")

    try:
        got2 = bob.receive_message("alice", pkt2)
        got1 = bob.receive_message("alice", pkt1)
    except Exception as exc:
        return (
            False,
            f"out-of-order receive raised {type(exc).__name__}: {exc}",
        )

    if got2 == "Second" and got1 == "First":
        return True, "both out-of-order messages decrypted cleanly ('Second', 'First')"
    return (
        False,
        f"unexpected plaintexts: pkt2->{got2!r}, pkt1->{got1!r}",
    )


def main() -> int:
    experiments = [
        ("E04_Rigorous_Forward_Secrecy (Section 2.1)", exp_04_rigorous_forward_secrecy),
        ("E05_Break_In_Recovery (Section 2.2)", exp_05_break_in_recovery),
        ("E06_Out_Of_Order_Delivery (Section 4.1 Bonus)", exp_06_out_of_order_delivery),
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
