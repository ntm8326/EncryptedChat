"""
E06-E08: Concise, deterministic experiments demonstrating v4 capabilities and limits.

Exits with code 0 and prints pure ASCII [PASS]/[FAIL] lines for each experiment.
On v4 (Section 4.1 Bonus: pn/n/mkskipped out-of-order handling):
  - E06_Multi_Turn_Out_Of_Order_And_Loss: expected [PASS]
  - E07_Forged_DH_State_Corruption_With_Counters: expected [FAIL] (motivates v5 atomic rollback)
  - E08_Huge_Skip_Memory_DoS: expected [FAIL] (motivates v5 MAX_SKIP=100 + atomic rollback)
"""

import copy
import os
import sys

SRC_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "starter-code", "project2", "src")
)
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from lib import (
    gen_random_salt,
    generate_ecdsa,
    generate_eg,
    sign_with_ecdsa,
)
from messenger import MessengerClient


MAX_SKIP_LIMIT = 100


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


def exp_06_multi_turn_out_of_order_and_loss() -> tuple[bool, str]:
    """E06_Multi_Turn_Out_Of_Order_And_Loss (Section 4.1 Bonus)."""
    alice, bob = _setup_pair()

    # Alice sends m1, m2, m3 under DH_A1; Bob receives only m1 (m2 delayed, m3 lost).
    m1 = alice.send_message("bob", "Msg 1")
    m2 = alice.send_message("bob", "Msg 2")
    _m3 = alice.send_message("bob", "Msg 3")

    if bob.receive_message("alice", m1) != "Msg 1":
        return False, "setup mismatch on Msg 1"

    # Bob replies r1 -> Alice ratchets to DH_A2 -> Alice sends m4, m5.
    r1 = bob.send_message("alice", "Reply B1")
    if alice.receive_message("bob", r1) != "Reply B1":
        return False, "setup mismatch on Reply B1"

    m4 = alice.send_message("bob", "Msg 4")
    m5 = alice.send_message("bob", "Msg 5")

    # Receive order: m5 (DH_A2), then delayed m2 (DH_A1), then m4 (DH_A2).
    try:
        got5 = bob.receive_message("alice", m5)
    except Exception as exc:
        return False, f"m5 (Msg 5) raised {type(exc).__name__}: {exc}"
    if got5 != "Msg 5":
        return False, f"m5 mismatch: got {got5!r}, expected 'Msg 5'"

    try:
        got2 = bob.receive_message("alice", copy.deepcopy(m2))
    except Exception as exc:
        return False, f"delayed m2 (Msg 2) raised {type(exc).__name__}: {exc}"
    if got2 != "Msg 2":
        return False, f"m2 mismatch: got {got2!r}, expected 'Msg 2'"

    try:
        got4 = bob.receive_message("alice", m4)
    except Exception as exc:
        return False, f"m4 (Msg 4) raised {type(exc).__name__}: {exc}"
    if got4 != "Msg 4":
        return False, f"m4 mismatch: got {got4!r}, expected 'Msg 4'"

    # Verify exactly 1 skipped key remains (for permanently lost m3) before replay test.
    conn = bob.conns.get("alice", {})
    if "mkskipped" not in conn:
        return False, "bob.conns['alice'] missing 'mkskipped'"
    skipped_count = len(conn["mkskipped"])
    if skipped_count != 1:
        return False, f"expected 1 remaining skipped key (lost m3), got {skipped_count}"

    # Replaying m2 a second time must fail (single-use pop deletion).
    # Note: checked after measuring mkskipped because v4's non-atomic _dh_ratchet
    # treats a popped old-DH packet as a new DH key and caches a bogus skipped key.
    replay_exc: Exception | None = None
    try:
        bob.receive_message("alice", copy.deepcopy(m2))
    except Exception as exc:
        replay_exc = exc
    if replay_exc is None:
        return False, "replaying m2 did not raise an Exception"

    skipped_after_replay = len(conn["mkskipped"])
    return (
        True,
        f"m5/m2/m4 decrypted cleanly, mkskipped len={skipped_count} (lost m3), "
        f"replay of m2 rejected ({type(replay_exc).__name__}), "
        f"mkskipped after replay={skipped_after_replay}",
    )


def exp_07_forged_dh_state_corruption_with_counters() -> tuple[bool, str]:
    """E07_Forged_DH_State_Corruption_With_Counters (Atomic State Integrity)."""
    alice, bob = _setup_pair()

    pkt1 = alice.send_message("bob", "Hello Bob")
    if bob.receive_message("alice", pkt1) != "Hello Bob":
        return False, "setup mismatch on initial A->B message"

    pkt2 = bob.send_message("alice", "Hello Alice")
    if alice.receive_message("bob", pkt2) != "Hello Alice":
        return False, "setup mismatch on initial B->A message"

    forged_header = {
        "dh": generate_eg()["public"],
        "pn": 0,
        "n": 0,
        "receiver_iv": gen_random_salt(),
        "v_gov": generate_eg()["public"],
        "c_gov": (b"x", b"y" * 16),
        "iv_gov": gen_random_salt(),
    }
    forged_ct = (b"bad", b"z" * 16)

    forged_exc: Exception | None = None
    try:
        bob.receive_message("alice", (forged_header, forged_ct))
    except Exception as exc:
        forged_exc = exc

    if forged_exc is None:
        return False, "forged 7-field packet did not raise an Exception"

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
        f"forged 7-field packet rejected ({type(forged_exc).__name__}) "
        "and subsequent genuine pkt_ok decrypted cleanly",
    )


def exp_08_huge_skip_memory_dos() -> tuple[bool, str]:
    """E08_Huge_Skip_Memory_DoS (Bounded O(1) Storage - Rule 3.4)."""
    alice, bob = _setup_pair()

    pkt1 = alice.send_message("bob", "Hello")
    if bob.receive_message("alice", pkt1) != "Hello":
        return False, "setup mismatch on initial Hello message"

    bogus_header = {
        "dh": pkt1[0]["dh"],
        "pn": 0,
        "n": 5000,
        "receiver_iv": gen_random_salt(),
        "v_gov": generate_eg()["public"],
        "c_gov": (b"x", b"y" * 16),
        "iv_gov": gen_random_salt(),
    }
    bogus_ct = (b"bad", b"z" * 16)
    bogus_skip_pkt = (bogus_header, bogus_ct)

    skip_exc: Exception | None = None
    try:
        bob.receive_message("alice", bogus_skip_pkt)
    except Exception as exc:
        skip_exc = exc

    conn = bob.conns.get("alice", {})
    skipped_count = len(conn.get("mkskipped", {}))
    nr_val = conn.get("nr", "N/A")

    pkt2 = alice.send_message("bob", "Next legit")
    pkt2_ok = False
    pkt2_detail = ""
    try:
        got2 = bob.receive_message("alice", pkt2)
        if got2 == "Next legit":
            pkt2_ok = True
            pkt2_detail = "pkt2 decrypted"
        else:
            pkt2_detail = f"pkt2 mismatch: got {got2!r}"
    except Exception as exc:
        pkt2_detail = f"pkt2 raised {type(exc).__name__}: {exc}"

    check_a = skip_exc is not None
    check_b = skipped_count <= MAX_SKIP_LIMIT
    check_c = pkt2_ok

    if check_a and check_b and check_c:
        return (
            True,
            f"bogus skip rejected ({type(skip_exc).__name__}), "
            f"mkskipped len={skipped_count} (<= {MAX_SKIP_LIMIT}), nr={nr_val}, {pkt2_detail}",
        )

    failures: list[str] = []
    if not check_a:
        failures.append("bogus skip packet did not raise an Exception")
    else:
        failures.append(f"bogus skip rejected ({type(skip_exc).__name__})")
    failures.append(
        f"mkskipped len={skipped_count} (limit {MAX_SKIP_LIMIT}), nr={nr_val}"
    )
    failures.append(pkt2_detail)
    return False, "; ".join(failures)


def main() -> int:
    experiments = [
        (
            "E06_Multi_Turn_Out_Of_Order_And_Loss (Section 4.1 Bonus)",
            exp_06_multi_turn_out_of_order_and_loss,
        ),
        (
            "E07_Forged_DH_State_Corruption_With_Counters (Atomic State Integrity)",
            exp_07_forged_dh_state_corruption_with_counters,
        ),
        (
            "E08_Huge_Skip_Memory_DoS (Bounded O(1) Storage - Rule 3.4)",
            exp_08_huge_skip_memory_dos,
        ),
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
