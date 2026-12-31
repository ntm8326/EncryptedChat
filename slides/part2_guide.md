# Part 2 & Evidence Guide (`v0` → `v4`)

Built directly from the git tags (`baseline`, `v0`–`v4`), `starter-code/project2/src/messenger.py`, and `experiments/logs/v0_output.txt`–`v4_output.txt`.

---

## 1. Git Timeline (also ready for Appendix A3)

| Tag | Date | Commit | Summary |
| :--- | :--- | :--- | :--- |
| `baseline` | 2026-12-27 | `4d11957` | Clean starter code + test runner |
| `v0` | 2026-12-27 | `72e33db` | CA certificates + static ECDH + AES-GCM (4 core methods) |
| `v1` | 2026-12-27 | `67c066a` | Authenticated header AAD + Government key escrow |
| `v2` | 2026-12-28 | `bf10c0b` | Symmetric Ratchet (forward secrecy + replay protection) |
| `v3` | 2026-12-29 | `277abe7` | Full DH Double Ratchet (break-in recovery) |
| `v4` | 2026-12-30 | `7d3879d` | Skipped-key cache (`mkskipped`) for out-of-order & lost messages |

---

## 2. Slide 11 — Version Map

```text
[v0: Static ECDH] ──▶ [v1: AAD + Gov Escrow] ──▶ [v2: Symmetric Ratchet] ──▶ [v3: DH Double Ratchet] ──▶ [v4: Skipped-Key Cache]
     (27/12)                 (27/12)                    (28/12)                     (29/12)                     (30/12)
```

---

## 3. Step-by-Step Breakdown (Slides 12–15)

### Step 1: `v0 → v1` — Authenticated Headers (AAD) & Government Escrow

**What `v0` was doing (plain English):**
- Alice and Bob verify each other's CA-signed certificates, do **one** static Diffie-Hellman (`compute_dh(my_priv, peer_pub)`) to get a shared root key `rk_0`, and derive the **same** AES key `mk = hmac_to_aes_key(rk_0, "v0-msg-key")` for every single message.
- Header only had `{"receiver_iv": receiver_iv}` — no `dh`, no `v_gov`/`c_gov`/`iv_gov`, and no AAD check on the header.

**What broke in `v0` (`experiments/logs/v0_output.txt`):**
- `run_tests.py`: **15/18 passed** (2 errors on Gov tests, 1 fail on replay).
- `e01_v0_limits.py` (**0/4 passed**):
  - `E01`: `gov_decrypt` crashed (`ValueError: Header must have the fields 'v_gov', 'c_gov', and 'iv_gov'`).
  - `E02`: Accepted a tampered header and still returned `'Hello, Bob'`.
  - `E03`: Accepted a replayed packet (`'Transfer $100'`).
  - `E04`: Stolen state decrypted past message #3 (`'Locker code: 4071'`).

**What `v1` changed in `messenger.py`:**
- Added `_encrypt_key_for_gov(mk)`: generates an ephemeral DH keypair for the Gov, computes `compute_dh(gov_eph_priv, gov_pub)`, wraps `mk` with AES-GCM into `(v_gov, c_gov, iv_gov)`.
- Put `dh`, `receiver_iv`, `v_gov`, `c_gov`, `iv_gov` in `header`, and passed `authenticated_data=str(header)` to `encrypt_with_gcm` / `decrypt_with_gcm`.

**Result (`experiments/logs/v1_output.txt`):**
- `run_tests.py`: **17/18 passed** (only `test_07_message_replay_attack_detected` failed).
- `e01_v0_limits.py`: **2/4 passed** — `E01 ✓` (Gov decrypted `'Hello'`), `E02 ✓` (tampered header rejected with `ValueError: MAC check failed`).
- **Still broken:** `E03` (replay) and `E04` (forward secrecy), because `mk` is still static!

**Slide-ready pills:**
- **Problem:** Gov couldn't decrypt (`E01`), tampered headers passed (`E02`).
- **Change:** Wrapped `mk` for Gov (`v_gov, c_gov, iv_gov`) + bound `str(header)` as AES-GCM AAD.
- **Result:** `E01 ✓`, `E02 ✓` (17/18 tests).
- **Still broken:** Static `mk` → replay (`E03`) & no forward secrecy (`E04`).

---

### Step 2: `v1 → v2` — Symmetric Ratchet

**What `v2` changed in `messenger.py`:**
- Added `_init_session(name)`: computes `rk_0`, splits it via `hkdf` into two **directional** chain keys (`ck_s` for sending, `ck_r` for receiving), and discards `rk_0`.
- Added `_kdf_ck(ck)`: every time a message is sent or received, derives a fresh `mk` (`hmac_to_aes_key`) and **overwrites** `ck` with `next_ck` (`hmac_to_hmac_key`). Old `ck` and `mk` are gone.

**Why this works (plain English):**
- Replaying an old packet fails because `ck_r` has already moved forward — the receiver derives a different `mk`, so `decrypt_with_gcm` fails.
- Stealing current `ck_s` / `ck_r` cannot decrypt past messages because `hmac_to_hmac_key` is one-way.

**Result (`experiments/logs/v2_output.txt`):**
- `run_tests.py`: **18/18 passed!**
- `e01_v0_limits.py`: **4/4 passed** (`E03 ✓` replay rejected, `E04 ✓` past message #3 safe).
- `e02_v2_limits.py` (**1/3 passed**):
  - `E04_Rigorous_Forward_Secrecy ✓`: 0 past messages cracked from stolen state.
  - `E05_Break_In_Recovery ✗`: `stolen_bob` **still** decrypted `'Post-compromise secret'` sent *after* compromise! (Because `ck` advances deterministically — if the attacker steals `ck`, they can crank it forward forever.)
  - `E06_Out_Of_Order_Delivery ✗`: out-of-order message raised `ValueError: MAC check failed`.

**Slide-ready pills:**
- **Problem:** Reused `mk` allowed replay (`E03`) and leaked past messages (`E04`).
- **Change:** Directional `ck_s` / `ck_r` chains; `_kdf_ck` advances `ck` per message.
- **Result:** `E03 ✓`, `E04 ✓` (18/18 tests pass).
- **Still broken:** Attacker with stolen `ck` reads future msgs (`E05`); out-of-order fails (`E06`).

---

### Step 3: `v2 → v3` — Full DH Double Ratchet

**What `v3` changed in `messenger.py`:**
- Split session init into `_init_sender_session` and `_init_receiver_session`.
- Added `_kdf_rk(rk, dh_out)` and `_dh_ratchet(state, peer_dh_public)`.
- Every time a party receives a message with a **new** `header["dh"]`:
  1. Computes fresh DH with its current `dhs["private"]` and `peer_dh_public` → updates `rk` and gets a brand new `ck_r`.
  2. Generates a **brand new** local DH keypair `dhs = generate_eg()` (discarding the old private key) → updates `rk` again and gets a brand new `ck_s`.

**Why this works (plain English):**
- Even if an attacker steals your entire state (`rk`, `ck_s`, `ck_r`, `dhs`), the moment either side sends a new DH public key, a fresh DH secret is mixed into `rk`. Without the new private key, the attacker is locked out again (**break-in recovery / post-compromise security**).

**Result (`experiments/logs/v3_output.txt`):**
- `run_tests.py`: **18/18 passed**.
- `e03_v3_limits.py` (**1/3 passed**):
  - `E05_Full_Break_In_Recovery ✓`: Real Bob decrypted the secret; attacker (`Strategy A` & `Strategy B`) failed.
  - `E06_Cross_Ratchet_Out_Of_Order ✗`: `pkt3` arrived first and ratcheted `ck_r` away; delayed `pkt2` failed (`MAC check failed`).
  - `E07_Forged_DH_State_Corruption ✗`: A forged packet with a fake `dh` key triggered `_dh_ratchet` **before** `decrypt_with_gcm` failed — corrupting Bob's state so the next genuine packet failed too!

**Slide-ready pills:**
- **Problem:** Stolen `ck` could be cranked forward to read future messages (`E05`).
- **Change:** `_dh_ratchet` rotates DH keypairs on every turn and refreshes `rk`, `ck_r`, `ck_s`.
- **Result:** `E05 ✓` (break-in recovery works).
- **Still broken:** Delayed msgs across turns fail (`E06`); forged DH packet corrupts state (`E07`).

---

### Step 4: `v3 → v4` — Skipped-Key Cache (`mkskipped`)

**What `v4` changed in `messenger.py` (on git tag `v4`):**
- Added counters `ns` (send count), `nr` (receive count), `pn` (previous send chain length) to state and `header` (`"pn"`, `"n"`).
- Added `_skip_message_keys(state, until)`: when a message arrives with a higher `n` (or a new `dh` with `pn > nr`), instead of throwing away intermediate `mk`s, it stores them in `state["mkskipped"][(dh_pub, msg_num)] = mk`.
- When the delayed message finally arrives, Bob looks up `(header["dh"], header["n"])` in `mkskipped`, decrypts it, and **deletes** that key so it can't be replayed.

**Result (`experiments/logs/v4_output.txt` on tag `v4`):**
- `run_tests.py`: **18/18 passed**.
- `e04_v4_limits.py` (**1/3 passed**):
  - `E06_Multi_Turn_Out_Of_Order_And_Loss ✓`: `m5`, `m2`, `m4` decrypted out of order; lost `m3` cached; replay of `m2` rejected.
  - `E07_Forged_DH_State_Corruption_With_Counters ✗`: Forged DH packet still mutates state before `decrypt_with_gcm` fails, breaking the next genuine message.
  - `E08_Huge_Skip_Memory_DoS ✗`: A bogus packet claiming `n=5000` forced `_skip_message_keys` to cache **4,999 keys** (limit 100) — memory DoS!

**Slide-ready pills:**
- **Problem:** Out-of-order / lost messages across DH turns failed (`E06`).
- **Change:** Added `(pn, n)` counters + `_skip_message_keys` cache (`mkskipped`), deleted on use.
- **Result:** `E06 ✓` (handles reordering, loss, and replay).
- **Open limits (for Part 3!):** `E07` non-atomic state rollback; `E08` unbounded `mkskipped` memory DoS.

---

## 4. Slide 16 — Experiments Matrix (`✓` / `✗`)

| Experiment | What it tests | `v0` | `v1` | `v2` | `v3` | `v4` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Suite (`run_tests.py`)** | 18 functional + extra-credit tests | 15/18 | 17/18 | 18/18 | 18/18 | 18/18 |
| **`E01`** | Government escrow decryption | ✗ | ✓ | ✓ | ✓ | ✓ |
| **`E02`** | Header tampering rejected (AAD) | ✗ | ✓ | ✓ | ✓ | ✓ |
| **`E03`** | Replay attack rejected | ✗ | ✗ | ✓ | ✓ | ✓ |
| **`E04`** | Forward secrecy (past msgs safe) | ✗ | ✗ | ✓ | ✓ | ✓ |
| **`E05`** | Break-in recovery (future msgs safe) | — | — | ✗ | ✓ | ✓ |
| **`E06`** | Out-of-order & lost messages | — | — | ✗ (v2) | ✗ (cross-DH) | ✓ |
| **`E07`** | Forged DH packet doesn't corrupt state | — | — | — | ✗ | ✗ |
| **`E08`** | Bounded `mkskipped` (no skip-DoS) | — | — | — | — | ✗ |

---

## 5. Part 3 — "Limits & Open Questions" + Appendix A2 Commands

Use `E07` and `E08` directly on your **Limits & Open Questions** slide:
1. **No atomic rollback on forged DH packets (`E07`):** `receive_message` updates `rk`/`dhs`/`ck_r` *before* `decrypt_with_gcm` verifies the tag — one forged packet desyncs the session.
2. **Unbounded skipped-key cache (`E08`):** No `MAX_SKIP` check on `header["n"]` — an attacker sending `n=5000` forces 4,999 `KDF` steps and memory allocation.
3. **Trusted Government key:** By design, Gov can decrypt any message (`v_gov, c_gov, iv_gov`) if its private key is compromised.

**Commands for Appendix A2 (reproducible):**
```bash
git checkout v0 && python experiments/e01_v0_limits.py
git checkout v2 && python experiments/e02_v2_limits.py
git checkout v3 && python experiments/e03_v3_limits.py
git checkout v4 && python experiments/e04_v4_limits.py
```
