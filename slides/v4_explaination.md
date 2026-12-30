# Giải thích Toàn diện Phiên bản `v4` (`tag: v4` — Commit `7d3879d`)

Tài liệu này giải thích **mọi thay đổi và cơ chế mới trong phiên bản `v4`** (xây dựng trực tiếp trên nền [v3_explaination.md](v3_explaination.md), `tag: v3` — commit `277abe7`): từ mục tiêu hoàn thiện **Mục 4.1 Bonus (Tin nhắn đến trễ, mất hoặc đảo thứ tự)** theo đúng đặc tả **Signal Double Ratchet (Section 2.6 & 3.5)**, phân tích vai trò bộ ba bộ đếm `ns`, `nr`, `pn` và cấu trúc bảng băm `mkskipped[(dh_pub, n)] -> mk`, giải phẫu từng dòng code mới & diff thực tế trong [messenger.py](../starter-code/project2/src/messenger.py), theo dõi biến đổi trạng thái qua kịch bản `E06` (`m5 -> m2 -> m4`, mất `m3`), đối chiếu toàn bộ kết quả kiểm thử & thực nghiệm thực tế từ [v4_output.txt](../experiments/logs/v4_output.txt), phân tích **hai lỗ hổng DoS / bộ nhớ còn lại (`E07`, `E08`)** dẫn trực tiếp tới bản tối ưu cuối `v5`, cho đến bộ 7 câu hỏi luyện **Vấn đáp (Oral Defense — 50% điểm)**.

---

## 1. Mục tiêu & Ý tưởng nâng cấp `v3 → v4` (Mục 4.1 Bonus — Tin nhắn đến trễ, mất hoặc đảo thứ tự)

### 1.1. Tại sao mạng thực tế phá vỡ giả định giao đúng thứ tự của `v3`?

Ở `v3`, giao thức **DH Double Ratchet** đã hoàn thành xuất sắc hai bài toán bảo mật nền tảng:
- **Forward Secrecy** (từ `v2`, `E04` PASS): lộ trạng thái hiện tại không đọc được quá khứ.
- **Break-in Recovery / PCS** (`v3`, `E05` PASS): sau 1 vòng ping-pong đầy đủ (Full-RTT), lộ trạng thái cũng không đọc được tương lai.

Tuy nhiên, `v3` vẫn **ngầm giả định mạng luôn giao gói tin theo đúng thứ tự FIFO và không bao giờ mất gói**. Trên mạng thực tế (UDP, Wi-Fi chập chờn, chuyển mạng 4G/5G, định tuyến đa đường, hàng đợi push notification), **hai kiểu đảo thứ tự** luôn xảy ra thường xuyên:

1. **Đảo thứ tự trong cùng một chuỗi đối xứng (*Single-Chain Out-of-Order*)**: Alice gửi `First`, `Second` liên tiếp dưới cùng khóa `d_{A1}`, nhưng Bob nhận `Second` trước `First` (`E06_Out_Of_Order_Delivery` trong [e02_v2_limits.py](../experiments/e02_v2_limits.py)). Ở `v2`/`v3`, Bob dùng khóa tin #0 để giải mã tin #1 → `MAC check failed`!
2. **Đảo thứ tự xuyên qua bước xoay DH Ratchet (*Cross-Ratchet Out-of-Order*)**: Alice gửi `m1, m2, m3` dưới `d_{A1}`; Bob nhận `m1` rồi trả lời `r1`; Alice xoay DH sang `d_{A2}` và gửi `m4, m5`. Vì nghẽn mạng, `m3` **mất vĩnh viễn**, còn thứ tự Bob nhận là **`m5 -> m2 -> m4`** (`E06_Multi_Turn_Out_Of_Order_And_Loss` trong [e04_v4_limits.py](../experiments/e04_v4_limits.py)). Ở `v3`, ngay khi `m5` (`d_{A2}`) tới, Bob chạy `_dh_ratchet` và **xóa vĩnh viễn `ck_r` của `d_{A1}`**, khiến `m2` đến trễ không bao giờ giải mã được nữa!

> [!NOTE]
> **Nguyên tắc cô lập thay đổi (`v3 → v4`)**: `v4` giữ nguyên **100%** chỉ import 9/9 hàm từ `lib.py` (chưa thêm `copy`), giữ nguyên `_kdf_rk`, `_kdf_ck`, `_encrypt_key_for_gov`, `_init_sender_session`/`_init_receiver_session` bất đối xứng và `authenticated_data=str(header)`. Thay đổi duy nhất là bổ sung **bộ đếm `ns`, `nr`, `pn`**, **bảng băm khóa bỏ qua `mkskipped`**, và mở rộng **header từ 5 → 7 trường**. `v4` cố ý **chưa** thêm `MAX_SKIP` và **chưa** thêm *atomic state rollback* để đo đạc chính xác hai lỗ hổng cuối cùng (`E07`, `E08`) trước khi chốt ở `v5`.

### 1.2. Luồng trao đổi đảo thứ tự xuyên DH Ratchet (`m5 -> m2 -> m4`, mất `m3`)

```mermaid
sequenceDiagram
    participant Alice as "Alice (d_A1 -> d_A2)"
    participant Net as "Mang (delay / loss / reorder)"
    participant Bob as "Bob (mkskipped)"

    Alice->>Bob: "m1 (dh=d_A1, pn=0, n=0) [den dung luc]"
    Note over Bob: "Giai ma m1; nr=1, dhr=d_A1, sinh d_B1"
    Alice->>Net: "m2 (dh=d_A1, pn=0, n=1) [tre]"
    Alice->>Net: "m3 (dh=d_A1, pn=0, n=2) [MAT]"

    Bob->>Alice: "r1 (dh=d_B1, pn=0, n=0)"
    Note over Alice: "_dh_ratchet: pn=3, ns=0, sinh d_A2"

    Alice->>Net: "m4 (dh=d_A2, pn=3, n=0) [tre]"
    Alice->>Net: "m5 (dh=d_A2, pn=3, n=1) [den TRUOC]"

    Net->>Bob: "Giao m5 (dh=d_A2, pn=3, n=1)"
    Note over Bob: "Luu (d_A1,1)->mk_2, (d_A1,2)->mk_3"
    Note over Bob: "_dh_ratchet -> d_A2; luu (d_A2,0)->mk_4"
    Note over Bob: "Giai ma m5 bang mk_5; nr=2"

    Net->>Bob: "Giao m2 tre (dh=d_A1, pn=0, n=1)"
    Note over Bob: "Tim thay (d_A1,1) trong mkskipped"
    Note over Bob: ".pop() va giai ma m2; con lai (d_A1,2)"

    Net->>Bob: "Giao m4 tre (dh=d_A2, pn=3, n=0)"
    Note over Bob: "Tim thay (d_A2,0) trong mkskipped"
    Note over Bob: ".pop() va giai ma m4; con lai (d_A1,2) cho m3 mat"
```

### 1.3. Kiến trúc rẽ nhánh xử lý gói tin trong `receive_message` (`v4`)

```mermaid
flowchart TD
    IN["Nhan (header, ciphertext)"] --> VAL["Kiem tra schema 7 truong + pn, n la int >= 0 (khong bool)"]
    VAL --> INIT{"Chua co self.conns[name]?"}
    INIT -->|Co| IR["_init_receiver_session(name)"]
    INIT -->|Khong| CHK{"(header['dh'], header['n']) in mkskipped?"}
    IR --> CHK
    CHK -->|Co| POP["mk = mkskipped.pop(skip_key)"]
    POP --> DEC1["decrypt_with_gcm(..., AAD=str(header)) -> return"]
    CHK -->|Khong| DH{"header['dh'] != state['dhr']?"}
    DH -->|Co| SKIP1["_skip_message_keys(state, header['pn'])"]
    SKIP1 --> DHR["_dh_ratchet(state, header['dh']): pn=ns, ns=0, nr=0"]
    DH -->|Khong| STALE{"header['n'] < state['nr']?"}
    DHR --> STALE
    STALE -->|Co| ERR["raise ValueError('Replay or stale message detected!')"]
    STALE -->|Khong| SKIP2["_skip_message_keys(state, header['n'])"]
    SKIP2 --> KDF["mk, ck_r = _kdf_ck(ck_r); nr += 1"]
    KDF --> DEC2["decrypt_with_gcm(..., AAD=str(header)) -> return"]
```

---

## 2. Cơ chế thuật toán Out-of-Order của Signal Double Ratchet (Section 2.6 & 3.5)

### 2.1. Vai trò bộ ba bộ đếm `ns`, `nr`, `pn`

Để nhận biết chính xác vị trí của từng gói tin trong dòng thời gian hai chiều mà không cần tin cậy thứ tự mạng, `v4` bổ sung 3 số nguyên không âm vào mỗi kết nối `self.conns[name]` (và đưa `pn`, `n` vào header gói tin):

| Biến trạng thái | Trường header tương ứng | Ý nghĩa chính xác | Khi nào thay đổi? |
| :--- | :---: | :--- | :--- |
| **`ns`** (*next send*) | `header["n"]` | Số thứ tự (0-indexed) của tin nhắn **tiếp theo** sẽ gửi trên chuỗi gửi hiện tại `ck_s` | Khởi tạo `0`; tăng `+1` sau mỗi lần `send_message` (`L255-L256`); reset về `0` khi `_dh_ratchet` (`L226`) |
| **`nr`** (*next receive*) | *(chỉ ở phía nhận)* | Số thứ tự (0-indexed) của tin nhắn **chưa xử lý tiếp theo** trên chuỗi nhận hiện tại `ck_r` | Khởi tạo `0`; tăng `+1` khi lưu khóa bỏ qua (`L205`) hoặc khi giải mã đúng lượt (`L320`); reset về `0` khi `_dh_ratchet` (`L227`) |
| **`pn`** (*previous chain length*) | `header["pn"]` | Tổng số tin nhắn mình đã gửi ở **chuỗi gửi trước đó** (ngay trước khi xoay sang `dhs` hiện tại) | Khởi tạo `0`; cập nhật `state["pn"] = state["ns"]` ngay khi `_dh_ratchet` (`L225`) |

> [!TIP]
> **Mấu chốt của `header["pn"]` khi mất tin cuối chuỗi cũ**: Giả sử Alice gửi `m1 (n=0)`, `m2 (n=1)`, `m3 (n=2)` rồi xoay sang `d_{A2}` và gửi `m4 (n=0)`. Nếu Bob chỉ mới nhận `m1` (`nr = 1`) và `m2`, `m3` chưa tới, làm sao Bob biết phải lưu trước bao nhiêu khóa của chuỗi `d_{A1}` trước khi hủy `ck_r` cũ để xoay sang `d_{A2}`? **Chính nhờ `header["pn"] = 3` đi kèm `m4` (hoặc `m5`)!** Bob chỉ việc chạy `_skip_message_keys(state, 3)` để tính và cất sẵn khóa cho `n = 1` và `n = 2` (vì `nr = 1 < 3`), rồi mới an toàn gọi `_dh_ratchet`!

### 2.2. Cấu trúc bảng băm `mkskipped[(dh_pub, n)] -> mk`

Mỗi mục trong từ điển `state["mkskipped"]` ánh xạ:
- **Khóa (key)**: bộ 2 phần tử `(dh_pub, n)` — trong đó `dh_pub: bytes` là khóa công khai DH ratchet của người gửi (DER-encoded P-384) và `n: int` là chỉ số tin nhắn trong chuỗi gửi gắn với `dh_pub` đó.
- **Giá trị (value)**: `mk: bytes` — khóa AES-256 dẫn xuất sẵn từ `_kdf_ck(ck_r)` dành riêng cho đúng tin nhắn đó.

**Tại sao khóa bắt buộc phải là cặp `(dh_pub, n)` mà không thể chỉ dùng `n`?**
- Mỗi lần xoay DH Ratchet, `_dh_ratchet` **reset bộ đếm `nr = 0` và `ns = 0`** (`L226-L227`).
- Do đó tin nhắn `m2` ở chuỗi cũ (`d_{A1}`) có `n = 1`, và tin nhắn `m5` ở chuỗi mới (`d_{A2}`) **cũng có `n = 1`**!
- Nếu chỉ đánh khóa bằng `n`, khóa của `m2` sẽ đè hoặc trùng với `m5`, gây giải mã sai (*key collision*) và làm vỡ bảo mật xuyên chuỗi. Cặp `(dh_pub, n)` định danh **duy nhất tuyệt đối** mọi tin nhắn trong toàn bộ lịch sử phiên!

### 2.3. Giữ nguyên Forward Secrecy & chống Replay nhờ `.pop()` + `header["n"] < state["nr"]`

Khi cho phép lưu khóa `mk` để đợi tin nhắn trễ, ta phải cẩn thận không làm suy yếu hai tính chất đã đạt ở `v2` (`E03` & `E04`). `v4` bảo vệ cả hai bằng **3 cơ chế kết hợp**:

1. **Xóa ngay khóa cũ bằng `.pop(skip_key)` (`L305-L309`)**:
   - Ngay khi tin trễ tìm thấy `(header["dh"], header["n"])` trong `mkskipped`, `v4` lấy và **xóa vĩnh viễn** mục đó khỏi bảng băm bằng `.pop(skip_key)` **trước** khi giải mã và trả về.
   - Sau đó, kẻ tấn công phát lại (*replay*) cùng gói tin trễ sẽ không còn tìm thấy nó trong `mkskipped` nữa; đồng thời kẻ trộm bộ nhớ sau thời điểm nhận cũng **không thể giải mã lại `m2`** (bảo toàn Forward Secrecy cho các tin trễ đã nhận).
2. **Chặn bộ đếm cũ trong chuỗi hiện tại (`L315-L316`)**:
   - Nếu `(header["dh"], header["n"])` không nằm trong `mkskipped` và `header["dh"] == state["dhr"]`, mọi tin nhắn có `header["n"] < state["nr"]` đều chắc chắn là **tin nhắn đã nhận rồi hoặc đã bị từ chối/phát lại**!
   - Dòng `L315-L316` ném ngay `ValueError("Replay or stale message detected!")` trước khi động vào `_kdf_ck`. (Điều này giải thích vì sao ở `v4_output.txt`, `E03 Replay Attack` chuyển thông báo lỗi từ `MAC check failed` sang **`ValueError: Replay or stale message detected!`**.)
3. **Khóa toàn vẹn `dh`, `pn`, `n` trong `str(header)` AAD (`L269`, `L308`, `L322`)**:
   - Cả nhánh thông thường lẫn nhánh `mkskipped` đều truyền `authenticated_data=str(header)` vào `decrypt_with_gcm`.
   - Kẻ tấn công không thể sửa `n` hoặc `pn` trên đường truyền để ép nạn nhân bỏ qua sai chỉ số hoặc lừa sử dụng sai khóa đã lưu.

> [!WARNING]
> **Chi tiết tinh tế về phát lại tin cũ thuộc DH trước (sẽ được vá ở `v5`)**:
> Nếu `m2` (thuộc `d_{A1}` cũ) đã bị `.pop()` khỏi `mkskipped` rồi kẻ tấn công **phát lại `m2` lần thứ 2**, `m2` không còn trong `mkskipped` nên luồng rơi xuống `L311` (`if header["dh"] != state["dhr"]:`). Vì `d_{A1} != d_{A2}`, `v4` **tưởng nhầm `d_{A1}` là một khóa DH mới**, lưu thêm 1 khóa giả vào `mkskipped` (làm `len(mkskipped)` tăng từ `1` lên `2` trong `E06`!) rồi mới ném `ValueError: MAC check failed`. Điểm bất thường này đã được ghi nhận rõ trong [v4_output.txt](../experiments/logs/v4_output.txt) và sẽ bị triệt tiêu hoàn toàn bởi *atomic state rollback* ở `v5`!

---

## 3. Giải phẫu từng dòng code của `messenger.py` (`v4`) & So sánh Diff `v3 → v4`

Toàn bộ file [messenger.py](../starter-code/project2/src/messenger.py) ở `tag: v4` (commit `7d3879d`) dài **324 dòng** (tăng **57 dòng** so với 267 dòng của `v3`). Danh sách import vẫn **chỉ gồm đúng 9/9 hàm từ `lib.py`**.

### 3.1. Bảng ánh xạ số dòng chính xác của `MessengerClient` (`v4`)

| Thành phần | Vị trí dòng (`v4`) | Thay đổi so với `v3` (`277abe7`) |
| :--- | :---: | :--- |
| Header comment mô tả phiên bản | `L1-L13` | Cập nhật tiêu đề & mô tả `v4` (`ns`/`nr`/`pn`/`mkskipped`, giới hạn `E07`/`E08`) |
| `from lib import (...)` | `L14-L25` | Không đổi (chỉ `lib`, đủ 9/9 hàm, **chưa** import `copy`) |
| `class MessengerClient` | `L28` | — |
| `__init__` | `L29-L40` | Không đổi |
| `generate_certificate` | `L42-L60` | Không đổi |
| `receive_certificate` | `L62-L83` | Không đổi |
| `_encrypt_key_for_gov` | `L85-L101` | Không đổi |
| **`_init_sender_session`** | **`L103-L129`** | Thêm `"ns": 0`, `"nr": 0`, `"pn": 0`, `"mkskipped": {}` (`L125-L128`) |
| **`_init_receiver_session`** | **`L131-L158`** | Thêm `"ns": 0`, `"nr": 0`, `"pn": 0`, `"mkskipped": {}` (`L154-L157`) |
| `_kdf_rk` | `L160-L172` | Không đổi (`hkdf(dh_out, rk, "v3-rk-ratchet")` tại `L172`) |
| `_kdf_ck` | `L174-L186` | Không đổi (`"v0-msg-key"` tại `L184`, `"v2-chain-key"` tại `L185`) |
| **`_skip_message_keys`** | **`L188-L205`** | **Hàm helper mới**: kiểm tra `ck_r is not None` (`L201`), vòng lặp `while state["nr"] < until:` đẩy `(state["dhr"], state["nr"]) -> mk` (`L202-L205`) |
| **`_dh_ratchet`** | **`L207-L235`** | Thêm reset bộ đếm `pn = ns`, `ns = 0`, `nr = 0` (`L225-L227`) trước 2 bước `_kdf_rk` (`L228-L235`) |
| **`send_message`** | **`L237-L270`** | Lưu `msg_num = state["ns"]`, tăng `state["ns"] += 1` (`L255-L256`), header **7 trường** thêm `"pn"` (`L262`) và `"n"` (`L263`) |
| **`receive_message`** | **`L272-L324`** | Schema **7 trường** + kiểm tra `pn, n` kiểu `int` không âm không phải `bool` (`L287-L298`), tra cứu & `.pop()` `mkskipped` (`L304-L309`), `_skip_message_keys(state, header["pn"])` trước `_dh_ratchet` (`L311-L313`), chặn `header["n"] < state["nr"]` (`L315-L316`), `_skip_message_keys(state, header["n"])` (`L318`), tăng `nr += 1` (`L320`) |

### 3.2. Diff thực tế `git diff v3..v4 -- starter-code/project2/src/messenger.py`

```diff
--- a/starter-code/project2/src/messenger.py
+++ b/starter-code/project2/src/messenger.py
@@ -2,14 +2,14 @@
 # CS 255
 # 1/12/25
 #
-# messenger.py — v3: Full Diffie-Hellman Double Ratchet (Sec 2.2 - 2.3)
+# messenger.py — v4: Out-of-Order, Late, and Lost Messages (Sec 4.1 Bonus)
 # ______________
-# Extends v2 with a full Diffie-Hellman ratchet layered over the symmetric-key
-# sending and receiving chains. Each DH turn refreshes the root key and rotates
-# ephemeral DH key pairs, discarding previous keys to provide break-in recovery
-# (post-compromise security) in addition to replay protection and forward
-# secrecy. Still lacks out-of-order message delivery (pn/n/mkskipped) and
-# atomic state rollback on decryption failure.
+# Extends v3 with Signal Double Ratchet message counters (ns, nr, pn) and a
+# skipped-message-key cache (mkskipped) keyed by (dh_pub, n). Enables
+# decryption of delayed and out-of-order messages both within a single chain
+# and across DH ratchet turns, while permanently deleting each skipped key on
+# use and rejecting stale/replayed counters. Still lacks atomic state rollback
+# on decryption failure and a MAX_SKIP bound on mkskipped (addressed in v5).
 ###############################################################################
 from lib import (
     gen_random_salt,
@@ -122,6 +122,10 @@ class MessengerClient:
             "dhr": dhr,
             "ck_s": ck_s,
             "ck_r": None,
+            "ns": 0,
+            "nr": 0,
+            "pn": 0,
+            "mkskipped": {},
         }
 
     def _init_receiver_session(self, name: str) -> None:
@@ -147,6 +151,10 @@ class MessengerClient:
             "dhr": None,
             "ck_s": None,
             "ck_r": None,
+            "ns": 0,
+            "nr": 0,
+            "pn": 0,
+            "mkskipped": {},
         }
 
     def _kdf_rk(self, rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
@@ -177,12 +185,32 @@ class MessengerClient:
         next_ck = hmac_to_hmac_key(ck, "v2-chain-key")
         return mk, next_ck
 
+    def _skip_message_keys(self, state: dict, until: int) -> None:
+        """
+        Advance the current receiving chain up to message index `until`,
+        caching skipped per-message keys under (state["dhr"], nr) so delayed
+        or out-of-order messages can be decrypted later (Section 4.1).
+
+        Inputs:
+            state: dict (connection state for peer)
+            until: int (target message index to advance nr to)
+
+        Returns:
+            None
+        """
+        if state["ck_r"] is not None:
+            while state["nr"] < until:
+                mk, state["ck_r"] = self._kdf_ck(state["ck_r"])
+                state["mkskipped"][(state["dhr"], state["nr"])] = mk
+                state["nr"] += 1
+
     def _dh_ratchet(self, state: dict, peer_dh_public: bytes) -> None:
         """
-        Perform a full Diffie-Hellman ratchet step in-place: derive a new
+        Perform a full Diffie-Hellman ratchet step in-place: record the
+        previous sending chain length (pn), reset ns and nr, derive a new
         receiving chain using the current local DH key pair and the peer's new
         public key, then generate a fresh local DH key pair (discarding the old
-        one) and derive a new sending chain (Sections 2.2 - 2.3).
+        one) and derive a new sending chain (Sections 2.2 - 2.3, 4.1).
 
         Inputs:
             state: dict (connection state for peer)
@@ -194,6 +222,9 @@ class MessengerClient:
         if peer_dh_public == state["dhs"]["public"]:
             raise ValueError("Invalid peer DH public key!")
 
+        state["pn"] = state["ns"]
+        state["ns"] = 0
+        state["nr"] = 0
         state["dhr"] = peer_dh_public
         state["rk"], state["ck_r"] = self._kdf_rk(
             state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
@@ -221,11 +252,15 @@ class MessengerClient:
             self._init_sender_session(name)
 
         state = self.conns[name]
+        msg_num = state["ns"]
+        state["ns"] += 1
         mk, state["ck_s"] = self._kdf_ck(state["ck_s"])
         receiver_iv = gen_random_salt()
         v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)
         header = {
             "dh": state["dhs"]["public"],
+            "pn": state["pn"],
+            "n": msg_num,
             "receiver_iv": receiver_iv,
             "v_gov": v_gov,
             "c_gov": c_gov,
@@ -249,18 +284,40 @@ class MessengerClient:
             raise ValueError("Missing identity or peer certificate!")
 
         header, ciphertext = message
-        required_fields = {"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
-        if not isinstance(header, dict) or not required_fields.issubset(header.keys()):
+        required_fields = {"dh", "pn", "n", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
+        if (
+            not isinstance(header, dict)
+            or not required_fields.issubset(header.keys())
+            or not isinstance(header["pn"], int)
+            or isinstance(header["pn"], bool)
+            or header["pn"] < 0
+            or not isinstance(header["n"], int)
+            or isinstance(header["n"], bool)
+            or header["n"] < 0
+        ):
             raise ValueError("Malformed message header!")
 
         if name not in self.conns:
             self._init_receiver_session(name)
 
         state = self.conns[name]
+        skip_key = (header["dh"], header["n"])
+        if skip_key in state["mkskipped"]:
+            mk = state["mkskipped"].pop(skip_key)
+            return decrypt_with_gcm(
+                mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
+            )
+
         if header["dh"] != state["dhr"]:
+            self._skip_message_keys(state, header["pn"])
             self._dh_ratchet(state, header["dh"])
 
+        if header["n"] < state["nr"]:
+            raise ValueError("Replay or stale message detected!")
+
+        self._skip_message_keys(state, header["n"])
         mk, state["ck_r"] = self._kdf_ck(state["ck_r"])
+        state["nr"] += 1
         plaintext = decrypt_with_gcm(
             mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
         )
```

### 3.3. Phân tích 5 điểm kỹ thuật trọng yếu

1. **`_skip_message_keys` (`L188-L205`)**:
   - Guard `if state["ck_r"] is not None:` (`L201`) cực kỳ quan trọng cho **tin nhắn đầu tiên** của phiên khi Bob vừa chạy `_init_receiver_session` (`ck_r = None`, `dhr = None`): khi `header["dh"] != None`, Bob gọi `_skip_message_keys(state, header["pn"])` trước `_dh_ratchet`, guard này giúp hàm thoát êm thay vì gọi `_kdf_ck(None)`!
   - Không có `MAX_SKIP` trong vòng `while state["nr"] < until:` (`L202`): chính khoảng hở có chủ đích này gây ra **`E08_Huge_Skip_Memory_DoS`**.
2. **`_dh_ratchet` (`L225-L227`)**:
   - Ghi nhận độ dài chuỗi gửi vừa kết thúc (`state["pn"] = state["ns"]`) **trước khi** reset `state["ns"] = 0` và `state["nr"] = 0`. Lưu ý `state["mkskipped"]` **không bị xóa** khi xoay DH để các tin nhắn trễ từ chuỗi cũ vẫn có thể được giải mã sau này!
3. **Header 7 trường được khóa toàn vẹn trong `str(header)` AAD (`L260-L269`, `L287-L298`)**:
   - Mở rộng từ 5 → 7 trường: `{"dh", "pn", "n", "receiver_iv", "v_gov", "c_gov", "iv_gov"}`.
   - Kiểm tra chặt kiểu dữ liệu cho `pn` và `n`: phải là `int`, **loại trừ `bool`** (vì trong Python `isinstance(True, int) == True`!), và không âm (`>= 0`).
   - Do `gov_decrypt` trong [test_messenger.py](../starter-code/project2/tests/test_messenger.py#L28-L36) dùng `authenticated_data=str(header)` và chỉ đọc `v_gov`, `c_gov`, `iv_gov`, `receiver_iv`, việc thêm `pn` và `n` vẫn **tương thích 100%** với `test_05` và `test_16`!
4. **Thứ tự kiểm tra trong `receive_message` (`L304-L323`)**:
   - Phải tra cứu `mkskipped` **đầu tiên** (`L304-L309`), *trước* bước kiểm tra `header["dh"] != state["dhr"]` (`L311`). Nếu đặt sau, khi `m2` (DH cũ `d_{A1}`) tới sau `m5` (DH mới `d_{A2}`), chương trình sẽ kích hoạt nhầm `_dh_ratchet` thay vì lấy khóa từ `mkskipped`!
   - Trước khi xoay DH (`L312`), phải gọi `_skip_message_keys(state, header["pn"])` để cứu nốt các tin chưa tới của chuỗi cũ; sau khi xoay DH (`L318`), gọi `_skip_message_keys(state, header["n"])` để cứu các tin bị vượt mặt trong chuỗi mới.
5. **Tách riêng 2 lời gọi `_skip_message_keys` đúng Signal spec Section 3.5**:
   - Lần 1 (`until = header["pn"]` tại `L312`): đóng gói các khóa bị thiếu ở **cuối chuỗi cũ**.
   - Lần 2 (`until = header["n"]` tại `L318`): đóng gói các khóa bị thiếu ở **đầu/giữa chuỗi mới**.

### 3.4. Bảng Ablation: *"Nếu bỏ hoặc viết sai dòng này thì hỏng kịch bản nào?"*

| Dòng code trong `messenger.py` (`v4`) | Lỗi giả định nếu bỏ / viết sai | Tính chất bị vỡ & Test/Thực nghiệm hỏng ngay |
| :--- | :--- | :--- |
| `L125-L128` / `L154-L157`: Khởi tạo `ns, nr, pn, mkskipped` | Quên thêm `"mkskipped": {}` hoặc đặt `pn = 1` | Ném `KeyError` ngay ở tin đầu tiên (`test_03..18`) hoặc `_skip_message_keys` sinh thừa 1 khóa rác ở mỗi phiên. |
| `L201`: `if state["ck_r"] is not None:` | Bỏ kiểm tra `None` | Khi Bob nhận tin #1 của phiên (`ck_r = None`), nếu `header["pn"] > 0` sẽ gọi `_kdf_ck(None)` gây `TypeError`. |
| `L204`: `mkskipped[(state["dhr"], state["nr"])] = mk` | Chỉ dùng `state["nr"]` làm key (bỏ `state["dhr"]`) | Đụng độ khóa giữa `m2` (`d_{A1}, n=1`) và `m5` (`d_{A2}, n=1`) → **`E06_Multi_Turn_Out_Of_Order_And_Loss` FAIL**! |
| `L225-L227`: `pn = ns; ns = 0; nr = 0` | Quên reset `nr = 0` hoặc quên lưu `pn = ns` | Quên lưu `pn`: đối phương không biết độ dài chuỗi cũ → **`E06` FAIL** (mất `m2`); quên reset `nr`: `m4 (n=0)` bị đánh dấu nhầm là replay (`0 < nr`) → **`test_04`, `test_10`, `E06` FAIL**! |
| `L289-L296`: Kiểm tra `not isinstance(..., bool)` và `>= 0` | Bỏ lọc `bool` hoặc `< 0` | Chấp nhận `n = True` (tương đương `1`) hoặc `n = -1` (làm trượt qua `while` nhưng vẫn gọi `_kdf_ck` sai chỉ số) → hỏng toàn vẹn giao thức. |
| `L306`: `mk = state["mkskipped"].pop(skip_key)` | Dùng `state["mkskipped"][skip_key]` (chỉ đọc, không xóa) | **Phá hủy Forward Secrecy & Anti-Replay**: phát lại `m2` lần 2 vẫn giải mã thành công → **`E06` FAIL** (`replay of m2 did not raise`)! |
| `L312`: `_skip_message_keys(state, header["pn"])` trước `_dh_ratchet` | Đảo xuống sau `_dh_ratchet` hoặc xóa bỏ | `ck_r` của `d_{A1}` bị ghi đè trước khi kịp trích khóa cho `m2` → **`E06_Cross_Ratchet_Out_Of_Order` & `e04 E06` FAIL**! |
| `L315-L316`: `if header["n"] < state["nr"]: raise ValueError` | Xóa bước kiểm tra này | Gói tin replay `n=0` khi `nr=2` đi tiếp vào `_skip_message_keys` rồi `_kdf_ck` với khóa sai (mất thông báo lỗi chủ động & làm lệch `ck_r`/`nr` dù giải mã thất bại)! |
| `L318`: `_skip_message_keys(state, header["n"])` | Bỏ dòng này | Trong cùng chuỗi (`e02 E06` hoặc `m5` đến trước `m4`), giải mã `m5` dùng nhầm khóa của `m4` → **`e02 E06` & `e04 E06` FAIL**! |

---

## 4. Minh họa từng bước biến đổi trạng thái qua kịch bản `E06` (`m5 -> m2 -> m4`, mất `m3`)

Bảng dưới đây theo dõi chính xác `ns`, `nr`, `pn`, `dhr`, và nội dung `mkskipped` của **Bob** (và phía **Alice**) qua đúng kịch bản **`E06_Multi_Turn_Out_Of_Order_And_Loss`** trong [e04_v4_limits.py](../experiments/e04_v4_limits.py#L52-L119).

Quy ước khóa: chuỗi 1 của Alice dùng `d_A1` sinh `mk_1 (n=0), mk_2 (n=1), mk_3 (n=2)`; chuỗi 1 của Bob dùng `d_B1` sinh `mk_r1 (n=0)`; chuỗi 2 của Alice dùng `d_A2` sinh `mk_4 (n=0), mk_5 (n=1)`.

| Bước | Sự kiện & Header gói tin | Trạng thái Alice (`dhs, ns, pn`) | Trạng thái Bob (`dhr, ns, nr, pn`) | `bob.conns["alice"]["mkskipped"]` | Kết quả |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **1** | Alice gửi `m1, m2, m3` (cùng `d_A1`):<br>`m1: (d_A1, pn=0, n=0)`<br>`m2: (d_A1, pn=0, n=1)`<br>`m3: (d_A1, pn=0, n=2)` *(mất)* | `dhs = d_A1`<br>`ns = 3`, `pn = 0` | *(chưa có)* | `{}` | 3 gói ra đường truyền |
| **2** | Bob nhận `m1` (`d_A1, pn=0, n=0`)<br>*(`_init_receiver_session` → `_dh_ratchet` sinh `d_B1` → `_kdf_ck` → `nr += 1`)* | *(không đổi)* | `dhr = d_A1`<br>`ns = 0`, `nr = 1`, `pn = 0` | `{}` | **`"Msg 1"`** |
| **3** | Bob gửi `r1` (`d_B1, pn=0, n=0`); Alice nhận `r1`<br>*(Alice `_dh_ratchet`: lưu `pn=3`, reset `ns=0, nr=0`, sinh `d_A2`)* | `dhs = d_A2`<br>`ns = 0`, `pn = 3` | `dhr = d_A1`<br>`ns = 1`, `nr = 1`, `pn = 0` | `{}` | Bob nhận xong setup `r1` |
| **4** | Alice gửi `m4, m5` (cùng `d_A2`):<br>`m4: (d_A2, pn=3, n=0)` *(trễ)*<br>`m5: (d_A2, pn=3, n=1)` *(tới trước)* | `dhs = d_A2`<br>`ns = 2`, `pn = 3` | *(chưa đổi)* | `{}` | Cả hai gói mang **`pn=3`** |
| **5** | **Bob nhận `m5`** (`d_A2, pn=3, n=1`)<br>1. `(d_A2, 1)` không có trong `mkskipped`<br>2. `d_A2 != d_A1` → `_skip_message_keys(state, pn=3)` cất `n=1, 2` của `d_A1`<br>3. `_dh_ratchet`: `pn=1, ns=0, nr=0, dhr=d_A2`, sinh `d_B2`<br>4. `_skip_message_keys(state, n=1)` cất `n=0` của `d_A2`<br>5. `_kdf_ck` lấy `mk_5`, `nr += 1` | *(không đổi)* | `dhr = d_A2`<br>`ns = 0`, **`nr = 2`**, `pn = 1` | `{(d_A1, 1): mk_2,`<br>` (d_A1, 2): mk_3,`<br>` (d_A2, 0): mk_4}`<br>*(3 khóa)* | **`"Msg 5"`** |
| **6** | **Bob nhận trễ `m2`** (`d_A1, pn=0, n=1`)<br>1. `(d_A1, 1)` **trúng `mkskipped`!**<br>2. **`.pop((d_A1, 1))`** lấy `mk_2` và xóa ngay<br>3. Giải mã với AAD `str(header)` và `return` ngay | *(không đổi)* | `dhr = d_A2`<br>`ns = 0`, `nr = 2`, `pn = 1`<br>*(không xoay DH!)* | `{(d_A1, 2): mk_3,`<br>` (d_A2, 0): mk_4}`<br>*(2 khóa)* | **`"Msg 2"`** |
| **7** | **Bob nhận trễ `m4`** (`d_A2, pn=3, n=0`)<br>1. `(d_A2, 0)` **trúng `mkskipped`!**<br>2. **`.pop((d_A2, 0))`** lấy `mk_4` và xóa ngay<br>3. Giải mã với AAD `str(header)` và `return` ngay | *(không đổi)* | `dhr = d_A2`<br>`ns = 0`, `nr = 2`, `pn = 1` | `{(d_A1, 2): mk_3}`<br>*(**1 khóa** cho `m3` mất)* | **`"Msg 4"`** |
| **8** | **Kẻ tấn công phát lại `m2`** (`d_A1, pn=0, n=1`)<br>1. `(d_A1, 1)` đã bị `.pop()` nên không còn trong `mkskipped`<br>2. Vì `v4` chưa có *atomic rollback*, `d_A1 != d_A2` kích hoạt nhầm `L312` (`until=0 < nr=2`, không thêm) và `_dh_ratchet` (đặt `nr=0`)<br>3. `L318` chạy `_skip_message_keys(state, 1)` nên **cache thêm 1 khóa rác `(d_A1, 0)`**<br>4. Giải mã bằng khóa sai → `MAC check failed` | *(không đổi)* | *(bị lệch do thiếu atomic rollback)* | `len = 2`<br>*(1 khóa `m3` + 1 khóa rác `(d_A1, 0)`!)* | **`ValueError`** (từ chối replay!) |

> [!IMPORTANT]
> **Quan sát sâu sắc từ bước 8**: Đoạn kiểm tra cuối trong `E06` cho thấy tại sao trên `v4` sau khi phát lại `m2`, `mkskipped` tăng từ `1` lên `2` (`mkskipped after replay=2` trong [v4_output.txt](../experiments/logs/v4_output.txt))! Chính xác là vì: sau khi `.pop()`, `m2` (`d_A1, pn=0, n=1`) lọt xuống `L311` (`d_A1 != d_A2`), gọi `_dh_ratchet` đặt lại `nr = 0`, rồi `L318` gọi `_skip_message_keys(state, 1)` **thêm 1 khóa rác `(d_A1, 0)`** vào `mkskipped` trước khi giải mã thất bại! Đây là bằng chứng sống động nhất chứng minh `v5` bắt buộc phải có **Atomic State Rollback**!

---

## 5. Kết quả Kiểm thử & Thực nghiệm thực tế (`v0 → v4`)

Toàn bộ số liệu của `v4` được trích nguyên văn từ [v4_output.txt](../experiments/logs/v4_output.txt) (commit `7d3879d`).

### 5.1. Bộ 18 bài test chính thức (`python G:\EncryptedChat\experiments\run_tests.py`)

| Chỉ số | `v0` (`72e33db`) | `v1` (`67c066a`) | `v2` (`bf10c0b`) | `v3` (`277abe7`) | `v4` (`7d3879d`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Tổng số test PASS** | `15 / 18` | `17 / 18` | `18 / 18` | `18 / 18` | **`18 / 18` (OK)** |
| **Failures / Errors** | `1 / 2` | `1 / 0` | `0 / 0` | `0 / 0` | **`0 / 0`** |
| **Thời gian chạy** | `0.294s` | `0.502s` | `0.448s` | `0.848s` | **`0.827s`** |
| `test_05` & `test_16` (Gov Decrypt) | ERROR | PASS | PASS | PASS | **PASS** *(header 7 trường tương thích)* |
| `test_07_message_replay_attack_detected` | FAIL | FAIL | PASS | PASS | **PASS** |
| `test_17` & `test_18` (EXTRA CREDIT) | PASS | PASS | PASS | PASS | **PASS** |

### 5.2. Tiến hóa kết quả qua các bộ thực nghiệm (`e01`, `e02`, `e03`, `e04`)

| Bộ thực nghiệm & Kịch bản | `v0` | `v1` | `v2` | `v3` | `v4` (`7d3879d`) | Output thực tế verbatim từ [v4_output.txt](../experiments/logs/v4_output.txt) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`e01` — E01** Government Escrow | `[FAIL]` | `[PASS]` | `[PASS]` | `[PASS]` | **`[PASS]`** | `government decrypted 'Hello'` |
| **`e01` — E02** Header Tampering AAD | `[FAIL]` | `[PASS]` | `[PASS]` | `[PASS]` | **`[PASS]`** | `rejected tampered header (ValueError: MAC check failed)` |
| **`e01` — E03** Replay Attack | `[FAIL]` | `[FAIL]` | `[PASS]` | `[PASS]` | **`[PASS]`** | `rejected replayed packet (ValueError: Replay or stale message detected!)` |
| **`e01` — E04** Forward Secrecy | `[FAIL]` | `[FAIL]` | `[PASS]` | `[PASS]` | **`[PASS]`** | `past message #3 could not be decrypted from stolen state` |
| **`e02` — E04** Rigorous Forward Secrecy | — | — | `[PASS]` | — | **`[PASS]`** | `no past message decrypted from 6 state bytes x 59 labels across steps 0..5` |
| **`e02` — E05** Break-in Recovery *(half-RTT)* | — | — | `[FAIL]` | — | **`[FAIL]`** | `stolen_bob recovered post-compromise secret 'Post-compromise secret'` *(giữ nguyên bản chất half-RTT như giải thích ở `v3`)* |
| **`e02` — E06** Out-of-Order Delivery *(single-chain)* | — | — | `[FAIL]` | — | **`[PASS]`** | `both out-of-order messages decrypted cleanly ('Second', 'First')` *(chuyển `[FAIL] -> [PASS]`!)* |
| **`e03` — E05** Full Break-in Recovery *(full-RTT)* | — | — | — | `[PASS]` | **`[PASS]`** | `real bob decrypted secret; Strategy A (receive + 6 state bytes x steps 0..5) and Strategy B both failed to recover secret` |
| **`e03` — E06** Cross-Ratchet Out-of-Order | — | — | — | `[FAIL]` | **`[PASS]`** | `both pkt3 ('Msg 3') and delayed pkt2 ('Msg 2') decrypted cleanly` *(chuyển `[FAIL] -> [PASS]`!)* |
| **`e03` — E07** Forged DH State *(header 5 trường cũ)* | — | — | — | `[FAIL]` | **`[PASS]*`** | `forged packet rejected (ValueError) and subsequent genuine pkt_ok decrypted cleanly` *(xem giải thích bên dưới!)* |

> [!NOTE]
> **\*Giải thích chính xác vì sao `E07` cũ trong [e03_v3_limits.py](../experiments/e03_v3_limits.py#L259-L265) lại chuyển `[PASS]` trên `v4`:**
> Trong `e03_v3_limits.py`, `forged_header` được xây theo định dạng **5 trường của `v3`** (`dh`, `receiver_iv`, `v_gov`, `c_gov`, `iv_gov`) — **không có `pn` và `n`**. Khi chạy trên `v4`, dòng `L287-L298` của `receive_message` kiểm tra schema 7 trường và **ném `ValueError("Malformed message header!")` trước khi động tới `state`**! Do đó `v4` *trông như* miễn nhiễm ở `e03 E07`, nhưng thực chất lỗi phá hủy trạng thái vẫn còn nguyên vẹn — chỉ cần kẻ tấn công gửi gói giả **đủ 7 trường** (`E07` mới trong `e04_v4_limits.py`), phiên liên lạc lập tức bị phá hỏng!

### 5.3. Bộ 3 thực nghiệm chuyên sâu mới cho `v4` (`python G:\EncryptedChat\experiments\e04_v4_limits.py`)

| Mã thực nghiệm | Kịch bản kiểm chứng | Kết quả `v4` | Output thực tế verbatim từ [v4_output.txt](../experiments/logs/v4_output.txt) |
| :--- | :--- | :---: | :--- |
| **`E06_Multi_Turn_Out_Of_Order_And_Loss`** (Mục 4.1 Bonus) | Alice gửi `m1, m2, m3` (`m3` mất); Bob nhận `m1`, trả lời `r1`; Alice xoay `d_A2`, gửi `m4, m5`; Bob nhận **`m5 -> m2 -> m4`**, kiểm tra `len(mkskipped) == 1`, rồi replay `m2` | **`[PASS]`** | `m5/m2/m4 decrypted cleanly, mkskipped len=1 (lost m3), replay of m2 rejected (ValueError), mkskipped after replay=2` |
| **`E07_Forged_DH_State_Corruption_With_Counters`** (Atomic State Integrity) | Kẻ tấn công ném 1 gói giả **đủ 7 trường** (`dh` ngẫu nhiên mới, `pn=0, n=0`, ciphertext rác) vào Bob; sau đó Alice gửi `pkt_ok = "Still alive?"` | **`[FAIL]`** | `forged packet rejected (ValueError), but subsequent genuine pkt_ok raised ValueError: MAC check failed` |
| **`E08_Huge_Skip_Memory_DoS`** (Bounded $O(1)$ Storage — Rule 3.4) | Sau tin `Hello` đầu tiên, kẻ tấn công ném gói giả **cùng `dh`** với **`n = 5000`**; kiểm tra `len(mkskipped) <= 100` và `pkt2 = "Next legit"` của Alice | **`[FAIL]`** | `bogus skip rejected (ValueError); mkskipped len=4999 (limit 100), nr=5001; pkt2 decrypted` |
| **Tổng** | **Điểm `e04_v4_limits.py`** | **`1/3`** | `v4` đạt trọn vẹn out-of-order & loss (`E06`), đồng thời phơi bày sắc nét 2 lỗ hổng DoS/bộ nhớ cuối cùng cho `v5`! |

---

## 6. Hai lỗ hổng DoS / Bộ nhớ còn lại của `v4` & Cầu nối trực tiếp sang `v5`

### 6.1. Lỗ hổng 1 — Phá hủy trạng thái phiên bởi gói giả 7 trường (`E07` FAIL)

Trong `v4`, `receive_message` vẫn **đột biến trực tiếp `state = self.conns[name]` tại chỗ** (`L304-L320`) *trước* khi `decrypt_with_gcm` (`L321-L323`) kiểm tra thẻ xác thực AES-GCM:
- Chỉ cần kẻ tấn công gửi **1 gói tin giả đủ 7 trường** với `dh` ngẫu nhiên mới và `pn=0, n=0`: Bob chạy `_dh_ratchet` tại chỗ, **ghi đè sạch `rk`, `dhs`, `dhr`, `ck_s`, `ck_r`, `pn`, `ns`, `nr`**, rồi mới ném `ValueError: MAC check failed`.
- Kể từ đó, **mọi tin nhắn hợp lệ tiếp theo của Alice (`pkt_ok = "Still alive?"`) đều lỗi vĩnh viễn**!
- Chưa kể tác dụng phụ ở bước 8 của `E06`: phát lại `m2` (đã `.pop()`) cũng lọt vào `_dh_ratchet` và bơm thêm 1 khóa rác vào `mkskipped` (`1 -> 2`).

### 6.2. Lỗ hổng 2 — Bơm bộ nhớ vô hạn qua chỉ số `n` / `pn` khổng lồ (`E08` FAIL)

Hàm `_skip_message_keys` (`L188-L205`) dùng vòng lặp `while state["nr"] < until:` **mà không có trần giới hạn `MAX_SKIP`**:
- Khi Mallory gửi duy nhất 1 gói tin giả với `header["n"] = 5000` (cùng `dh` của Alice), Bob ngoan ngoãn chạy **4,999 lần HMAC-SHA256** để nhét **4,999 khóa AES-256 vào `mkskipped`**, đẩy `nr` nhảy vọt lên `5001`, rồi mới thất bại MAC ở gói giả!
- Dù trong `E08` gói thật `pkt2` vẫn giải mã được (nhờ khóa của nó đã bị đẩy vào cache ở chỉ số `1`), nếu kẻ tấn công nâng `n` hoặc `pn` lên `10_000_000`, **CPU sẽ treo cứng và RAM cạn kiệt (Memory/CPU DoS)**, vi phạm nghiêm trọng nguyên tắc lưu trữ $O(1)$ bị chặn trên!

### 6.3. Thiết kế tối ưu cuối cùng ở `v5` (Atomic State Rollback + `MAX_SKIP` $O(1)$)

Bản `v5` (bản hoàn thiện cuối của repo) sẽ khép kín toàn bộ cả hai lỗ hổng bằng 3 lớp bảo vệ nhỏ gọn:
1. **Atomic State Rollback (`working_state = copy.deepcopy(state)`)**:
   - Mọi thao tác `.pop()`, `_skip_message_keys`, `_dh_ratchet`, `_kdf_ck`, cập nhật `nr` đều chạy trên **bản sao tạm `working_state`**.
   - **Chỉ commit `self.conns[name] = working_state` sau khi `decrypt_with_gcm` xác thực MAC thành công**. Nếu có bất kỳ ngoại lệ nào (gói giả 7 trường, replay `m2` đã `.pop()`, header sửa), `self.conns[name]` (và cả trạng thái chưa có phiên nếu gói #1 bị giả!) **không đổi một bit nào**.
2. **Giới hạn `MAX_SKIP` trong `_skip_message_keys`**:
   - Nếu `until - state["nr"] > MAX_SKIP` (ví dụ `MAX_SKIP = 100`), ném `ValueError("Too many skipped messages!")` **trước khi chạy vòng lặp HMAC**.
   - Kết hợp giới hạn kích thước tối đa cho `mkskipped` để đảm bảo bộ nhớ luôn bị chặn $O(1)$ theo hằng số `MAX_SKIP` bất chấp tấn công lặp đi lặp lại với `pn`/`n` lớn.
3. **Đóng gói đầy đủ & kiểm thử lại toàn bộ `e01 → e04`**:
   - Mục tiêu `v5`: **`run_tests.py` 18/18**, **`e01` 4/4**, **`e03` 3/3**, **`e04` 3/3** (cả `E06`, `E07`, `E08` đều `[PASS]`)!

### 6.4. Lộ trình tiến hóa `v0 → v5`

| Phiên bản | Cơ chế chính | `run_tests.py` | Thực nghiệm | Trạng thái |
| :--- | :--- | :---: | :--- | :--- |
| **`v0`** (`72e33db`) | 4 hàm gốc (Mục 3.1), CA ECDSA, ECDH tĩnh | 15/18 | `e01`: 0/4 | Hoàn thành |
| **`v1`** (`67c066a`) | Header AAD (`str(header)`, Mục 3.2) + Gov Escrow (Mục 3.3) | 17/18 | `e01`: 2/4 | Hoàn thành |
| **`v2`** (`bf10c0b`) | Symmetric Ratchet (`ck_s`, `ck_r`, xóa `rk_0`, Mục 2.1) | 18/18 | `e01`: 4/4; `e02`: 1/3 (`E04` PASS) | Hoàn thành |
| **`v3`** (`277abe7`) | DH Double Ratchet (`_init_sender/receiver_session`, `_kdf_rk`, `_dh_ratchet`) | 18/18 | `e01`: 4/4; `e03`: 1/3 (`E05` PASS) | Hoàn thành |
| **`v4` (hiện tại)** (`7d3879d`) | **Out-of-Order & Loss (`ns`, `nr`, `pn`, `mkskipped`, Mục 4.1 Bonus)** | **18/18** | **`e01`: 4/4; `e02`: 2/3; `e03`: 3/3; `e04`: 1/3** (`E06` PASS, `E07`/`E08` FAIL) | **Hoàn thành** |
| **`v5`** (cuối) | Atomic State Rollback + `MAX_SKIP` $O(1)$ | 18/18 | Đạt `E07` & `E08` (`e04`: 3/3) | Kế tiếp |

---

## 7. Bộ 7 câu hỏi tự kiểm tra cho buổi Vấn đáp (Oral Defense — 50% điểm)

1. **Hỏi:** *Tại sao khóa của từ điển `mkskipped` bắt buộc phải là cặp `(dh_pub, n)` mà không thể chỉ là số nguyên `n`?*
   - **Đáp:** Vì mỗi khi xoay DH Ratchet (`_dh_ratchet` tại `L226-L227`), cả `ns` lẫn `nr` đều được reset về `0`. Do đó hai tin nhắn ở hai lượt DH khác nhau có thể mang cùng chỉ số `n` (ví dụ `m2` thuộc `d_{A1}` có `n=1` và `m5` thuộc `d_{A2}` cũng có `n=1`). Ghép thêm `dh_pub` tạo khóa định danh duy nhất `(dh_pub, n)` chống hoàn toàn đụng độ khóa xuyên chuỗi.

2. **Hỏi:** *Vai trò của trường `header["pn"]` là gì? Chuyện gì xảy ra nếu Alice gửi `m1, m2, m3` (`m2, m3` trễ), xoay sang `d_{A2}` gửi `m4`, nhưng bỏ qua bước `_skip_message_keys(state, header["pn"])` trước `_dh_ratchet`?*
   - **Đáp:** `pn` báo cho người nhận biết chuỗi gửi cũ có tổng cộng bao nhiêu tin nhắn. Khi Bob mới nhận `m1` (`nr=1`) mà lại nhận `m4` (`d_{A2}, pn=3`), `pn=3` cho biết Bob cần gọi `_skip_message_keys(state, 3)` để tính và cất sẵn khóa cho `n=1` (`m2`) và `n=2` (`m3`) trước khi `_dh_ratchet` ghi đè `ck_r` cũ. Nếu bỏ bước này, `m2` đến trễ sẽ mất vĩnh viễn khóa giải mã (`E06` FAIL).

3. **Hỏi:** *Vì sao trong `receive_message`, kiểm tra `if skip_key in state["mkskipped"]:` (`L304-L309`) phải đứng TRƯỚC `if header["dh"] != state["dhr"]:` (`L311`), và tại sao phải dùng `.pop()` thay vì đọc trực tiếp?*
   - **Đáp:** Khi `m2` (DH cũ `d_{A1}`) tới sau `m5` (DH mới `d_{A2}`), `header["dh"] != state["dhr"]` là đúng; nếu kiểm tra `dh` trước thì Bob sẽ chạy nhầm `_dh_ratchet` thay vì lấy khóa cũ từ cache! Việc dùng `.pop()` đảm bảo mỗi khóa bỏ qua chỉ được dùng đúng **một lần duy nhất** rồi xóa vĩnh viễn khỏi bộ nhớ, bảo vệ cả **Forward Secrecy** lẫn **Anti-Replay**.

4. **Hỏi:** *Tại sao `receive_message` (`L289-L296`) phải thêm điều kiện `not isinstance(header["n"], bool)` khi đã kiểm tra `isinstance(header["n"], int)`?*
   - **Đáp:** Trong Python, `bool` là lớp con của `int` (`isinstance(True, int) == True`, `True == 1`, `False == 0`). Nếu thiếu kiểm tra loại trừ `bool`, kẻ tấn công hoặc lỗi dữ liệu truyền `n=True` hoặc `pn=False` sẽ vượt qua bước kiểm tra schema hợp lệ.

5. **Hỏi:** *Trong `v4_output.txt`, tại sao `E07_Forged_DH_State_Corruption` của `e03_v3_limits.py` lại `[PASS]`, trong khi `E07_Forged_DH_State_Corruption_With_Counters` của `e04_v4_limits.py` vẫn `[FAIL]`?*
   - **Đáp:** Gói giả trong `e03_v3_limits.py` (`L259-L265`) chỉ có **5 trường** (thiếu `pn` và `n` của `v4`), nên bị dòng `L287-L298` chặn sớm bằng `ValueError("Malformed message header!")` trước khi động vào `state`. Trái lại, `e04_v4_limits.py` gửi gói giả **đủ 7 trường** (`pn=0, n=0`), đi lọt qua bước kiểm tra schema và kích hoạt `_dh_ratchet` tại chỗ trước khi `decrypt_with_gcm` kiểm tra MAC — chứng minh `v4` vẫn **thiếu Atomic State Rollback**.

6. **Hỏi:** *Giải thích hiện tượng `mkskipped` tăng từ `1` lên `2` sau khi `E06` phát lại `m2` lần thứ hai trong `v4_output.txt`.*
   - **Đáp:** Lần nhận `m2` đầu tiên đã `.pop((d_A1, 1))`, để lại duy nhất 1 khóa `(d_A1, 2)` cho `m3` bị mất. Khi `m2` (`d_A1, pn=0, n=1`) bị phát lại lần 2, nó không còn trong `mkskipped` nên rơi xuống `L311` (`d_A1 != d_A2`). Vì `v4` chưa có *atomic rollback*, Bob chạy nhầm `_dh_ratchet` (đặt `nr=0`), rồi `L318` gọi `_skip_message_keys(state, 1)` tạo thêm 1 khóa rác `(d_A1, 0)` đẩy `len(mkskipped)` từ `1` lên `2` trước khi giải mã ném `ValueError: MAC check failed`.

7. **Hỏi:** *Phân tích kịch bản tấn công của `E08_Huge_Skip_Memory_DoS` và giải pháp đầy đủ ở `v5`.*
   - **Đáp:** Trong `v4`, `_skip_message_keys` (`L202`) không có trần `MAX_SKIP`. Một gói giả với `header["n"] = 5000` (dù cùng `dh` và sai MAC) ép Bob chạy 4,999 lần `_kdf_ck`, nhét **4,999 khóa** vào `mkskipped` và nâng `nr = 5001` trước khi bị từ chối. Ở `v5`, cần kết hợp **hai cơ chế**: (1) chặn `until - state["nr"] > MAX_SKIP` (ném `ValueError` ngay trước vòng lặp) để giữ bộ nhớ $O(1)$, và (2) **Atomic State Rollback** (`working_state = copy.deepcopy(state)`, chỉ ghi ngược vào `self.conns[name]` sau khi `decrypt_with_gcm` xác thực MAC thành công) để gói giả hoàn toàn không để lại bất kỳ dấu vết nào trong RAM hay bộ đếm!

---

## Phụ lục: Các file tham chiếu chính của `v4`

- Mã nguồn `v4`: [starter-code/project2/src/messenger.py](../starter-code/project2/src/messenger.py) (324 dòng, `tag: v4` — commit `7d3879d80d3783c204b05e5b315da2af2cea34fb`)
- Tài liệu các phiên bản trước: [docs/v0_explanation.md](v0_explanation.md) (`72e33db`), [docs/v1_explaination.md](v1_explaination.md) (`67c066a`), [docs/v2_explaination.md](v2_explaination.md) (`bf10c0b`), [docs/v3_explaination.md](v3_explaination.md) (`277abe7`)
- Thư viện mật mã (không sửa): [starter-code/project2/src/lib.py](../starter-code/project2/src/lib.py)
- Bộ test chính thức (không sửa): [starter-code/project2/tests/test_messenger.py](../starter-code/project2/tests/test_messenger.py) (`test_17` tại `L412-L435`, `test_18` tại `L438-L464`)
- Runner tương thích Windows: [experiments/run_tests.py](../experiments/run_tests.py)
- Thực nghiệm `E01–E04`: [experiments/e01_v0_limits.py](../experiments/e01_v0_limits.py)
- Thực nghiệm `E04–E06` (`v2`): [experiments/e02_v2_limits.py](../experiments/e02_v2_limits.py)
- Thực nghiệm `E05–E07` (`v3` header 5 trường): [experiments/e03_v3_limits.py](../experiments/e03_v3_limits.py)
- Thực nghiệm `E06–E08` (`v4` multi-turn OOO/loss, forged 7-field DH, huge skip DoS): [experiments/e04_v4_limits.py](../experiments/e04_v4_limits.py)
- Log thực tế đã lưu: [experiments/logs/v0_output.txt](../experiments/logs/v0_output.txt), [experiments/logs/v1_output.txt](../experiments/logs/v1_output.txt), [experiments/logs/v2_output.txt](../experiments/logs/v2_output.txt), [experiments/logs/v3_output.txt](../experiments/logs/v3_output.txt), [experiments/logs/v4_output.txt](../experiments/logs/v4_output.txt)
