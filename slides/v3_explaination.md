# Giải thích Toàn diện Phiên bản `v3` (`tag: v3` — Commit `277abe7`)

Tài liệu này giải thích **mọi thay đổi và cơ chế mới trong phiên bản `v3`** (xây dựng trực tiếp trên nền [v2_explaination.md](v2_explaination.md), `tag: v2` — commit `bf10c0b`): từ mục tiêu hoàn thiện **Mục 2.2 & 2.3 (Full Diffie-Hellman Double Ratchet)**, nền tảng toán học của khởi tạo bất đối xứng vai trò & bước xoay kép `_dh_ratchet`, phân tích sắc bén **Half-RTT vs Full-RTT Break-in Recovery** (liên hệ trực tiếp bài toán mã tủ đồ `4071` ở **Câu hỏi 3 & Câu hỏi 4 của Lab PDF**), giải phẫu từng dòng code mới & diff thực tế trong [messenger.py](../starter-code/project2/src/messenger.py), bảng theo dõi trạng thái 5 tin nhắn, đối chiếu kết quả kiểm thử & thực nghiệm thực tế từ [v3_output.txt](../experiments/logs/v3_output.txt), phân tích 2 lỗ hổng cuối cùng (`E06`, `E07`) dẫn tới `v4` & `v5`, cho đến bộ 7 câu hỏi luyện **Vấn đáp (Oral Defense — 50% điểm)**.

---

## 1. Mục tiêu & Ý tưởng nâng cấp `v2 → v3` (Mục 2.2 & 2.3 Full DH Double Ratchet)

### 1.1. Tại sao Symmetric Ratchet (`v2`) đạt Forward Secrecy nhưng mất hoàn toàn Break-in Recovery?

Ở `v2`, nhóm đã cài đặt **Symmetric Ratchet (`_kdf_ck`)** giúp nâng kết quả kiểm thử lên **18/18 PASS** (`run_tests.py`) và **4/4 PASS** (`e01_v0_limits.py`). Nhờ tính một chiều (*one-wayness*) của HMAC-SHA256 và việc hủy `rk_0` ngay sau khởi tạo, kẻ trộm `bob.conns["alice"]` **không thể quay ngược thời gian** đọc các tin nhắn quá khứ (`E04` PASS).

Tuy nhiên, `v2` lại **bất lực hoàn toàn trước tấn công xâm nhập trạng thái hướng tới tương lai** (*State Compromise → Future Messages*), đã được phơi bày ở `E05_Break_In_Recovery` trong [e02_v2_limits.py](../experiments/e02_v2_limits.py):

- Chuỗi đối xứng `ck → (mk, ck')` **xoay xuôi hoàn toàn tất định** — không có nguồn entropy tươi nào được bơm vào sau khi khởi tạo phiên.
- Trường `header["dh"]` trong `v2` vẫn gửi cứng `self.identity_key["public"]` tĩnh suốt cả phiên trò chuyện.
- Hệ quả kép:
  1. **Mất Break-in Recovery / Post-Compromise Security (PCS)**: chỉ cần kẻ tấn công chụp được `ck_r` hiện tại của Bob một lần duy nhất, hắn chạy `_kdf_ck` song song với Bob và đọc trộm **mãi mãi mọi tin nhắn tương lai** dù Bob và Alice có nhắn trả lời bao nhiêu lượt không bị chặn đi nữa.
  2. **Forward Secrecy còn phụ thuộc việc giữ kín `identity_key`**: nếu kẻ tấn công đánh cắp *toàn bộ đối tượng `bob`* (bao gồm cả `bob.identity_key["private"]`), hắn có thể tính lại `rk_0 = compute_dh(sk_B, pk_A)` và tái dựng toàn bộ phiên từ tin #1!

> [!NOTE]
> **Nguyên tắc cô lập thay đổi (`v2 → v3`)**: `v3` giữ nguyên **100%** `_kdf_ck`, `_encrypt_key_for_gov`, cấu trúc `header` 5 trường và `authenticated_data=str(header)` của `v2`. Thay đổi duy nhất là bọc thêm **bánh cóc Diffie-Hellman (DH Ratchet)** phía trên hai chuỗi đối xứng để tạo thành **Double Ratchet ("bánh cóc kép")**. `v3` cố ý **chưa** thêm `pn`/`n`/`mkskipped` (`v4`) và **chưa** thêm atomic state rollback (`v5`) để đo đạc chính xác hai lỗ hổng cuối cùng (`E06` và `E07`).

### 1.2. Kiến trúc "bánh cóc kép" (Root Chain `rk` + Sending/Receiving Chains `ck_s`, `ck_r`)

```mermaid
flowchart LR
    subgraph RootChain["Banh coc DH / Root Chain (rk) — xoay moi luot doi chieu"]
        RK0["rk_0 = DH(s_A, s_B)"]
        RK1["rk_1"]
        RK2["rk_2"]
        RK3["rk_3"]
        RK0 -->|"_kdf_rk(rk_0, DH(d_A1, s_B))"| RK1
        RK1 -->|"_kdf_rk(rk_1, DH(d_B1, d_A1))"| RK2
        RK2 -->|"_kdf_rk(rk_2, DH(d_A2, d_B1))"| RK3
    end

    subgraph SymA["Chuoi gui A->B (ck_s / ck_r)"]
        CKA1["ck_A1_0"] -->|"_kdf_ck"| CKA1N["ck_A1_1"]
        CKA1 -->|"hmac_to_aes_key"| MKA1["mk_1"]
        CKA1N -->|"..."| MKA2["mk_2"]
    end

    subgraph SymB["Chuoi gui B->A (ck_s / ck_r)"]
        CKB1["ck_B1_0"] -->|"_kdf_ck"| CKB1N["ck_B1_1"]
        CKB1 -->|"hmac_to_aes_key"| MKB1["mk_b1"]
    end

    subgraph SymA2["Chuoi gui moi A->B (sau DH Ratchet)"]
        CKA2["ck_A2_0"] -->|"_kdf_ck"| CKA2N["ck_A2_1"]
        CKA2 -->|"hmac_to_aes_key"| MKA3["mk_3"]
    end

    RK1 --> CKA1
    RK2 --> CKB1
    RK3 --> CKA2
```

### 1.3. Luồng trao đổi DH Double Ratchet giữa Alice và Bob

```mermaid
sequenceDiagram
    participant Alice as "Alice (s_A, g^{s_A})"
    participant Bob as "Bob (s_B, g^{s_B})"

    Note over Alice: "_init_sender_session: rk_0 = DH(s_A, s_B)"
    Note over Alice: "Sinh d_A1; (rk_1, ck_s=ck_A1) = _kdf_rk(rk_0, DH(d_A1, s_B))"
    Alice->>Bob: "Msg 1: header['dh'] = g^{d_A1} (ma hoa bang ck_A1)"

    Note over Bob: "_init_receiver_session: rk_0 = DH(s_B, s_A), dhs = copy(s_B), dhr = None"
    Note over Bob: "_dh_ratchet step 1: (rk_1, ck_r=ck_A1) = _kdf_rk(rk_0, DH(s_B, d_A1))"
    Note over Bob: "_dh_ratchet step 2: sinh d_B1 (xoa s_B khoi state), (rk_2, ck_s=ck_B1) = _kdf_rk(rk_1, DH(d_B1, d_A1))"
    Bob->>Alice: "Msg 2: header['dh'] = g^{d_B1} (ma hoa bang ck_B1)"

    Note over Alice: "_dh_ratchet step 1: (rk_2, ck_r=ck_B1) = _kdf_rk(rk_1, DH(d_A1, d_B1))"
    Note over Alice: "_dh_ratchet step 2: sinh d_A2 (xoa d_A1), (rk_3, ck_s=ck_A2) = _kdf_rk(rk_2, DH(d_A2, d_B1))"
    Alice->>Bob: "Msg 3: header['dh'] = g^{d_A2} (ma hoa bang ck_A2)"

    Note over Bob: "Thay g^{d_A2} != g^{d_A1} => _dh_ratchet 2 buoc, sinh d_B2 (xoa d_B1), (rk_4, ck_s=ck_B2)"
    Bob->>Alice: "Msg 4: header['dh'] = g^{d_B2} (ma hoa bang ck_B2)"

    Note over Alice: "Thay g^{d_B2} != g^{d_B1} => _dh_ratchet 2 buoc, sinh d_A3 (xoa d_A2), (rk_5, ck_s=ck_A3)"
    Alice->>Bob: "Msg 5: header['dh'] = g^{d_A3} (ma hoa bang ck_A3)"
```

---

## 2. Cơ chế toán học & mật mã của Diffie-Hellman Ratchet trong `v3`

### 2.1. Khởi tạo phiên bất đối xứng vai trò (Mục 2.3)

Ở `v2`, cả hai phía chạy chung `_init_session` đối xứng và so sánh byte khóa công khai (`my_pub < peer_pub`). Lên `v3`, **khởi tạo được tách thành hai vai trò bất đối xứng rõ rệt** theo đúng thiết kế Signal Double Ratchet (Mục 2.3 đề bài):

1. **Bí mật gốc ban đầu (chung cho cả hai phía)**:
   $$rk_0 = \text{compute\_dh}(s_A, g^{s_B}) = \text{compute\_dh}(s_B, g^{s_A}) = \text{HKDF-SHA256}(g^{s_A s_B})$$
   trong đó $(s_A, g^{s_A})$ và $(s_B, g^{s_B})$ là cặp khóa định danh dài hạn trong chứng chỉ đã được CA ký ECDSA.

2. **Tại sao Người gửi đầu tiên (`_init_sender_session`, `L103-L125`) phải sinh ngay cặp khóa ratchet mới $(d_{A1}, g^{d_{A1}})$ và chạy 1 bước `_kdf_rk` với $g^{s_B}$?**
   - Ngay khi Alice muốn gửi tin đầu tiên cho Bob, Alice **chưa từng nhận gói tin nào từ Bob** nên chưa có khóa ratchet tạm thời nào của Bob — thứ duy nhất có chữ ký xác thực của Bob là khóa công khai chứng chỉ $g^{s_B}$.
   - Do đó Alice đặt `dhr = self.certs["bob"]` ($g^{s_B}$), sinh cặp khóa P-384 mới `dhs = generate_eg()` ($(d_{A1}, g^{d_{A1}})$), rồi gọi ngay:
     $$(rk_1, ck_{s}) = \text{\_kdf\_rk}\big(rk_0,\; \text{compute\_dh}(d_{A1}, g^{s_B})\big)$$
   - Alice để `ck_r = None` vì chưa có chuỗi nhận nào từ Bob. Khi tin #1 đi ra, `header["dh"]` mang khóa công khai tươi $g^{d_{A1}}$, **khởi động vòng xoay DH ngay từ tin đầu tiên**.

3. **Tại sao Người nhận đầu tiên (`_init_receiver_session`, `L127-L150`) dùng cặp khóa chứng chỉ $(s_B, g^{s_B})$ làm `dhs` ban đầu với `dhr = None`?**
   - Khi Bob nhận tin #1 của Alice (`header["dh"] =` $g^{d_{A1}}$), Bob cần **khớp chính xác phép tính** $\text{compute\_dh}(s_B, g^{d_{A1}}) = \text{compute\_dh}(d_{A1}, g^{s_B})$ mà Alice đã dùng để sinh `ck_s`!
   - Vì vậy Bob khởi tạo `state["rk"] = rk_0`, `state["dhs"] = copy(self.identity_key)` ($(s_B, g^{s_B})$), `state["dhr"] = None`, `state["ck_s"] = None`, `state["ck_r"] = None`.
   - Ngay dòng `L260-L261` của `receive_message`, vì `header["dh"]` ($g^{d_{A1}}$) `!= None`, Bob tự động bước vào **`_dh_ratchet`** để mở đúng `ck_r` của Alice **và** lập tức sinh khóa ratchet tạm thời `d_{B1}` thay thế `(s_B, g^{s_B})` trong `state["dhs"]`!
   - **Chi tiết an toàn cực quan trọng (`L140-L143`)**: Bob tạo một **dict mới** `{"public": self.identity_key["public"], "private": self.identity_key["private"]}` thay vì gán tham chiếu trực tiếp, bảo đảm `self.identity_key` dài hạn **không bao giờ bị đột biến** (để Bob vẫn mở được phiên với Claire, Dave ở `test_13`, `test_14`, `test_15`, `test_16`!).

### 2.2. Hàm dẫn xuất khóa gốc `_kdf_rk` và bước xoay kép `_dh_ratchet` (Mục 2.2)

#### a) Công thức `_kdf_rk` (`L152-L164`)

```python
def _kdf_rk(self, rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    return hkdf(dh_out, rk, "v3-rk-ratchet")
```

Đối chiếu chữ ký `hkdf(input_key, salt, info_str)` trong [lib.py](../starter-code/project2/src/lib.py#L188-L223):
- **`input_key = dh_out`**: kết quả ECDH tươi từ cặp khóa mới cung cấp entropy bất đối xứng mới (đảm bảo *post-compromise security*).
- **`salt = rk`**: khóa gốc hiện tại neo toàn bộ lịch sử phiên trước đó (đảm bảo kẻ tấn công không thể giả mạo `rk'` mà không biết `rk` cũ).
- **`info_str = "v3-rk-ratchet"`**: tách miền hoàn toàn (*Domain Separation*) khỏi `"v2-symmetric-chains"`, `"v2-chain-key"`, `"v0-msg-key"`.
- Đầu ra gồm hai khóa 32 byte độc lập: `(next_rk, ck)`.

#### b) Tại sao khi nhận `header["dh"]` mới phải chạy `_kdf_rk` **2 lần liên tiếp**?

Hãy nhìn trực tiếp 8 dòng cốt lõi của `_dh_ratchet` (`L197-L204`):

```python
state["dhr"] = peer_dh_public
state["rk"], state["ck_r"] = self._kdf_rk(
    state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
)
state["dhs"] = generate_eg()
state["rk"], state["ck_s"] = self._kdf_rk(
    state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
)
```

Mỗi lần phát hiện đối phương đã đổi khóa công khai DH (`header["dh"] != state["dhr"]`), ta **bắt buộc** thực hiện hai bước liên tiếp:

| Bước trong `_dh_ratchet` | Cặp khóa tham gia DH | Khóa đầu ra | Vai trò mật mã |
| :--- | :---: | :---: | :--- |
| **Bước 1 (Receiving step)** | `dhs` **cũ** $\times$ `dhr` **mới** | `(rk', ck_r)` | Mở khóa đúng chuỗi gửi hiện tại của đối phương để giải mã tin vừa đến (vì đối phương đã tính bằng `dhs_peer_mới` $\times$ `dhs_local_cũ`). |
| **Bước 2 (Sending step)** | `dhs` **mới** $\times$ `dhr` **mới** | `(rk'', ck_s)` | Bơm **entropy tươi từ chính phía mình** vào `rk''`, tạo chuỗi gửi `ck_s` hoàn toàn mới cho lượt phản hồi sắp tới, **đồng thời ghi đè xóa vĩnh viễn khóa bí mật `dhs` cũ** khỏi `state`! |

- Nếu **chỉ chạy Bước 1** (không sinh `dhs` mới): Bob vẫn mãi dùng khóa cũ để gửi lại, **mất hoàn toàn khả năng bơm entropy từ phía Bob** — kẻ trộm state Bob không bao giờ bị khóa ra!
- Nếu **đảo thứ tự** (sinh `dhs` mới trước khi tính `ck_r`): `compute_dh(dhs_mới, dhr_mới)` sẽ **không khớp** với khóa mà đối phương đã dùng để mã hóa tin vừa gửi → `MAC check failed` ngay lập tức!

#### c) Kiểm tra chống khóa phản xạ (`L194-L195`)

```python
if peer_dh_public == state["dhs"]["public"]:
    raise ValueError("Invalid peer DH public key!")
```

Trong [lib.py](../starter-code/project2/src/lib.py#L131-L149), docstring của `compute_dh` yêu cầu hai khóa phải đến từ hai lần gọi `generate_eg()` khác nhau (*self-DH reflection*). Nếu kẻ tấn công phản xạ lại chính `header["dh"]` mà nạn nhân vừa gửi, kiểm tra này chặn ngay từ đầu trước khi ghi đè `state["dhr"]`, `state["rk"]` hay sinh cặp khóa mới lãng phí.

### 2.3. Phân tích sâu: Half-RTT vs Full-RTT Break-in Recovery (Liên hệ Câu hỏi 3 & 4 Lab PDF)

Đây là **khái niệm quan trọng nhất để bảo vệ điểm Vấn đáp cho `v3`** — sự khác biệt sống còn giữa kịch bản của **`e02_v2_limits.py` (half-RTT)** và **`e03_v3_limits.py` (full-RTT)**!

Giả sử sau lượt 1 (`Alice → Bob`) và lượt 2 (`Bob → Alice`), trạng thái hiện tại là:
- **Alice** đã nhận $g^{d_{B1}}$, đã xoay sang $(rk_3,\; d_{A2},\; g^{d_{B1}},\; ck_{A2})$.
- **Bob** đang giữ $(rk_2,\; d_{B1},\; g^{d_{A1}},\; ck_{B1},\; ck_{A1})$.
- **Thời điểm bị xâm nhập**: Kẻ tấn công chụp trộm toàn bộ bộ nhớ `bob.conns["alice"]` → **`stolen_bob` giữ $(rk_2,\; d_{B1})$**!

Bây giờ hãy so sánh hai kịch bản sau thời điểm bị trộm:

#### Kịch bản A — Half-RTT (Bob chỉ gửi trả ngay, giống `e02_v2_limits.py`)
1. Bob thật gửi `"Unintercepted reply"` cho Alice. Vì Bob **chưa nhận được khóa DH mới nào từ Alice**, Bob **vẫn giữ nguyên `d_{B1}`** (`header["dh"] = g^{d_{B1}}`) và chỉ xoay đối xứng `ck_B1`.
2. Alice nhận tin, thấy `header["dh"] == state["dhr"]` ($g^{d_{B1}}$) nên **không chạy `_dh_ratchet`**.
3. Alice gửi `"Post-compromise secret"` với `header["dh"] =` $g^{d_{A2}}$.
4. **Kết quả bất ngờ**: Khi `stolen_bob` nhận gói `"Post-compromise secret"`, `header["dh"]` mang $g^{d_{A2}}$ còn `stolen_bob` **vẫn có cả $rk_2$ lẫn khóa bí mật $d_{B1}$**! Hắn gọi đúng `_kdf_rk(rk_2, compute_dh(d_{B1}, g^{d_{A2}}))` → tính ra đúng $ck_{A2}$ → **GIẢI MÃ THÀNH CÔNG `"Post-compromise secret"`!**
5. **Kết luận**: Một mình **half-RTT** (Bob gửi trước khi nhận khóa DH mới từ Alice) **CHƯA ĐỦ** để hồi phục sau khi Bob bị lộ `d_{B1}`!

#### Kịch bản B — Full-RTT (1 vòng ping-pong đầy đủ sau khi bị lộ, giống `e03_v3_limits.py`)
1. **Nửa vòng đầu (`Alice → Bob`)**: Alice gửi `pkt_a = "Trigger ratchet A->B"` kèm `header["dh"] =` $g^{d_{A2}}$. Bob nhận `pkt_a` → `_dh_ratchet` **xóa $d_{B1}$ và sinh khóa hoàn toàn mới $d_{B2}$**, cập nhật `rk_3 → rk_4`. *(Lưu ý: `stolen_bob` vẫn có thể đọc được `pkt_a` nếu nghe lén — giống Strategy B trong `e03_v3_limits.py`!)*
2. **Nửa vòng sau (`Bob → Alice`)**: Bob gửi `pkt_b = "Unintercepted healing B->A"` kèm `header["dh"] =` $g^{d_{B2}}$. Alice nhận `pkt_b` → `_dh_ratchet` **xóa $d_{A2}$ và sinh khóa hoàn toàn mới $d_{A3}$**, cập nhật `rk_4 → rk_5` và `ck_s = ck_A3`.
3. **Tin bí mật sau hồi phục (`Alice → Bob`)**: Alice gửi `pkt_secret = "Post-compromise secret"` kèm `header["dh"] =` $g^{d_{A3}}$.
4. **Tại sao `stolen_bob` bó tay hoàn toàn?**
   - Để tính được `ck_A3`, cần $rk_4$ và $\text{DH}(d_{B2}, g^{d_{A3}})$.
   - Dù `stolen_bob` có nghe lén đủ cả `pkt_a`, `pkt_b`, `pkt_secret` trên đường truyền (**Strategy B** trong `e03_v3_limits.py`), hắn chỉ nắm $(rk_2, d_{B1})$ và có thể tiến tối đa tới $rk_3$ — hắn **hoàn toàn không có khóa bí mật $d_{B2}$** (do Bob thật sinh ngẫu nhiên ở bước 1) lẫn **$d_{A3}$** (do Alice thật sinh ngẫu nhiên ở bước 2)!
   - Do bài toán CDH trên đường cong P-384, **từ hai khóa công khai $(g^{d_{B2}}, g^{d_{A3}})$ không thể tính ra $\text{DH}(d_{B2}, g^{d_{A3}})$** → `stolen_bob` bị **cắt đứt vĩnh viễn** khỏi phiên trò chuyện!

#### Liên hệ trực tiếp Câu hỏi 3 & Câu hỏi 4 trong Lab PDF (Bài toán mã tủ đồ `4071` — 5 tin nhắn)
- **Câu hỏi 3** yêu cầu theo dõi trạng thái DH Double Ratchet qua một cuộc hội thoại 5 tin nhắn luân phiên `A → B → A → B → A` (với tin thứ 5 là bí mật *"Locker code: 4071"*). Bảng chi tiết từng biến `(rk, dhs, dhr, ck_s, ck_r)` được trình bày đầy đủ ở **Mục 4** dưới đây.
- **Câu hỏi 4** phân tích hệ quả bảo mật khi kẻ tấn công đánh cắp trạng thái của Bob sau **Msg 2** (tức đang nắm $d_{B1}$ và $rk_2$):
  - **Msg 3 (`Alice → Bob`)**: **CHƯA an toàn** nếu kẻ trộm nghe lén đường truyền (tương ứng *half-RTT* / `pkt_a` trong `e03_v3_limits.py`), vì `ck_A2` chỉ phụ thuộc $(rk_2, \text{DH}(d_{B1}, g^{d_{A2}}))$ mà kẻ trộm tính lại được.
  - **Msg 4 (`Bob → Alice`)**: là **bước tự chữa lành** — Bob sinh và gửi $g^{d_{B2}}$ mới (đã xóa $d_{B1}$), kích hoạt Alice sinh $d_{A3}$ mới.
  - **Msg 5 (`Alice → Bob`, *"Locker code: 4071"*)**: **ĐÃ HỒI PHỤC HOÀN TOÀN (PCS)** — mã tủ đồ `4071` được bảo vệ bởi $\text{DH}(d_{B2}, g^{d_{A3}})$, bất khả xâm phạm đối với kẻ trộm đã đánh cắp state của Bob sau Msg 2!

> [!IMPORTANT]
> **Giới hạn tinh tế hướng tới `v5` (Không có Atomic Rollback)**:
> Trong `v3`, nếu kẻ tấn công chèn **một gói tin giả mạo** có đủ 5 trường và `header["dh"]` ngẫu nhiên mới (nhưng sai tag/ciphertext), `receive_message` (`L260-L263`) gọi `_dh_ratchet` và `_kdf_ck` **trực tiếp tại chỗ lên `state`** *trước* khi `decrypt_with_gcm` (`L264-L266`) kiểm tra MAC. Khi giải mã ném `ValueError: MAC check failed`, toàn bộ `rk`, `dhs`, `dhr`, `ck_s`, `ck_r` của Bob **đã bị phá hủy vĩnh viễn** (*DoS state corruption*)! Đây chính xác là lý do **`E07_Forged_DH_State_Corruption`** FAIL ở `v3` và sẽ được vá triệt để ở `v5`.

---

## 3. Giải phẫu từng dòng code của `messenger.py` (`v3`) & So sánh Diff `v2 → v3`

Toàn bộ file [messenger.py](../starter-code/project2/src/messenger.py) ở `tag: v3` (commit `277abe7`) dài **267 dòng** (tăng **72 dòng** so với 195 dòng của `v2`). Thư viện import **vẫn giữ chặt 9/9 hàm từ `lib.py`**, không thêm bất kỳ thư viện ngoài nào.

### 3.1. Bảng ánh xạ số dòng chính xác của `MessengerClient` (`v3`)

| Thành phần                     | Vị trí dòng (`v3`) | Thay đổi so với `v2` (`bf10c0b`)                                                                                                                                                                                                  |
| :----------------------------- | :----------------: | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Header comment mô tả phiên bản |      `L1-L13`      | Cập nhật tiêu đề & mô tả `v3` (DH Double Ratchet, giới hạn `E06`/`E07`)                                                                                                                                                           |
| `from lib import (...)`        |     `L14-L25`      | Không đổi (chỉ `lib`, đủ 9/9 hàm)                                                                                                                                                                                                 |
| `class MessengerClient`        |       `L28`        | —                                                                                                                                                                                                                                 |
| `__init__`                     |     `L29-L40`      | Không đổi                                                                                                                                                                                                                         |
| `generate_certificate`         |     `L42-L60`      | Không đổi                                                                                                                                                                                                                         |
| `receive_certificate`          |     `L62-L83`      | Không đổi                                                                                                                                                                                                                         |
| `_encrypt_key_for_gov`         |     `L85-L101`     | Không đổi                                                                                                                                                                                                                         |
| **`_init_sender_session`**     |  **`L103-L125`**   | **Thay `_init_session`**: sinh `dhs` mới (`L116`), `dhr = self.certs[name]` (`L117`), `_kdf_rk` bước đầu (`L118`), lưu 5 khóa `{rk, dhs, dhr, ck_s, ck_r=None}` (`L119-L125`)                                                     |
| **`_init_receiver_session`**   |  **`L127-L150`**   | **Hàm helper mới**: giữ `rk_0` (`L139`), **sao chép dict `self.identity_key`** (`L140-L143`), `dhr=None, ck_s=None, ck_r=None` (`L144-L150`)                                                                                      |
| **`_kdf_rk`**                  |  **`L152-L164`**   | **Hàm helper mới**: gọi `hkdf(dh_out, rk, "v3-rk-ratchet")` (`L164`)                                                                                                                                                              |
| `_kdf_ck`                      |    `L166-L178`     | Không đổi logic (`"v0-msg-key"` tại `L176`, `"v2-chain-key"` tại `L177`)                                                                                                                                                          |
| **`_dh_ratchet`**              |  **`L180-L204`**   | **Hàm helper mới**: kiểm tra chống khóa phản xạ (`L194-L195`), 2 bước `_kdf_rk` tại chỗ + sinh `dhs` mới (`L197-L204`)                                                                                                            |
| **`send_message`**             |  **`L206-L235`**   | Gọi `_init_sender_session(name)` (`L220-L221`), lấy `state = self.conns[name]` (`L223`), **`"dh": state["dhs"]["public"]`** (`L228`)                                                                                              |
| **`receive_message`**          |  **`L237-L267`**   | Kiểm tra `required_fields` (`L251-L254`), gọi `_init_receiver_session(name)` (`L256-L257`), gọi `_dh_ratchet` nếu `header["dh"] != state["dhr"]` (`L260-L261`), xoay `ck_r` (`L263`), giải mã với AAD `str(header)` (`L264-L266`) |
|                                |                    |                                                                                                                                                                                                                                   |

### 3.2. Diff thực tế `git diff v2..v3 -- starter-code/project2/src/messenger.py`

```diff
--- a/starter-code/project2/src/messenger.py
+++ b/starter-code/project2/src/messenger.py
@@ -2,13 +2,14 @@
 # CS 255
 # 1/12/25
 #
-# messenger.py — v2: Symmetric Ratchet (Sec 2.1)
+# messenger.py — v3: Full Diffie-Hellman Double Ratchet (Sec 2.2 - 2.3)
 # ______________
-# Extends v1 with symmetric-key ratcheting for send and receive chains derived
-# deterministically via HKDF from the initial DH shared secret (root key rk_0
-# is discarded immediately after initialization). Provides replay protection and
-# forward secrecy, but lacks DH ratcheting (break-in recovery / PCS) and
-# out-of-order message delivery (skipped message key storage).
+# Extends v2 with a full Diffie-Hellman ratchet layered over the symmetric-key
+# sending and receiving chains. Each DH turn refreshes the root key and rotates
+# ephemeral DH key pairs, discarding previous keys to provide break-in recovery
+# (post-compromise security) in addition to replay protection and forward
+# secrecy. Still lacks out-of-order message delivery (pn/n/mkskipped) and
+# atomic state rollback on decryption failure.
 ###############################################################################
 from lib import (
     gen_random_salt,
@@ -99,11 +100,11 @@ class MessengerClient:
         c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)
         return gov_ephemeral["public"], c_gov, iv_gov
 
-    def _init_session(self, name: str) -> None:
+    def _init_sender_session(self, name: str) -> None:
         """
-        Initialize directional symmetric-ratchet chains for a peer from the
-        initial DH shared secret, discarding root key rk_0 immediately
-        (Section 2.1).
+        Initialize a DH Double Ratchet session as the initial sender by
+        performing the first sending DH ratchet step against the peer's
+        identity public key (Sections 2.2 - 2.3).
 
         Inputs:
             name: str (peer username)
@@ -112,15 +113,55 @@ class MessengerClient:
             None
         """
         rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
-        chain_a, chain_b = hkdf(rk_0, rk_0, "v2-symmetric-chains")
-        if (self.identity_key["public"] < self.certs[name]) or (
-            self.identity_key["public"] == self.certs[name]
-            and (self.username or "") < name
-        ):
-            ck_s, ck_r = chain_a, chain_b
-        else:
-            ck_s, ck_r = chain_b, chain_a
-        self.conns[name] = {"ck_s": ck_s, "ck_r": ck_r}
+        dhs = generate_eg()
+        dhr = self.certs[name]
+        rk, ck_s = self._kdf_rk(rk_0, compute_dh(dhs["private"], dhr))
+        self.conns[name] = {
+            "rk": rk,
+            "dhs": dhs,
+            "dhr": dhr,
+            "ck_s": ck_s,
+            "ck_r": None,
+        }
+
+    def _init_receiver_session(self, name: str) -> None:
+        """
+        Initialize a DH Double Ratchet session as the initial receiver using a
+        copied identity key pair as the initial DH ratchet key pair so
+        self.identity_key is never mutated (Sections 2.2 - 2.3).
+
+        Inputs:
+            name: str (peer username)
+
+        Returns:
+            None
+        """
+        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
+        dhs = {
+            "public": self.identity_key["public"],
+            "private": self.identity_key["private"],
+        }
+        self.conns[name] = {
+            "rk": rk_0,
+            "dhs": dhs,
+            "dhr": None,
+            "ck_s": None,
+            "ck_r": None,
+        }
+
+    def _kdf_rk(self, rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
+        """
+        Advance the root key using a fresh Diffie-Hellman output and derive a
+        new chain key (Sections 2.2 - 2.3).
+
+        Inputs:
+            rk: bytes (current root key)
+            dh_out: bytes (DH shared secret)
+
+        Returns:
+            (next_rk, ck): tuple(bytes, bytes)
+        """
+        return hkdf(dh_out, rk, "v3-rk-ratchet")
 
     def _kdf_ck(self, ck: bytes) -> tuple[bytes, bytes]:
         """
@@ -136,6 +177,32 @@ class MessengerClient:
         next_ck = hmac_to_hmac_key(ck, "v2-chain-key")
         return mk, next_ck
 
+    def _dh_ratchet(self, state: dict, peer_dh_public: bytes) -> None:
+        """
+        Perform a full Diffie-Hellman ratchet step in-place: derive a new
+        receiving chain using the current local DH key pair and the peer's new
+        public key, then generate a fresh local DH key pair (discarding the old
+        one) and derive a new sending chain (Sections 2.2 - 2.3).
+
+        Inputs:
+            state: dict (connection state for peer)
+            peer_dh_public: bytes (new DH public key from message header)
+
+        Returns:
+            None
+        """
+        if peer_dh_public == state["dhs"]["public"]:
+            raise ValueError("Invalid peer DH public key!")
+
+        state["dhr"] = peer_dh_public
+        state["rk"], state["ck_r"] = self._kdf_rk(
+            state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
+        )
+        state["dhs"] = generate_eg()
+        state["rk"], state["ck_s"] = self._kdf_rk(
+            state["rk"], compute_dh(state["dhs"]["private"], state["dhr"])
+        )
+
     def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
         """
         Generate the message to be sent to another user.
@@ -151,13 +218,14 @@ class MessengerClient:
             raise ValueError("Missing identity or peer certificate!")
 
         if name not in self.conns:
-            self._init_session(name)
+            self._init_sender_session(name)
 
-        mk, self.conns[name]["ck_s"] = self._kdf_ck(self.conns[name]["ck_s"])
+        state = self.conns[name]
+        mk, state["ck_s"] = self._kdf_ck(state["ck_s"])
         receiver_iv = gen_random_salt()
         v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)
         header = {
-            "dh": self.identity_key["public"],
+            "dh": state["dhs"]["public"],
             "receiver_iv": receiver_iv,
             "v_gov": v_gov,
             "c_gov": c_gov,
@@ -186,9 +254,13 @@ class MessengerClient:
             raise ValueError("Malformed message header!")
 
         if name not in self.conns:
-            self._init_session(name)
+            self._init_receiver_session(name)
+
+        state = self.conns[name]
+        if header["dh"] != state["dhr"]:
+            self._dh_ratchet(state, header["dh"])
 
-        mk, self.conns[name]["ck_r"] = self._kdf_ck(self.conns[name]["ck_r"])
+        mk, state["ck_r"] = self._kdf_ck(state["ck_r"])
         plaintext = decrypt_with_gcm(
             mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
         )
```

### 3.3. Phân tích 5 điểm kỹ thuật trọng yếu

1. **`_init_sender_session` (`L103-L125`)**: Không còn lưu `rk_0` gốc mà ghi thẳng `rk_1` sau bước `_kdf_rk` đầu tiên (`L118`). `dhs` được sinh tươi bằng `generate_eg()` (`L116`), nên ngay từ tin nhắn #1, khóa bí mật gửi đã tách khỏi `self.identity_key`.
2. **`_init_receiver_session` (`L127-L150`)**: Khởi tạo bản sao nông (*shallow dict copy*) của `self.identity_key` (`L140-L143`) và để `dhr = None` (`L147`). Điều này không chỉ tránh làm bẩn `self.identity_key` mà còn buộc dòng `L260` (`if header["dh"] != state["dhr"]:`) kích hoạt `_dh_ratchet` ngay trên tin #1 của đối phương.
3. **`_kdf_rk` (`L152-L164`)**: Tách hàm riêng cho KDF Root Chain với nhãn `"v3-rk-ratchet"`, đưa `dh_out` vào tham số `input_key` (nguồn entropy mới) và `rk` vào tham số `salt` (chuỗi gốc tích lũy).
4. **`_dh_ratchet` (`L180-L204`)**: Thực hiện kiểm tra chống khóa phản xạ (`L194-L195`) trước khi sửa đổi bất kỳ trường nào của `state`, sau đó xoay đủ 2 nấc (`ck_r` trước bằng `dhs` cũ, sinh `dhs` mới rồi tới `ck_s`). Ngay sau dòng `L201`, cặp khóa `dhs` cũ không còn tham chiếu nào trong bộ nhớ.
5. **`send_message` (`L228`) & `receive_message` (`L260-L261`)**: `send_message` gửi `header["dh"] = state["dhs"]["public"]` động thay vì khóa định danh tĩnh; `receive_message` giữ nguyên thứ tự kiểm tra `required_fields` (`L251-L254`) trước khi gọi `_init_receiver_session` (`L256-L257`) và kiểm tra đổi khóa DH (`L260-L261`).

### 3.4. Bảng Ablation: *"Nếu bỏ hoặc viết sai dòng này thì hỏng gì?"*

| Dòng code trong `messenger.py` (`v3`) | Lỗi giả định nếu bỏ / viết sai | Tính chất bảo mật bị vỡ & Test/Thực nghiệm hỏng ngay |
| :--- | :--- | :--- |
| `L116`: `dhs = generate_eg()` | Dùng `self.identity_key` làm `dhs` ban đầu của người gửi | Khóa gửi của Alice gắn chặt vào khóa chứng chỉ dài hạn, làm mất lớp bảo vệ ephemeral ở lượt #1. |
| `L140-L143`: Copy dict `self.identity_key` | Gán `dhs = self.identity_key` (trùng tham chiếu) hoặc sửa trực tiếp dict gốc | Nếu code sau này mutating `state["dhs"]`, sẽ làm hỏng `self.identity_key`, phá vỡ toàn bộ phiên đồng thời với Claire/Dave (`test_13..16`). |
| `L164`: `hkdf(dh_out, rk, "v3-rk-ratchet")` | Bỏ qua `rk` hoặc dùng nhãn trùng `"v2-chain-key"` | Bỏ `rk` làm đứt tính chuỗi tích lũy (lộ 1 khóa DH là tính lại được `ck`); trùng nhãn phá **Domain Separation**. |
| `L194-L195`: `if peer_dh_public == state["dhs"]["public"]:` | Xóa kiểm tra chống khóa phản xạ (*reflected DH key*) | Cho phép kẻ tấn công phản xạ lại chính khóa công khai của nạn nhân để kích hoạt self-DH không hợp lệ trên `compute_dh`. |
| `L198-L200` trước `L201`: Tính `ck_r` **trước** khi `generate_eg()` | Đảo `state["dhs"] = generate_eg()` lên trước `ck_r` | `compute_dh(dhs_mới, dhr)` lệch hoàn toàn với khóa đối phương đã dùng → **mọi tin đổi lượt** (`test_03`, `test_04`, `test_10`, `test_12..18`) FAIL `MAC check failed`! |
| `L201-L204`: Sinh `dhs` mới + `_kdf_rk` lần 2 cho `ck_s` | Chỉ chạy bước 1 (không xoay `dhs` mới) | **Mất hoàn toàn Break-in Recovery**: `E05_Full_Break_In_Recovery` lập tức **`[FAIL]`** vì Bob không bao giờ thay thế `d_{B1}` bị lộ! |
| `L228`: `"dh": state["dhs"]["public"]` | Vẫn để `"dh": self.identity_key["public"]` như `v2` | Đối phương không nhận được khóa DH mới → `v3` sập hoàn toàn ngay ở tin #1 khi giải mã (`MAC check failed`). |
| `L260-L261`: `if header["dh"] != state["dhr"]:` | Bỏ điều kiện, gọi `_dh_ratchet` cho mọi tin liên tiếp | Khi Alice gửi 2 tin liên tiếp không có phản hồi (`test_09`, `test_10`), Bob xoay DH nhầm ở tin #2 → `MAC check failed`! |

---

## 4. Bảng theo dõi trạng thái qua 5 tin nhắn (Mô phỏng trực tiếp Câu hỏi 3 Lab PDF — Mã tủ đồ `4071`)

Bảng dưới đây mô phỏng chính xác 5 biến `rk`, `dhs`, `dhr`, `ck_s`, `ck_r` trong `alice.conns["bob"]` và `bob.conns["alice"]` cho cuộc hội thoại 5 tin nhắn luân phiên `A → B → A → B → A`, với giả định **kẻ tấn công đánh cắp `bob.conns["alice"]` ngay sau Msg 2** (tương ứng Câu hỏi 3 & Câu hỏi 4 trong Lab PDF).

Quy ước ký hiệu:
- Khóa định danh dài hạn: Alice $(s_A, g^{s_A})$, Bob $(s_B, g^{s_B})$; $rk_0 = \text{DH}(s_A, g^{s_B})$.
- Mỗi bước xoay gốc tăng chỉ số $rk_k$; chuỗi sinh ra từ $rk_k$ ký hiệu $ck_{A_i}$ (Alice gửi) hoặc $ck_{B_j}$ (Bob gửi), chỉ số sau dấu phẩy `,0`, `,1` là nấc của `_kdf_ck`.

| Lượt | Hành động & Khóa gói tin | Trạng thái `alice.conns["bob"]` sau sự kiện | Trạng thái `bob.conns["alice"]` sau sự kiện | Kẻ trộm (có `rk_2, d_{B1}` sau Msg 2) đọc được? |
| :---: | :--- | :--- | :--- | :--- |
| **0** | Trao đổi chứng chỉ ECDSA | *(chưa có)* | *(chưa có)* | — |
| **1** | **Alice gửi Msg 1** (*"Hey Bob, free?"*)<br>`dh = g^{d_A1}`, mã hóa `mk_1` | `rk = rk_1`<br>`dhs = (d_A1, g^{d_A1})`<br>`dhr = g^{s_B}`<br>`ck_s = ck_A1,1` · `ck_r = None` | *(chưa có)* | Không (Forward Secrecy: đã hủy `rk_0`) |
| **1'** | **Bob nhận Msg 1**<br>(init receiver + `_dh_ratchet` 2 bước, **xóa `s_B` khỏi `state["dhs"]`**) | *(không đổi)* | `rk = rk_2`<br>`dhs = (d_B1, g^{d_B1})`<br>`dhr = g^{d_A1}`<br>`ck_s = ck_B1,0` · `ck_r = ck_A1,1` | Không (`rk_1`, `ck_A1,0` đã bị ghi đè) |
| **2** | **Bob gửi Msg 2** (*"Yes! Send it."*)<br>`dh = g^{d_B1}`, mã hóa `mk_2`<br>**[⚠️ STATE BOB BỊ TRỘM TẠI ĐÂY]** | *(không đổi)* | `rk = rk_2`<br>`dhs = (d_B1, g^{d_B1})`<br>`dhr = g^{d_A1}`<br>`ck_s = ck_B1,1` · `ck_r = ck_A1,1` | *(Chụp trọn `rk_2, d_B1, ck_B1,1, ck_A1,1`!)* |
| **2'** | **Alice nhận Msg 2**<br>(`_dh_ratchet` 2 bước, **xóa `d_A1`**) | `rk = rk_3`<br>`dhs = (d_A2, g^{d_A2})`<br>`dhr = g^{d_B1}`<br>`ck_s = ck_A2,0` · `ck_r = ck_B1,1` | *(không đổi)* | — |
| **3** | **Alice gửi Msg 3** (*"Checking..."*)<br>`dh = g^{d_A2}`, mã hóa `mk_3` | `rk = rk_3`<br>`dhs = (d_A2, g^{d_A2})`<br>`dhr = g^{d_B1}`<br>`ck_s = ck_A2,1` · `ck_r = ck_B1,1` | *(không đổi)* | **CÓ!** (Half-RTT: kẻ trộm có `rk_2, d_B1` và `g^{d_A2}` trên dây → tính ra `rk_3, ck_A2,0`!) |
| **3'** | **Bob nhận Msg 3**<br>(`_dh_ratchet` 2 bước, **sinh `d_B2`, xóa `d_B1`**) | *(không đổi)* | `rk = rk_4`<br>`dhs = (d_B2, g^{d_B2})`<br>`dhr = g^{d_A2}`<br>`ck_s = ck_B2,0` · `ck_r = ck_A2,1` | — |
| **4** | **Bob gửi Msg 4** (*"Ready!"*)<br>`dh = g^{d_B2}`, mã hóa `mk_4`<br>**[✅ Hoàn tất 1 vòng Full-RTT]** | *(không đổi)* | `rk = rk_4`<br>`dhs = (d_B2, g^{d_B2})`<br>`dhr = g^{d_A2}`<br>`ck_s = ck_B2,1` · `ck_r = ck_A2,1` | **KHÔNG!** (`ck_B2,0` cần `d_B2` mới!) |
| **4'** | **Alice nhận Msg 4**<br>(`_dh_ratchet` 2 bước, **sinh `d_A3`, xóa `d_A2`**) | `rk = rk_5`<br>`dhs = (d_A3, g^{d_A3})`<br>`dhr = g^{d_B2}`<br>`ck_s = ck_A3,0` · `ck_r = ck_B2,1` | *(không đổi)* | — |
| **5** | **Alice gửi Msg 5** (*"Locker code: 4071"*)<br>`dh = g^{d_A3}`, mã hóa `mk_5` | `rk = rk_5`<br>`dhs = (d_A3, g^{d_A3})`<br>`dhr = g^{d_B2}`<br>`ck_s = ck_A3,1` · `ck_r = ck_B2,1` | `rk = rk_6` *(sau khi nhận)*<br>`dhs = (d_B3, g^{d_B3})`<br>`dhr = g^{d_A3}`<br>`ck_s = ck_B3,0` · `ck_r = ck_A3,1` | **KHÔNG!** (Cần `DH(d_B2, g^{d_A3})` — bất khả thi với kẻ trộm giữ `d_B1`!) |

> [!TIP]
> **Nhìn bảng là thấy ngay quy luật bộ nhớ $O(1)$ của `v3`**: Ở mọi thời điểm, `self.conns[peer]` chỉ chứa đúng **5 khóa** (`rk`, `dhs`, `dhr`, `ck_s`, `ck_r`) với **6 đối tượng `bytes` duy nhất** (khớp đúng con số `6 state bytes` mà `E05_Full_Break_In_Recovery` quét trong [v3_output.txt](../experiments/logs/v3_output.txt)!): `rk`, `dhs["public"]`, `dhs["private"]`, `dhr`, `ck_s`, `ck_r`.

---

## 5. Kết quả Kiểm thử & Thực nghiệm thực tế (`v0 → v1 → v2 → v3`)

Toàn bộ số liệu của `v3` được trích nguyên văn từ [v3_output.txt](../experiments/logs/v3_output.txt) (commit `277abe7`).

### 5.1. Bộ 18 bài test chính thức (`python G:\EncryptedChat\experiments\run_tests.py`)

| Chỉ số | `v0` (`72e33db`) | `v1` (`67c066a`) | `v2` (`bf10c0b`) | `v3` (`277abe7`) |
| :--- | :---: | :---: | :---: | :---: |
| **Tổng số test PASS** | `15 / 18` | `17 / 18` | `18 / 18` | **`18 / 18` (OK)** |
| **Failures / Errors** | `1 / 2` | `1 / 0` | `0 / 0` | **`0 / 0`** |
| **Thời gian chạy** | `0.294s` | `0.502s` | `0.448s` | **`0.848s`** *(tăng nhẹ do P-384 ECDH mỗi lượt xoay)* |
| `test_05` & `test_16` (Gov Decrypt) | ERROR | PASS | PASS | **PASS** |
| `test_07_message_replay_attack_detected` | FAIL | FAIL | PASS | **PASS** |
| `test_17` & `test_18` (EXTRA CREDIT) | PASS\* | PASS\* | PASS\* | **PASS\*** |

> [!NOTE]
> **\*Giải thích cặn kẽ vì sao `test_18` vẫn PASS trên `v3` dù `v3` chưa có `mkskipped` (`v4`)!**
> Trong [test_messenger.py](../starter-code/project2/tests/test_messenger.py#L438-L464):
> 1. Alice gửi `message1` (`dh = g^{d_A1}`), `message2` (`dh = g^{d_A1}`).
> 2. Bob nhận `message1` (`dhr = g^{d_A1}`, xoay sang `d_B1`, `ck_r = ck_A1,1`).
> 3. Bob gửi `"DH ratchet"` (`dh = g^{d_B1}`); Alice nhận và xoay sang **`d_A2`**.
> 4. Alice gửi `message3` (`dh = g^{d_A2}`).
> 5. **Điểm mấu chốt**: dòng `L460` gọi `bob.receive_message("alice", ciphertext2)` **TRƯỚC** dòng `L462` gọi `bob.receive_message("alice", ciphertext3)`!
>    - Khi `ciphertext2` tới, `header["dh"]` vẫn là `g^{d_A1} == bob.state["dhr"]` nên Bob **chưa kích hoạt `_dh_ratchet`**, vẫn dùng `ck_A1,1` để mở sạch `message2`.
>    - Chỉ sau đó khi `ciphertext3` tới (`dh = g^{d_A2} != g^{d_A1}`), Bob mới xoay sang `d_A2` và mở `message3`.
> - Ngược lại, trong **`E06_Cross_Ratchet_Out_Of_Order`** của [e03_v3_limits.py](../experiments/e03_v3_limits.py), thứ tự bị **đảo thật**: `pkt3` (`g^{d_A2}`) tới **TRƯỚC** `pkt2` (`g^{d_A1}`). Lúc này `_dh_ratchet` lập tức ghi đè `dhr = g^{d_A2}`, **vứt bỏ `ck_A1,1` và `d_B1`**, khiến khi `pkt2` đến trễ sẽ kích hoạt nhầm một bước `_dh_ratchet` ngược chiều và nổ `ValueError: MAC check failed`!

### 5.2. Bộ 4 thực nghiệm nền (`python G:\EncryptedChat\experiments\e01_v0_limits.py`)

| Mã | Kịch bản kiểm chứng | `v0` | `v1` | `v2` | `v3` (`277abe7`) | Output thực tế từ [v3_output.txt](../experiments/logs/v3_output.txt) |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **E01** | Government Escrow (Mục 3.3) | `[FAIL]` | `[PASS]` | `[PASS]` | **`[PASS]`** | `government decrypted 'Hello'` |
| **E02** | Header Tampering AAD (Mục 3.2) | `[FAIL]` | `[PASS]` | `[PASS]` | **`[PASS]`** | `rejected tampered header (ValueError: MAC check failed)` |
| **E03** | Replay Attack (Mục 2.1) | `[FAIL]` | `[FAIL]` | `[PASS]` | **`[PASS]`** | `rejected replayed packet (ValueError: MAC check failed)` |
| **E04** | Forward Secrecy (Mục 2.1) | `[FAIL]` | `[FAIL]` | `[PASS]` | **`[PASS]`** | `past message #3 could not be decrypted from stolen state` |
| **Tổng** | **Điểm `e01_v0_limits.py`** | **`0/4`** | **`2/4`** | **`4/4`** | **`4/4`** | Duy trì trọn vẹn 4/4 tính chất bảo mật cơ bản! |

### 5.3. Bộ 3 thực nghiệm chuyên sâu cho `v3` (`python G:\EncryptedChat\experiments\e03_v3_limits.py`)

| Mã | Kịch bản kiểm chứng | Kết quả `v3` | Output thực tế verbatim từ [v3_output.txt](../experiments/logs/v3_output.txt) |
| :--- | :--- | :---: | :--- |
| **`E05_Full_Break_In_Recovery`** (Mục 2.2) | Sao chép `stolen_bob = copy.deepcopy(bob)` sau 1 lượt ping-pong; chạy đủ 1 vòng DH ratchet (`pkt_a`, `pkt_b`); kiểm tra cả **Strategy A** (`receive_message` + quét 6 bytes trong `stolen_1.conns["alice"]` qua bước `0..5`) và **Strategy B** (mớm `pkt_a` rồi `pkt_secret`) | **`[PASS]`** | `real bob decrypted secret; Strategy A (receive + 6 state bytes x steps 0..5) and Strategy B both failed to recover secret` |
| **`E06_Cross_Ratchet_Out_Of_Order`** (Mục 4.1 Bonus) | Alice gửi `pkt1, pkt2`; Bob nhận `pkt1`, gửi `Reply`, Alice gửi `pkt3`; Bob nhận **`pkt3` TRƯỚC rồi mới nhận `pkt2`** | **`[FAIL]`** | `pkt3 decrypted, but delayed pkt2 (Msg 2) raised ValueError: MAC check failed` |
| **`E07_Forged_DH_State_Corruption`** (DoS Resilience) | Sau khi phiên đã thiết lập, kẻ tấn công ném 1 gói giả đủ 5 trường mang `dh = generate_eg()["public"]` và ciphertext rác vào Bob; sau đó Alice gửi gói thật `pkt_ok = "Still alive?"` | **`[FAIL]`** | `forged packet rejected (ValueError), but subsequent genuine pkt_ok raised ValueError: MAC check failed` |
| **Tổng** | **Điểm `e03_v3_limits.py`** | **`1/3`** | Xác nhận `v3` đã chữa lành PCS (`E05`), đồng thời chỉ rõ 2 việc còn lại cho `v4` & `v5`! |

---

## 6. Hai điểm yếu còn lại của `v3` & Cầu nối sang `v4` (`mkskipped`) và `v5` (Atomic Rollback & `MAX_SKIP`)

### 6.1. Điểm yếu 1 — Mất tin đến muộn qua ranh giới DH Ratchet (`E06` FAIL → `v4`)

Ở `v3`, header vẫn **chưa có chỉ số `n` (số thứ tự tin trong chuỗi hiện tại) và `pn` (độ dài chuỗi gửi trước đó)**, và `state` **chưa có bộ đệm khóa bỏ qua `mkskipped`**. Vì vậy:
- Khi `pkt3` (DH ratchet mới `g^{d_A2}`) tới trước `pkt2` (DH ratchet cũ `g^{d_A1}`), Bob xoay DH ngay lập tức và **ghi đè vĩnh viễn** `ck_r` cũ cùng `dhr` cũ.
- Khi `pkt2` đến sau, `v3` không biết `pkt2` thuộc chuỗi cũ mà tưởng đối phương lại đổi khóa DH mới → chạy `_dh_ratchet` hỏng và làm rơi mất `pkt2` **cùng hỏng luôn trạng thái phiên**!

**Giải pháp ở `v4` (Bonus Mục 4.1)**:
- Mở rộng `header` thêm `n` và `pn`.
- Thêm `ns`, `nr`, `pn`, và từ điển `mkskipped` (khóa là `(dh_pub, msg_idx)` → giá trị là `mk`) vào `self.conns[name]`.
- Trước khi xoay DH sang `header["dh"]` mới, lưu toàn bộ khóa còn thiếu của chuỗi cũ từ `nr` đến `header["pn"] - 1` vào `mkskipped`. Khi gói trễ `pkt2` tới, tra cứu thẳng `mkskipped[(g^{d_A1}, 1)]`, giải mã thành công và **xóa ngay mục đó khỏi `mkskipped`** để giữ Forward Secrecy!

### 6.2. Điểm yếu 2 — Phá hủy trạng thái phiên bởi gói tin giả (`E07` FAIL → `v5`)

Ở `v3`, dòng `L260-L263` của `receive_message` **sửa trực tiếp `state` tại chỗ** (`_dh_ratchet` và `_kdf_ck`) *trước* khi `decrypt_with_gcm` (`L264-L266`) xác thực MAC:
- Khi Mallory gửi **duy nhất 1 gói tin giả** có đủ 5 trường nhưng ciphertext rác và `dh` giả ngẫu nhiên, Bob vẫn chạy trọn 2 bước `_kdf_rk`, **xóa sạch `dhs` và `ck_r` thật**, rồi mới ném `ValueError: MAC check failed`.
- Kể từ giây đó, **toàn bộ tin nhắn hợp lệ tiếp theo của Alice (`pkt_ok = "Still alive?"`) đều thất bại vĩnh viễn** — một đòn **DoS cắt đứt hoàn toàn kết nối** với chi phí bằng 0 cho kẻ tấn công!

**Giải pháp ở `v5` (Hardening & DoS Resilience)**:
- **Atomic State Rollback**: Sao chép bản nháp (`working_state = copy.deepcopy(state)`) trước khi xử lý; **chỉ commit ngược lại vào `self.conns[name]` sau khi `decrypt_with_gcm` xác thực MAC thành công**. Nếu có bất kỳ ngoại lệ nào (gói giả, header bị sửa, replay, sai DH), `self.conns[name]` còn **nguyên vẹn 100%** (bao gồm cả việc không khởi tạo phiên rác nếu gói tin đầu tiên bị giả!).
- **Giới hạn `MAX_SKIP`**: Ngăn kẻ tấn công gửi `header["n"] = 10_000_000` hoặc `header["pn"] = 10_000_000` để ép nạn nhân xoay HMAC hàng triệu lần gây treo CPU/RAM.
- **Kiểm tra kiểu dữ liệu & dung lượng `mkskipped` chặt chẽ** (ví dụ `isinstance(n, int) and not isinstance(n, bool)` và `n >= 0`).

### 6.3. Lộ trình tiến hóa `v0 → v5`

| Phiên bản | Cơ chế chính | `run_tests.py` | Thực nghiệm | Trạng thái |
| :--- | :--- | :---: | :---: | :--- |
| **`v0`** (`72e33db`) | 4 hàm gốc (Mục 3.1), CA ECDSA, ECDH tĩnh | 15/18 | `e01`: 0/4 | Hoàn thành |
| **`v1`** (`67c066a`) | Header AAD (`str(header)`, Mục 3.2) + Gov Escrow (Mục 3.3) | 17/18 | `e01`: 2/4 | Hoàn thành |
| **`v2`** (`bf10c0b`) | Symmetric Ratchet (`ck_s`, `ck_r`, xóa `rk_0`, Mục 2.1) | 18/18 | `e01`: 4/4; `e02`: 1/3 (`E04` PASS) | Hoàn thành |
| **`v3` (hiện tại)** (`277abe7`) | **DH Double Ratchet** (`_init_sender/receiver_session`, `_kdf_rk`, `_dh_ratchet`, Mục 2.2–2.3) | **18/18** | **`e01`: 4/4; `e03`: 1/3** (`E05` PASS, `E06`/`E07` FAIL) | **Hoàn thành** |
| **`v4`** (tiếp theo) | Bonus Out-of-Order (`n`, `pn`, `mkskipped`, Mục 4.1) | 18/18 | Đạt `E06` | Kế tiếp |
| **`v5`** | Atomic State Rollback + `MAX_SKIP` + kiểm tra kiểu chặt | 18/18 | Đạt `E07` + chống DoS | Chưa làm |

---

## 7. Bộ 7 câu hỏi tự kiểm tra cho buổi Vấn đáp (Oral Defense — 50% điểm)

1. **Hỏi:** *Tại sao ở `v3`, khởi tạo phiên lại bất đối xứng vai trò (`_init_sender_session` vs `_init_receiver_session`) thay vì dùng chung hàm đối xứng so sánh `my_pub < peer_pub` như `v2`?*
   - **Đáp:** Trong DH Double Ratchet, bên gửi đầu tiên (Alice) chưa nhận khóa ratchet nào từ Bob nên phải dùng khóa chứng chỉ $g^{s_B}$ của Bob làm `dhr`, sinh ngay khóa ratchet tạm thời $d_{A1}$ và xoay `_kdf_rk` bước 1 để tạo `ck_s` cho tin #1. Bên nhận đầu tiên (Bob) phải dùng đúng cặp khóa chứng chỉ $(s_B, g^{s_B})$ làm `dhs` tạm thời ban đầu (với `dhr = None`) để phép $\text{compute\_dh}(s_B, g^{d_{A1}})$ khớp với Alice, rồi ngay ở tin #1 lập tức chạy `_dh_ratchet` để sinh `d_{B1}` mới và thay thế $s_B$ khỏi `state["dhs"]`.

2. **Hỏi:** *Trong `_init_receiver_session` (`L140-L143`), tại sao lại tạo một dict mới `{"public": self.identity_key["public"], "private": self.identity_key["private"]}` thay vì gán thẳng `dhs = self.identity_key`?*
   - **Đáp:** Để đảm bảo cô lập bộ nhớ: khóa định danh dài hạn `self.identity_key` được dùng chung cho mọi phiên liên lạc đồng thời (Claire, Dave trong `test_13..16`) và để nhận diện danh tính gốc. Sao chép sang dict mới đảm bảo mọi cập nhật trên `state["dhs"]` trong phiên với Alice tuyệt đối không bao giờ làm đột biến `self.identity_key`.

3. **Hỏi:** *Trong `_dh_ratchet` (`L197-L204`), tại sao bắt buộc gọi `_kdf_rk` **2 lần liên tiếp**, và chuyện gì xảy ra nếu đảo thứ tự `state["dhs"] = generate_eg()` lên trước bước 1?*
   - **Đáp:** Bước 1 dùng `dhs` cũ $\times$ `dhr` mới để mở đúng chuỗi nhận `ck_r` mà đối phương vừa dùng để mã hóa gói tin đến. Bước 2 sinh `dhs` mới (đồng thời xóa `dhs` cũ!) và tính `dhs` mới $\times$ `dhr` mới để bơm entropy tươi từ phía mình vào `rk` và mở chuỗi gửi `ck_s`. Nếu đảo thứ tự, `compute_dh(dhs_mới, dhr)` sẽ lệch hoàn toàn so với khóa mà đối phương đã mã hóa → `MAC check failed` ở mọi tin đổi lượt.

4. **Hỏi:** *Giải thích sự khác nhau giữa **Half-RTT** (`e02_v2_limits.py`) và **Full-RTT** (`e03_v3_limits.py`) trong Break-in Recovery. Tại sao nếu Bob bị trộm state sau Msg 2 thì Msg 3 vẫn có thể bị đọc trộm, còn Msg 5 (*"Locker code: 4071"*) thì an toàn tuyệt đối?*
   - **Đáp:** Khi bị trộm state sau Msg 2, kẻ tấn công đang giữ $(rk_2, d_{B1})$. Nếu Bob gửi trả mà chưa nhận khóa DH mới từ Alice (half-RTT), Bob vẫn tái sử dụng $d_{B1}$; ngay cả khi Alice gửi Msg 3 kèm $g^{d_{A2}}$, kẻ trộm vẫn tính lại được $\text{DH}(d_{B1}, g^{d_{A2}})$ và $ck_{A2}$ để đọc Msg 3! Chỉ sau **1 vòng RTT đầy đủ** (Bob nhận $g^{d_{A2}}$ → sinh $d_{B2}$ và xóa $d_{B1}$ → gửi Msg 4 kèm $g^{d_{B2}}$ → Alice sinh $d_{A3}$ và xóa $d_{A2}$), Msg 5 (*"Locker code: 4071"*) mới được khóa bởi $\text{DH}(d_{B2}, g^{d_{A3}})$ mà kẻ trộm giữ $(rk_2, d_{B1})$ không thể tính được (`E05_Full_Break_In_Recovery` PASS).

5. **Hỏi:** *Tại sao `v3` cần kiểm tra chống khóa phản xạ `if peer_dh_public == state["dhs"]["public"]:` tại `L194-L195` trong `_dh_ratchet`?*
   - **Đáp:** Vì `compute_dh` trong [lib.py](../starter-code/project2/src/lib.py#L131-L149) yêu cầu hai khóa phải xuất phát từ hai lần `generate_eg()` độc lập. Nếu kẻ tấn công phản xạ lại chính khóa công khai của nạn nhân, kiểm tra này từ chối ngay gói tin độc hại trước khi ghi đè `state["dhr"]`, `state["rk"]` hoặc tiêu tốn thao tác sinh khóa mới.

6. **Hỏi:** *Tại sao `test_18_handles_where_shuffling_occurs_around_DH_ratchet_steps` vẫn PASS trên `v3`, trong khi `E06_Cross_Ratchet_Out_Of_Order` lại FAIL?*
   - **Đáp:** Trong `test_18` (`test_messenger.py` `L438-L464`), dù Alice đã gửi `message3` ở bước DH ratchet mới (`d_A2`), bài test vẫn giao **`ciphertext2` (`d_A1`) trước `ciphertext3` (`d_A2`)**! Khi `ciphertext2` tới, `header["dh"] == bob.state["dhr"]` nên Bob chưa xoay DH và giải mã bình thường. Trái lại, `E06` đảo thật (`pkt3` tới trước `pkt2`), khiến Bob chạy `_dh_ratchet` và ghi đè `dhr`/`ck_r` cũ mà không có `mkskipped`, dẫn tới `pkt2` đến sau bị **`ValueError: MAC check failed`**.

7. **Hỏi:** *Tại sao `E07_Forged_DH_State_Corruption` FAIL ở `v3` dù gói tin giả mạo vẫn bị từ chối với `ValueError`? Cần thiết kế gì ở `v5` để khắc phục triệt để?*
   - **Đáp:** Vì `receive_message` (`L260-L263`) gọi `_dh_ratchet` và `_kdf_ck` **đột biến trực tiếp lên `self.conns[name]`** *trước* khi `decrypt_with_gcm` (`L264-L266`) kiểm tra thẻ xác thực MAC. Khi giải mã gói giả thất bại, `rk`, `dhs`, `dhr`, `ck_s`, `ck_r` thật của Bob đã bị ghi đè nên mọi gói thật sau đó (`pkt_ok`) đều lỗi vĩnh viễn. Ở `v5`, ta phải sao chép `working_state = copy.deepcopy(state)` để tính toán thử và **chỉ commit ngược vào `self.conns[name]` sau khi AES-GCM xác thực thành công** (*atomic rollback*).

---

## Phụ lục: Các file tham chiếu chính của `v3`

- Mã nguồn `v3`: [starter-code/project2/src/messenger.py](../starter-code/project2/src/messenger.py) (267 dòng, `tag: v3` — commit `277abe7c4a3cbff6a1ea8ea86b2fd6fc16f13051`)
- Tài liệu các phiên bản trước: [docs/v0_explanation.md](v0_explanation.md) (`72e33db`), [docs/v1_explaination.md](v1_explaination.md) (`67c066a`), [docs/v2_explaination.md](v2_explaination.md) (`bf10c0b`)
- Thư viện mật mã (không sửa): [starter-code/project2/src/lib.py](../starter-code/project2/src/lib.py) (`compute_dh` tại `L131-L149`, `hkdf` tại `L188-L223`)
- Bộ test chính thức (không sửa): [starter-code/project2/tests/test_messenger.py](../starter-code/project2/tests/test_messenger.py) (`test_18` tại `L438-L464`)
- Runner tương thích Windows: [experiments/run_tests.py](../experiments/run_tests.py)
- Thực nghiệm `E01–E04`: [experiments/e01_v0_limits.py](../experiments/e01_v0_limits.py)
- Thực nghiệm `E04–E06` (`v2` half-RTT): [experiments/e02_v2_limits.py](../experiments/e02_v2_limits.py)
- Thực nghiệm `E05–E07` (`v3` full-RTT, cross-ratchet OOO, forged DH DoS): [experiments/e03_v3_limits.py](../experiments/e03_v3_limits.py)
- Log thực tế đã lưu: [experiments/logs/v0_output.txt](../experiments/logs/v0_output.txt), [experiments/logs/v1_output.txt](../experiments/logs/v1_output.txt), [experiments/logs/v2_output.txt](../experiments/logs/v2_output.txt), [experiments/logs/v3_output.txt](../experiments/logs/v3_output.txt)
