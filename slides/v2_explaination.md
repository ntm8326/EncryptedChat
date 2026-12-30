# Giải thích Toàn diện Phiên bản `v2` (`tag: v2` — Commit `bf10c0b`)

Tài liệu này giải thích **mọi thay đổi và cơ chế mới trong phiên bản `v2`** (xây dựng trực tiếp trên nền [v1_explaination.md](v1_explaination.md), `tag: v1` — commit `67c066a`): từ mục tiêu giải quyết **Mục 2.1 (Symmetric Ratchet)**, nền tảng toán học của *KDF Chain* một chiều & phá đối xứng hai chiều `ck_s` / `ck_r`, giải phẫu từng dòng code mới & diff thực tế trong [messenger.py](../starter-code/project2/src/messenger.py), tiến hóa bộ nhớ $O(1)$, đối chiếu kết quả kiểm thử & thực nghiệm thực tế từ [v2_output.txt](../experiments/logs/v2_output.txt), phân tích 2 giới hạn mới (`E05`, `E06`) dẫn tới `v3` và `v4`, cho đến bộ 7 câu hỏi luyện **Vấn đáp (50% điểm)**.

---

## 1. Mục tiêu & Ý tưởng nâng cấp `v1 → v2` (Mục 2.1 Symmetric Ratchet)

### 1.1. Tại sao `v1` vẫn thất bại ở `test_07` (Replay), `E03` và `E04` (Forward Secrecy)?

Ở `v1`, nhóm đã hoàn thành **Mục 3.2 (Header AAD)** và **Mục 3.3 (Government Key Escrow)**, nâng kết quả từ `15/18 → 17/18` test chính thức và `0/4 → 2/4` thực nghiệm `e01_v0_limits.py`. Tuy nhiên, `v1` vẫn giữ nguyên khóa gốc tĩnh `rk_0` trong `self.conns[name]["rk"]` và dẫn xuất mọi khóa tin nhắn bằng cùng một công thức:

$$\text{mk} = \text{HMAC-SHA256}(rk_0, \text{"v0-msg-key"})$$

Chính vì `mk` không bao giờ thay đổi theo từng tin nhắn, `v1` vẫn lộ đúng hai lỗ hổng nghiêm trọng:

1. **Tấn công phát lại — Replay Attack (`test_07` FAIL, `E03` FAIL)**:
   - Dù mỗi gói tin có `receiver_iv`, `iv_gov`, `v_gov` mới, Bob **không lưu trạng thái tiến hóa nào**. Khi Mallory gửi lại nguyên vẹn gói tin `"Transfer \$100"` lần thứ 2, cả `mk`, `receiver_iv` lẫn `str(header)` đều khớp như lần đầu → Bob giải mã và thực thi lại y nguyên.
2. **Không có bảo mật chuyển tiếp — Forward Secrecy (`E04` FAIL)**:
   - `rk_0` nằm bất biến trong `self.conns["alice"]["rk"]` suốt vòng đời phiên trò chuyện. Nếu kẻ tấn công đánh cắp bộ nhớ Bob sau tin #3 (hoặc sau tin #1000), hắn chỉ cần gọi lại `hmac_to_aes_key(rk_0, "v0-msg-key")` là giải mã được **toàn bộ tin nhắn quá khứ** (`'Locker code: 4071'`).

> [!NOTE]
> **Nguyên tắc cô lập thay đổi (`v1 → v2`)**: `v2` giữ nguyên **100%** `header` 5 trường, `_encrypt_key_for_gov` và `authenticated_data=str(header)` của `v1`. Phần duy nhất được nâng cấp là thay khóa tĩnh `rk_0` bằng **Symmetric Ratchet (bánh cóc đối xứng)** gồm hai chuỗi độc lập `ck_s` (gửi) và `ck_r` (nhận), rồi **xóa ngay `rk_0`**. `v2` cố ý **chưa** thêm DH Ratchet (`v3`) và **chưa** thêm bộ đệm khóa bỏ qua `mkskipped` (`v4`) để từng bước tiến hóa và giới hạn được đo đạc minh bạch.

### 1.2. Kiến trúc bánh cóc đối xứng một chiều `ck → (mk, ck')` và hai chuỗi `ck_s` / `ck_r`

```mermaid
flowchart LR
    subgraph Init["Khoi tao phien (_init_session) — chay dung 1 lan"]
        DH0["rk_0 = compute_dh(sk_me, pk_peer)"]
        HKDF["hkdf(rk_0, rk_0, 'v2-symmetric-chains')"]
        SPLIT{"my_pub < peer_pub ?"}
        DROP["Huy rk_0 (KHONG luu vao self.conns)"]
        DH0 --> HKDF
        DH0 --> DROP
        HKDF -->|"chain_a, chain_b"| SPLIT
        SPLIT -->|"True"| C1["ck_s = chain_a, ck_r = chain_b"]
        SPLIT -->|"False"| C2["ck_s = chain_b, ck_r = chain_a"]
    end

    subgraph Ratchet["Banh coc doi xung (_kdf_ck) — moi tin nhan xoay 1 nac"]
        CK0["ck_0"] -->|"hmac_to_hmac_key(ck, 'v2-chain-key')"| CK1["ck_1 (ghi de ck_0)"]
        CK0 -->|"hmac_to_aes_key(ck, 'v0-msg-key')"| MK0["mk_0 (AES-GCM -> huy)"]
        CK1 -->|"hmac_to_hmac_key(ck, 'v2-chain-key')"| CK2["ck_2 (ghi de ck_1)"]
        CK1 -->|"hmac_to_aes_key(ck, 'v0-msg-key')"| MK1["mk_1 (AES-GCM -> huy)"]
        CK2 -->|"..."| CK3["ck_3"]
        CK2 --> MK2["mk_2 (AES-GCM -> huy)"]
    end

    C1 --> CK0
    C2 --> CK0
```

### 1.3. Luồng hai chuỗi độc lập bất đối xứng chiều giữa Alice và Bob

```mermaid
sequenceDiagram
    participant Alice as "Alice (giu pk_A < pk_B)"
    participant Net as "Kenh mang (co Mallory)"
    participant Bob as "Bob (giu pk_B > pk_A)"

    Note over Alice: "Khoi tao khi gui tin dau: rk_0 -> (chain_a, chain_b)"
    Note over Alice: "pk_A < pk_B => ck_s = chain_a, ck_r = chain_b [xoa rk_0]"

    Alice->>Alice: "mk_a1, ck_s = _kdf_ck(chain_a)  [chain_a -> chain_a1]"
    Alice->>Net: "gui (header_1, ct_1) [ma hoa bang mk_a1]"
    Net-->>Bob: "chuyen (header_1, ct_1)"

    Note over Bob: "Khoi tao khi nhan tin dau: rk_0 -> (chain_a, chain_b)"
    Note over Bob: "pk_B > pk_A => ck_s = chain_b, ck_r = chain_a [xoa rk_0]"

    Bob->>Bob: "mk_a1, ck_r = _kdf_ck(chain_a)  [chain_a -> chain_a1]"
    Bob->>Bob: "decrypt(mk_a1, ct_1) -> OK, huy mk_a1"

    Note over Net,Bob: "Mallory phat lai (header_1, ct_1)"
    Net-->>Bob: "replay (header_1, ct_1)"
    Bob->>Bob: "mk_a2, ck_r = _kdf_ck(chain_a1) [KHAC mk_a1!]"
    Bob-->>Net: "ValueError: MAC check failed!"

    Note over Bob,Alice: "Bob tra loi tren chuoi doc lap chain_b (khong dung chain_a)"
    Bob->>Bob: "mk_b1, ck_s = _kdf_ck(chain_b)  [chain_b -> chain_b1]"
    Bob->>Alice: "gui (header_b1, ct_b1) [ma hoa bang mk_b1]"
    Alice->>Alice: "mk_b1, ck_r = _kdf_ck(chain_b) [chain_b -> chain_b1]"
    Alice->>Alice: "decrypt(mk_b1, ct_b1) -> OK, huy mk_b1"
```

---

## 2. Cơ chế mật mã cốt lõi của Symmetric Ratchet trong `v2`

### 2.1. Khởi tạo 2 chuỗi bất đối xứng chiều từ `rk_0` bằng `hkdf` (`_init_session`)

Khi Alice và Bob bắt đầu liên lạc lần đầu, cả hai đều có thể tính cùng một bí mật chung ban đầu bằng ECDH tĩnh:

$$rk_0 = \text{compute\_dh}(sk_{\text{me}}, pk_{\text{peer}}) = \text{HKDF-SHA256}(g^{sk_A \cdot sk_B})$$

Từ `rk_0`, `_init_session` gọi `hkdf` trong [lib.py](../starter-code/project2/src/lib.py#L188-L223):

```python
chain_a, chain_b = hkdf(rk_0, rk_0, "v2-symmetric-chains")
```

Bên trong `lib.py`, `hkdf` tạo `input_key_hkdf = HMAC-SHA256(rk_0, b"0")`, sau đó dùng hai salt độc lập `salt1 = HMAC-SHA256(rk_0, b"salt1")` và `salt2 = HMAC-SHA256(rk_0, b"salt2")` kèm `context = b"v2-symmetric-chains"` để trả về **hai khóa 32 byte hoàn toàn độc lập về mặt mật mã**: `(chain_a, chain_b)`.

#### a) Tại sao bắt buộc cần 2 chuỗi riêng biệt cho `A → B` và `B → A`?

Nếu Alice và Bob dùng chung **một** khóa chuỗi duy nhất `ck`:
- Khi Alice và Bob **cùng gửi tin nhắn đồng thời** (nhắn chéo trước khi nhận tin của nhau), cả hai đều tiêu thụ cùng một `ck_0` để tạo `mk_0` → **xảy ra đụng độ khóa (`mk_0` bị dùng lại cho 2 bản tin khác nhau)** và khi gói tin kia tới nơi, cả hai đã nhảy sang `ck_1` nên **không thể giải mã được tin của nhau**!
- Trong `test_18_handles_where_shuffling_occurs_around_DH_ratchet_steps` (Alice gửi `m1, m2`, Bob nhận `m1`, Bob gửi trả `"DH ratchet"` khi `m2` chưa đến Bob), hai chuỗi độc lập giúp hướng `Bob → Alice` (`chain_b`) tiến hoàn toàn tách biệt mà không làm lệch vị trí của hướng `Alice → Bob` (`chain_a`).

#### b) Phá đối xứng tất định qua `my_pub < peer_pub` (kèm tie-break)

Cả Alice và Bob đều nhận được cùng cặp `(chain_a, chain_b)` theo đúng thứ tự. Vấn đề là **ai dùng `chain_a` để gửi, ai dùng `chain_a` để nhận?**

`v2` phá đối xứng tất định bằng phép so sánh từ điển (lexicographical) trên byte DER của khóa công khai định danh:

```python
if (self.identity_key["public"] < self.certs[name]) or (
    self.identity_key["public"] == self.certs[name]
    and (self.username or "") < name
):
    ck_s, ck_r = chain_a, chain_b
else:
    ck_s, ck_r = chain_b, chain_a
```

Kiểm chứng tính khớp hai chiều (giả sử `pk_A < pk_B`, xác suất trùng gần như bằng 0):

| Phía | Điều kiện `my_pub < peer_pub` | `ck_s` (Gửi) | `ck_r` (Nhận) |
| :--- | :---: | :---: | :---: |
| **Alice** | `pk_A < pk_B` → **`True`** | `chain_a` | `chain_b` |
| **Bob** | `pk_B < pk_A` → **`False`** | `chain_b` | `chain_a` |

Ta luôn đạt đồng thời hai đẳng thức **bất kể Alice hay Bob là người nhắn tin trước** (đáp ứng `test_14_alice_initiate_convo_as_first_sender_another_as_first_receiver`):
$$\text{Alice.ck\_s} = \text{chain\_a} = \text{Bob.ck\_r}, \qquad \text{Bob.ck\_s} = \text{chain\_b} = \text{Alice.ck\_r}$$

- **Nhánh phụ tie-break** `(self.username or "") < name` chỉ để bảo đảm tính toàn phần (total order) trong tình huống giả định hai phía có cùng byte khóa công khai nhưng khác `username` (tránh cả hai cùng rơi vào nhánh `else`). Lưu ý trong sử dụng chuẩn, `compute_dh` yêu cầu hai cặp khóa từ hai lần `generate_eg()` khác nhau nên điều kiện `my_pub < peer_pub` luôn khác nhau đối xứng.

#### c) Tại sao **BẮT BUỘC** xóa bỏ `rk_0`, không lưu vào `self.conns[name]`?

Ở `v2`, `rk_0` chỉ là biến cục bộ trong `_init_session` (`L114`) và **không hề được lưu** vào `self.conns[name] = {"ck_s": ck_s, "ck_r": ck_r}` (`L123`).

Nếu ai đó sơ suất lưu thêm `"rk": rk_0` vào `self.conns[name]`:
- Khi kẻ tấn công trộm được `bob.conns["alice"]` sau tin #3, hắn có `rk_0` → tự chạy lại `hkdf(rk_0, rk_0, "v2-symmetric-chains")` để lấy `chain_a` ban đầu → xoay lại 3 bước `_kdf_ck` và **giải mã sạch toàn bộ tin #1, #2, #3**!
- Toàn bộ công sức của bánh cóc đối xứng bị **vô hiệu hóa hoàn toàn**: `E04` lập tức sụp đổ `[FAIL]`.

> [!IMPORTANT]
> Ngoài `self.conns[name]`, hãy để ý một chi tiết thực tế rất sâu của `v2`: trong `self.identity_key["private"]` vẫn còn khóa bí mật định danh dài hạn $sk_B$, và trong `self.certs["alice"]` có $pk_A$. Vì `v2` **chưa có DH Ratchet (`v3`)**, nếu kẻ tấn công đánh cắp **toàn bộ object `bob`** (không chỉ `bob.conns["alice"]` mà cả `bob.identity_key["private"]`), hắn vẫn có thể tính lại `rk_0 = compute_dh(sk_B, pk_A)`! Đó chính là lý do **`e01_v0_limits.py` và `E04` trong `e02_v2_limits.py` chỉ sao chép `bob.conns["alice"]`** để đo riêng *Symmetric Ratchet Forward Secrecy*, còn **Full Forward Secrecy trước khi lộ cả `identity_key`** cùng **Break-In Recovery** bắt buộc phải đợi **`v3` (DH Ratchet)** với các khóa DH tạm thời bị xóa sau mỗi lượt xoay!

---

### 2.2. Bước xoay `KDF_CK` (`_kdf_ck`) — Domain Separation & Quy tắc 3.4

Mỗi lần gửi hoặc nhận một tin nhắn, client gọi `_kdf_ck(ck)` ([messenger.py](../starter-code/project2/src/messenger.py#L125-L137)):

$$\text{mk}_i = \text{HMAC-SHA256}(ck_i, c_1), \qquad ck_{i+1} = \text{HMAC-SHA256}(ck_i, c_2)$$

trong đó hai hằng số chuỗi tách biệt hoàn toàn:
- $c_1 =$ `"v0-msg-key"` (truyền vào `hmac_to_aes_key` — **L135**)
- $c_2 =$ `"v2-chain-key"` (truyền vào `hmac_to_hmac_key` — **L136**)

#### a) Tại sao bắt buộc $c_1 \neq c_2$ (Domain Separation)?

Nếu dùng cùng một hằng số $c_1 = c_2$:
- $\text{mk}_i$ sẽ **trùng y hệt** $ck_{i+1}$!
- Hậu quả thảm khốc: nếu **một** khóa tin nhắn $\text{mk}_i$ bị lộ (ví dụ qua kênh Chính phủ bị xâm phạm một gói tin đơn lẻ hoặc rò rỉ bộ đệm giải mã), kẻ tấn công **cầm ngay được $ck_{i+1}$** và giải mã **toàn bộ mọi tin nhắn tương lai** $i+1, i+2, \dots$ trên chuỗi đó!
- Nhờ $c_1 \neq c_2$ và tính chất PRF của HMAC-SHA256, đầu ra `mk_i` và `ck_{i+1}` độc lập về mặt tính toán: biết `mk_i` không hề giúp suy ra `ck_{i+1}` hay `ck_i`.

#### b) Tại sao Rule 3.4 bắt buộc tách `hmac_to_aes_key` cho `mk` và `hmac_to_hmac_key` cho `ck'`?

Trong [lib.py](../starter-code/project2/src/lib.py#L151-L186), cả `hmac_to_aes_key` và `hmac_to_hmac_key` hiện đều băm HMAC-SHA256 32 byte, nhưng về mặt **kỷ luật thiết kế mật mã & Rule 3.4 của đề Lab**:
- **`hmac_to_aes_key(ck, "v0-msg-key")`**: khai báo rõ đầu ra là **khóa mã hóa dữ liệu AES-256** (dùng trực tiếp cho `encrypt_with_gcm` / `decrypt_with_gcm`).
- **`hmac_to_hmac_key(ck, "v2-chain-key")`**: khai báo rõ đầu ra là **khóa đầu vào HMAC** (`next_ck`) để tiếp tục nuôi bước xoay kế tiếp của KDF chain.
- Tách hai hàm giúp code tự mô tả đúng *type/purpose* của khóa (*key typing*), tránh lỗi trộn khóa và bảo đảm tương thích hoàn toàn nếu thư viện nền thay đổi độ dài/cơ chế sinh khóa AES tách biệt với khóa HMAC.

---

### 2.3. Bản chất Forward Secrecy & Chống Replay (Liên hệ Câu hỏi 1 & Câu hỏi 2 trong Lab PDF)

Ba điều kiện cùng lúc tạo nên tính bảo mật của bánh cóc đối xứng ở `v2`:

1. **Tính một chiều (*Preimage Resistance / One-wayness*) của HMAC-SHA256**: Từ $ck_{i+1} = \text{HMAC}(ck_i, \text{"v2-chain-key"})$, kẻ tấn công dù có năng lực tính toán lớn vẫn **không thể đảo ngược** để tìm lại $ck_i$, do đó không thể tính được $\text{mk}_i, \text{mk}_{i-1}, \dots, \text{mk}_0$ (các tin quá khứ).
2. **Ghi đè tại chỗ (`in-place overwrite`)**:
   - `send_message` (`L156`): `mk, self.conns[name]["ck_s"] = self._kdf_ck(self.conns[name]["ck_s"])`
   - `receive_message` (`L191`): `mk, self.conns[name]["ck_r"] = self._kdf_ck(self.conns[name]["ck_r"])`
   - Ngay khi bước xoay trả về, giá trị $ck_i$ cũ không còn tham chiếu nào trong `self.conns[name]`.
3. **Biến cục bộ `mk` tự hủy**: `mk` chỉ tồn tại trong khung hàm `send_message` / `receive_message` để chạy AES-GCM (và `_encrypt_key_for_gov` phía gửi), không bao giờ được gắn vào `self` hay `self.conns`.

Liên hệ trực tiếp **Câu hỏi 1 & Câu hỏi 2 trong phần câu hỏi bảo mật của Lab PDF (Mục 2.1 — Symmetric Ratchet & Forward Secrecy)**:

- **Liên hệ Câu hỏi 1 (Khóa dùng một lần & Chống phát lại / Replay)**: Vì mỗi gói tin thứ $i$ trên chuỗi chỉ được mã hóa và xác thực bằng duy nhất `mk_i`, và `ck_r` lập tức tiến sang `ck_{i+1}` sau khi xử lý, gói tin cũ bị phát lại sẽ luôn bị kiểm tra bằng một khóa `mk_j` khác ($j > i$) → `decrypt_with_gcm` ném `ValueError: MAC check failed`. Kẻ tấn công không thể buộc bên nhận giải mã lại bất kỳ gói tin đã tiêu thụ nào.
- **Liên hệ Câu hỏi 2 (Forward Secrecy khi trạng thái bị xâm nhập)**: Khi kẻ tấn công đánh cắp bộ nhớ phiên `self.conns[name]` sau tin thứ $k$ (chỉ chứa `ck_s` và `ck_r` mới nhất, **không** có `rk_0` và **không** có `mk` cũ), tính một chiều của HMAC-SHA256 ngăn không cho hắn quay ngược thời gian để đọc tin $1, 2, \dots, k$. Tuy nhiên, **giới hạn tất yếu của Symmetric Ratchet** là nếu kẻ tấn công có `ck_r` hiện tại thì hắn **vẫn tính xuôi được** các khóa `mk_{k+1}, mk_{k+2}, ...` trong tương lai — đó chính là lỗ hổng `E05` được giải quyết bằng **DH Ratchet ở `v3`**.

> [!WARNING]
> **Chi tiết tinh tế cần lưu ý hướng tới `v5` (Không có Rollback nguyên tử)**:
> Trong `v2`, dòng `L191` ghi đè `self.conns[name]["ck_r"]` **trước** khi dòng `L192-L194` gọi `decrypt_with_gcm(...)`. Điều này làm gói tin hợp lệ đầu tiên và gói tin replay đều tiêu thụ một nấc `ck_r`:
> - Với `test_07` và `E03`, lần replay thứ 2 **bị từ chối đúng** (`ValueError: MAC check failed`), nhưng `ck_r` thực ra đã bị nhích thêm 1 nấc!
> - Nếu Mallory cố tình ném 1 gói tin rác (đủ 5 trường nhưng sai tag/ciphertext) xen giữa tin #1 và tin #2 hợp lệ của Alice, `ck_r` của Bob sẽ bị **lệch pha** khỏi `ck_s` của Alice (*desynchronization DoS*). Cơ chế kiểm tra + rollback nguyên tử khi giải mã thất bại sẽ được hoàn thiện ở **`v5`**.

---

## 3. Giải phẫu từng dòng code của `messenger.py` (`v2`) & So sánh Diff `v1 → v2`

Toàn bộ file [messenger.py](../starter-code/project2/src/messenger.py) ở `tag: v2` (commit `bf10c0b`) dài **195 dòng** (tăng đúng **38 dòng** so với 157 dòng của `v1`).

### 3.1. Bảng ánh xạ số dòng chính xác của `MessengerClient` (`v2`)

| Thành phần | Vị trí dòng (`v2`) | Thay đổi so với `v1` (`67c066a`) |
| :--- | :---: | :--- |
| Header comment mô tả phiên bản | `L1-L12` | Cập nhật tiêu đề & mô tả `v2` (Symmetric Ratchet, giới hạn `E05`/`E06`) |
| `from lib import (...)` | `L13-L24` | **Thêm `hmac_to_hmac_key` (`L19`) và `hkdf` (`L20`)** — dùng đủ 9/9 hàm `lib` |
| `MessengerClient.__init__` | `L28-L39` | Không đổi |
| `generate_certificate` | `L41-L59` | Không đổi |
| `receive_certificate` | `L61-L82` | Không đổi |
| `_encrypt_key_for_gov` | `L84-L100` | Không đổi |
| **`_init_session`** | **`L102-L123`** | **Hàm helper mới**: tính `rk_0`, gọi `hkdf`, phá đối xứng, lưu chỉ `{"ck_s", "ck_r"}` |
| **`_kdf_ck`** | **`L125-L137`** | **Hàm helper mới**: 1 bước xoay `ck → (mk, next_ck)` theo Rule 3.4 |
| **`send_message`** | **`L139-L167`** | Gọi `_init_session(name)` (`L153-L154`), xoay `ck_s` qua `_kdf_ck` (`L156`), giữ nguyên header 5 trường & AAD |
| **`receive_message`** | **`L169-L195`** | **Đưa kiểm tra header (`L183-L186`) lên trước `_init_session` (`L188-L189`)**, xoay `ck_r` qua `_kdf_ck` (`L191`), giữ nguyên AAD |

### 3.2. Diff thực tế `git diff v1..v2 -- starter-code/project2/src/messenger.py`

```diff
--- a/starter-code/project2/src/messenger.py
+++ b/starter-code/project2/src/messenger.py
@@ -2,12 +2,13 @@
 # CS 255
 # 1/12/25
 #
-# messenger.py — v1: Authenticated Header AAD & Government Access (Sec 3.2-3.3)
+# messenger.py — v2: Symmetric Ratchet (Sec 2.1)
 # ______________
-# Extends v0 with authenticated message headers (AES-GCM AAD over str(header))
-# and per-message government key escrow (ephemeral-static ECDH + AES-GCM key
-# wrapping). Still uses a static ECDH-derived key per peer without replay
-# protection, forward secrecy, or break-in recovery.
+# Extends v1 with symmetric-key ratcheting for send and receive chains derived
+# deterministically via HKDF from the initial DH shared secret (root key rk_0
+# is discarded immediately after initialization). Provides replay protection and
+# forward secrecy, but lacks DH ratcheting (break-in recovery / PCS) and
+# out-of-order message delivery (skipped message key storage).
 ###############################################################################
 from lib import (
     gen_random_salt,
@@ -15,6 +16,8 @@ from lib import (
     compute_dh,
     verify_with_ecdsa,
     hmac_to_aes_key,
+    hmac_to_hmac_key,
+    hkdf,
     encrypt_with_gcm,
     decrypt_with_gcm,
     gov_encryption_data_str,
@@ -96,6 +99,43 @@ class MessengerClient:
         c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)
         return gov_ephemeral["public"], c_gov, iv_gov
 
+    def _init_session(self, name: str) -> None:
+        """
+        Initialize directional symmetric-ratchet chains for a peer from the
+        initial DH shared secret, discarding root key rk_0 immediately
+        (Section 2.1).
+
+        Inputs:
+            name: str (peer username)
+
+        Returns:
+            None
+        """
+        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
+        chain_a, chain_b = hkdf(rk_0, rk_0, "v2-symmetric-chains")
+        if (self.identity_key["public"] < self.certs[name]) or (
+            self.identity_key["public"] == self.certs[name]
+            and (self.username or "") < name
+        ):
+            ck_s, ck_r = chain_a, chain_b
+        else:
+            ck_s, ck_r = chain_b, chain_a
+        self.conns[name] = {"ck_s": ck_s, "ck_r": ck_r}
+
+    def _kdf_ck(self, ck: bytes) -> tuple[bytes, bytes]:
+        """
+        Advance a symmetric ratchet chain key by one step (Section 2.1).
+
+        Inputs:
+            ck: bytes (current chain key)
+
+        Returns:
+            (mk, next_ck): tuple(bytes, bytes)
+        """
+        mk = hmac_to_aes_key(ck, "v0-msg-key")
+        next_ck = hmac_to_hmac_key(ck, "v2-chain-key")
+        return mk, next_ck
+
     def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
         """
         Generate the message to be sent to another user.
@@ -111,10 +151,9 @@ class MessengerClient:
             raise ValueError("Missing identity or peer certificate!")
 
         if name not in self.conns:
-            rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
-            self.conns[name] = {"rk": rk_0}
+            self._init_session(name)
 
-        mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
+        mk, self.conns[name]["ck_s"] = self._kdf_ck(self.conns[name]["ck_s"])
         receiver_iv = gen_random_salt()
         v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)
         header = {
@@ -141,16 +180,15 @@ class MessengerClient:
         if self.identity_key is None or name not in self.certs:
             raise ValueError("Missing identity or peer certificate!")
 
-        if name not in self.conns:
-            rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
-            self.conns[name] = {"rk": rk_0}
-
         header, ciphertext = message
         required_fields = {"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
         if not isinstance(header, dict) or not required_fields.issubset(header.keys()):
             raise ValueError("Malformed message header!")
 
-        mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
+        if name not in self.conns:
+            self._init_session(name)
+
+        mk, self.conns[name]["ck_r"] = self._kdf_ck(self.conns[name]["ck_r"])
         plaintext = decrypt_with_gcm(
             mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
         )
```

### 3.3. Phân tích 4 điểm thay đổi trọng yếu

1. **`_init_session` (`L102-L123`)**:
   - Biến `rk_0` (`L114`), `chain_a`, `chain_b` (`L115`) đều là **biến cục bộ** — khi hàm return, chỉ còn hai khóa 32 byte `"ck_s"` và `"ck_r"` trong `self.conns[name]` (`L123`).
   - Dòng `L116-L122` dùng phép so sánh đối xứng để bảo đảm Alice và Bob luôn gán chéo vai trò gửi/nhận dù bên nào gọi `send_message` hay `receive_message` trước.
2. **`_kdf_ck` (`L125-L137`)**:
   - Nhận `ck` hiện tại (32B), sinh độc lập `mk` (`L135`, dùng `hmac_to_aes_key`) và `next_ck` (`L136`, dùng `hmac_to_hmac_key`), tuyệt đối **không** sửa đổi cấu trúc dữ liệu toàn cục bên trong helper để hàm thuần khiết và dễ kiểm toán.
3. **`send_message` (`L139-L167`)**:
   - Dòng `L156` rút `mk` đồng thời ghi đè ngay `self.conns[name]["ck_s"]`.
   - Sau đó vẫn tạo `receiver_iv` (`L157`), gọi `_encrypt_key_for_gov(mk)` (`L158`) để bọc **đúng `mk` của nấc hiện tại** cho Chính phủ, hoàn thiện đủ 5 trường `header` (`L159-L165`) rồi mã hóa với `authenticated_data=str(header)` (`L166`).
4. **`receive_message` (`L169-L195`)**:
   - **Thay đổi thứ tự quan trọng**: ở `v1`, `if name not in self.conns:` nằm *trước* kiểm tra `header`; ở **`v2`**, nhóm chủ động chuyển `required_fields.issubset(header.keys())` (`L183-L186`) lên **trước** `_init_session(name)` (`L188-L189`) và `_kdf_ck` (`L191`). Nhờ vậy, một gói tin sai định dạng/thiếu trường sẽ bị từ chối ngay mà **không** cấp phát trạng thái phiên rác hay làm xoay trượt `ck_r`.

### 3.4. Bảng Ablation: *"Nếu bỏ hoặc viết sai dòng này thì vỡ tính chất bảo mật nào?"*

| Dòng code trong `messenger.py` (`v2`) | Lỗi giả định nếu bỏ / viết sai | Tính chất bảo mật bị vỡ & Test/Thực nghiệm hỏng ngay |
| :--- | :--- | :--- |
| `L115`: `chain_a, chain_b = hkdf(rk_0, rk_0, "v2-symmetric-chains")` | Chỉ dùng **1 chuỗi chung** (`ck_s = ck_r = rk_0`) thay vì 2 chuỗi độc lập | Vỡ cô lập hai chiều: khi Alice và Bob nhắn xen kẽ hoặc đan chéo (`test_04`, `test_10`, `test_18`), hai phía dùng trùng `mk` hoặc lệch nấc → `MAC check failed` hàng loạt. |
| `L116-L122`: Phá đối xứng `my_pub < peer_pub` | Cả hai phía đều gán `ck_s, ck_r = chain_a, chain_b` | Mọi tin gửi đi đều không khớp chuỗi nhận của bên kia → **toàn bộ test nhận tin** (`test_03..04`, `test_07..10`, `test_12..18`, `E01..E06`) sập với `MAC check failed`. |
| `L123`: `self.conns[name] = {"ck_s": ck_s, "ck_r": ck_r}` | Lưu thêm `"rk": rk_0` vào `self.conns[name]` | **Vỡ hoàn toàn Forward Secrecy**: kẻ trộm `bob.conns["alice"]` tái tạo được `(chain_a, chain_b)` và giải mã mọi tin quá khứ → `E04` `[FAIL]` cả trên `e01` lẫn `e02`. |
| `L135-L136`: Hai nhãn khác nhau `"v0-msg-key"` vs `"v2-chain-key"` | Dùng chung 1 nhãn (ví dụ cả hai cùng `"v2-key"`) | **Vỡ Domain Separation**: `mk_i == ck_{i+1}`. Lộ một khóa tin nhắn `mk_i` bất kỳ (ví dụ qua kênh escrow bị xâm phạm) đồng nghĩa lộ `ck_{i+1}` và mọi tin nhắn tương lai trên chuỗi đó! |
| `L135` & `L136`: `hmac_to_aes_key` vs `hmac_to_hmac_key` | Dùng sai hàm dẫn xuất (gọi `hmac_to_aes_key` cho `next_ck`) | **Vi phạm Rule 3.4** về tách biệt mục đích khóa mật mã (`AES key` vs `HMAC chain key`). |
| `L156` & `L191`: Ghi đè `self.conns[name]["ck_s"]` / `["ck_r"]` | Quên gán lại `ck_s` hoặc `ck_r` (`mk, _ = self._kdf_ck(...)`) | Quay ngược về hành vi khóa tĩnh của `v1`: **`test_07` (Replay) FAIL**, **`E03` FAIL**, **`E04` FAIL**. |
| `L183-L186`: Kiểm tra `header` **trước** `L188-L191` | Đặt lại `_init_session` / `_kdf_ck` trước kiểm tra `header` | Gói tin lỗi cấu trúc có thể khởi tạo `self.conns[name]` giả hoặc làm tiêu hao sai một bước `ck_r` (mất đồng bộ phiên). |
| `L158-L166` & `L192-L194`: Escrow + `authenticated_data=str(header)` | Quên truyền `mk` mới vào `_encrypt_key_for_gov` hoặc bỏ AAD | Nếu truyền nhầm `ck` thay vì `mk` cho Chính phủ → lộ `ck` (vỡ Forward Secrecy tương lai) và `gov_decrypt` FAIL (`test_05`, `test_16`, `E01`); bỏ AAD → `E02` FAIL. |

---

## 4. Tiến hóa trạng thái bộ nhớ `self.conns` qua từng tin nhắn ($O(1)$ memory)

Giả sử `pk_A < pk_B`, nên khi khởi tạo: `chain_a = A_0`, `chain_b = B_0`. Khi gọi `_kdf_ck(A_i)` sẽ sinh `(mk_Ai, A_{i+1})`; tương tự `_kdf_ck(B_j)` sinh `(mk_Bj, B_{j+1})`.

| Bước | Sự kiện | `alice.conns["bob"]` | `bob.conns["alice"]` | Khóa `mk` được tạo & hủy | Kết quả |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 0 | Vừa nhận chứng chỉ của nhau | *(chưa tồn tại)* | *(chưa tồn tại)* | — | Khởi tạo lười (*lazy init*) |
| 1 | Alice gọi `send_message("bob", "Msg 1")` | `{"ck_s": A_1, "ck_r": B_0}` | *(chưa tồn tại)* | `mk_A0` (tạo, mã hóa, bọc gov, **hủy**) | Tạo `(h1, ct1)`; **`rk_0` đã bị hủy** |
| 2 | Bob gọi `receive_message("alice", (h1, ct1))` | `{"ck_s": A_1, "ck_r": B_0}` | `{"ck_s": B_0, "ck_r": A_1}` | `mk_A0` (tạo, giải mã, **hủy**) | Trả về `"Msg 1"`; **`rk_0` đã bị hủy** |
| 3 | Mallory **replay** `(h1, ct1)` tới Bob | `{"ck_s": A_1, "ck_r": B_0}` | `{"ck_s": B_0, "ck_r": A_2}` | `mk_A1` (sai khóa!) | **`ValueError: MAC check failed`** |
| 4 | *(Trường hợp không bị replay)* Alice gửi `"Msg 2"` | `{"ck_s": A_2, "ck_r": B_0}` | `{"ck_s": B_0, "ck_r": A_1}` | `mk_A1` (tạo & **hủy**) | Tạo `(h2, ct2)` |
| 5 | Bob gửi `"Reply 1"` cho Alice | `{"ck_s": A_2, "ck_r": B_0}` | `{"ck_s": B_1, "ck_r": A_1}` | `mk_B0` (tạo & **hủy**) | Tạo `(hb1, ctb1)` (chuỗi `B` độc lập!) |
| 6 | Alice nhận `(hb1, ctb1)` từ Bob | `{"ck_s": A_2, "ck_r": B_1}` | `{"ck_s": B_1, "ck_r": A_1}` | `mk_B0` (tạo & **hủy**) | Trả về `"Reply 1"` |

> [!TIP]
> **Độ phức tạp bộ nhớ $O(1)$**: Sau 1 tin nhắn hay sau **1.000.000 tin nhắn**, mỗi bản ghi `self.conns[peer]` ở `v2` chỉ chứa **đúng 2 chuỗi bytes 32B** (`ck_s` và `ck_r`, tổng cộng **64 byte vật liệu khóa**) — không hề có `rk_0`, không có lịch sử `mk`, không có danh sách gói tin đã nhận (*no replay cache* tăng theo thời gian $O(n)$).

**Cấu trúc gói tin `(header, ciphertext)` trên đường truyền**: hoàn toàn giống `v1` — vẫn đúng 5 trường `{"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}` (chưa thêm chỉ số `n` hay `pn` của `v4`), toàn bộ được bảo vệ toàn vẹn bằng `authenticated_data=str(header)`.

---

## 5. Kết quả Kiểm thử & Thực nghiệm thực tế (`v0` vs `v1` vs `v2`)

Toàn bộ số liệu dưới đây trích nguyên văn từ [v0_output.txt](../experiments/logs/v0_output.txt), [v1_output.txt](../experiments/logs/v1_output.txt) và [v2_output.txt](../experiments/logs/v2_output.txt).

### 5.1. Bộ 18 bài test chính thức (`python G:\EncryptedChat\experiments\run_tests.py`)

| Chỉ số | `v0` (`72e33db`) | `v1` (`67c066a`) | `v2` (`bf10c0b`) |
| :--- | :---: | :---: | :---: |
| **Tổng số test PASS** | `15 / 18` | `17 / 18` | **`18 / 18` (OK)** |
| **Failures / Errors** | `Failures: 1, Errors: 2` | `Failures: 1, Errors: 0` | **`0 / 0`** |
| **Thời gian chạy** | `0.294s` | `0.502s` | `0.448s` |
| **`test_05` & `test_16` (Gov Decrypt)** | ERROR | PASS | **PASS** |
| **`test_07_message_replay_attack_detected`** | **FAIL** | **FAIL** | **PASS** |
| `test_17` & `test_18` (EXTRA CREDIT) | PASS\* | PASS\* | PASS\* |

> [!NOTE]
> **\*Giải thích quan trọng: Vì sao `test_17` và `test_18` trong [test_messenger.py](../starter-code/project2/tests/test_messenger.py#L412-L464) đều PASS trên `v2` dù `v2` chưa hỗ trợ Out-of-Order?**
> - **`test_17_handles_shuffled_messages_in_single_stream` (`L412-L435`)**: Alice gửi `message1`, `message2`, `message3`, sau đó Bob gọi `receive_message` theo thứ tự **`ciphertext1`, `ciphertext2`, `ciphertext3`** — thực tế là **đúng thứ tự gửi** trên chuỗi `Alice → Bob`!
> - **`test_18_handles_where_shuffling_occurs_around_DH_ratchet_steps` (`L438-L464`)**:
>   - Alice gửi `message1`, `message2`. Bob nhận `message1` (`ck_r`: `A_0 → A_1`).
>   - Bob gửi `"DH ratchet"` (`ck_s`: `B_0 → B_1`). Alice nhận `"DH ratchet"` (`ck_r`: `B_0 → B_1`).
>   - Alice gửi `message3` (`ck_s`: `A_2 → A_3`).
>   - Bob nhận `message2` (`A_1 → A_2`), rồi nhận `message3` (`A_2 → A_3`).
>   - Trên **chuỗi `Alice → Bob`**, thứ tự nhận của Bob vẫn là **`1 → 2 → 3` (tuyệt đối tuần tự!)**; trên **chuỗi `Bob → Alice`**, thứ tự nhận là **`1`**. Nhờ `v2` tách riêng 2 chuỗi `ck_s`/`ck_r`, cả hai bài test mẫu đều pass mà **chưa hề bị kiểm tra đảo thứ tự thực sự** (như `E06`: nhận `pkt2` trước `pkt1`).

### 5.2. Bộ 4 thực nghiệm cũ (`python G:\EncryptedChat\experiments\e01_v0_limits.py`)

| Mã | Kịch bản kiểm chứng | `v0` | `v1` | `v2` (`bf10c0b`) | Output thực tế trên `v2` ([v2_output.txt](../experiments/logs/v2_output.txt)) |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **E01** | Government Escrow (Mục 3.3) | `[FAIL]` | `[PASS]` | **`[PASS]`** | `government decrypted 'Hello'` |
| **E02** | Header Tampering AAD (Mục 3.2) | `[FAIL]` | `[PASS]` | **`[PASS]`** | `rejected tampered header (ValueError: MAC check failed)` |
| **E03** | Replay Attack (Mục 2.1) | `[FAIL]` | `[FAIL]` | **`[PASS]`** | `rejected replayed packet (ValueError: MAC check failed)` |
| **E04** | Forward Secrecy (Mục 2.1) | `[FAIL]` | `[FAIL]` | **`[PASS]`** | `past message #3 could not be decrypted from stolen state` |
| **Tổng** | **Điểm thực nghiệm** | **`0 / 4`** | **`2 / 4`** | **`4 / 4`** | Giải quyết trọn vẹn cả 4 giới hạn của `v0`! |

### 5.3. Bộ 3 thực nghiệm chuyên sâu mới (`python G:\EncryptedChat\experiments\e02_v2_limits.py`)

| Mã | Kịch bản kiểm chứng | Kết quả trên `v2` | Output thực tế verbatim từ [v2_output.txt](../experiments/logs/v2_output.txt) |
| :--- | :--- | :---: | :--- |
| **`E04_Rigorous_Forward_Secrecy`** (Mục 2.1) | Lấy toàn bộ `bytes` trong `bob.conns["alice"]`, vét cạn với tất cả hằng số chuỗi trong module `messenger` + nhãn phụ qua bước 0..5 để cố mở tin #1, #2, #3 (`'Locker code: 4071'`) | **`[PASS]`** | `no past message decrypted from 2 state bytes x 45 labels across steps 0..5` |
| **`E05_Break_In_Recovery`** (Mục 2.2) | Sao chép `stolen_bob = copy.deepcopy(bob)` sau 2 tin; Bob thật gửi 1 tin `"Unintercepted reply"` cho Alice rồi Alice gửi `"Post-compromise secret"` cho Bob | **`[FAIL]`** | `stolen_bob recovered post-compromise secret 'Post-compromise secret'` |
| **`E06_Out_Of_Order_Delivery`** (Mục 4.1 Bonus) | Alice gửi `pkt1 ("First")` và `pkt2 ("Second")`; Bob nhận **`pkt2` trước, `pkt1` sau** | **`[FAIL]`** | `out-of-order receive raised ValueError: MAC check failed` |
| **Tổng** | **Điểm thực nghiệm `e02`** | **`1 / 3`** | Phơi bày chính xác 2 giới hạn dẫn tới `v3` & `v4`! |

---

## 6. Hai giới hạn còn lại của `v2` & Cầu nối trực tiếp sang `v3` (DH Ratchet) và `v4` (`mkskipped`)

### 6.1. Giới hạn 1 — Không có Break-In Recovery / Post-Compromise Security (`E05` FAIL → `v3` DH Ratchet)

Trong `E05` của [e02_v2_limits.py](../experiments/e02_v2_limits.py):
1. Sau lượt trao đổi đầu tiên, `stolen_bob` chụp lại đúng trạng thái `bob` (chứa `ck_r = A_1`).
2. Bob thật gửi tiếp `"Unintercepted reply"` cho Alice — tin này hoàn toàn **không** bị kẻ tấn công chặn.
3. Trong `v2`, `header["dh"]` của Bob vẫn là **`self.identity_key["public"]` tĩnh**! Alice **không** nhận được entropy Diffie-Hellman mới nào, nên `alice.conns["bob"]["ck_s"]` vẫn xoay tất định trên chuỗi cũ `A_1 → A_2`.
4. Khi Alice gửi `"Post-compromise secret"`, `stolen_bob` chỉ cần xoay `ck_r` của chính mình (`A_1 → A_2`) là **mở đọc ngon lành bí mật tương lai**!

**Cách giải quyết ở `v3` (DH Ratchet — Mục 2.2)**:
- Mỗi khi đổi lượt gửi/nhận (phát hiện `header["dh"]` mới từ đối phương), cả hai sinh **cặp khóa P-384 tạm thời mới (`DHs`)**, thực hiện phép `compute_dh` mới để bơm entropy bất đối xứng tươi vào **Root Key `rk`**, rồi dùng `hkdf(rk, dh_out, ...)` sinh lại chuỗi `ck_s` / `ck_r` mới.
- Sau đúng một vòng gửi–nhận không bị can thiệp (*ping-pong*), `stolen_bob` bị **cắt đứt hoàn toàn** khỏi phiên trò chuyện → `E05` chuyển sang **`[PASS]`**!

### 6.2. Giới hạn 2 — Không hỗ trợ giao nhận sai thứ tự (`E06` FAIL → `v4` `mkskipped`)

Trong `E06` của [e02_v2_limits.py](../experiments/e02_v2_limits.py):
1. Alice gửi `pkt1` (dùng `mk_A0` từ `A_0`) và `pkt2` (dùng `mk_A1` từ `A_1`).
2. Vì trễ mạng, Bob nhận **`pkt2` trước `pkt1`**.
3. `header` của `v2` **không có chỉ số thứ tự `n`**, nên Bob không biết `pkt2` là tin thứ 2. Bob xoay `ck_r` một nấc, sinh **`mk_A0`** rồi đem giải mã `pkt2` (được mã hóa bằng `mk_A1`) → **`ValueError: MAC check failed`** ngay tức khắc!
4. Tệ hơn nữa, ở `v2` dòng `L191` đã ghi đè `ck_r` sang `A_1` trước khi giải mã thất bại, nên khi `pkt1` đến sau đó, Bob lại lấy `mk_A1` để mở `pkt1` (mã hóa bằng `mk_A0`) → **cả hai tin nhắn đều mất!**

**Cách giải quyết ở `v4` (Bonus Mục 4.1 — `n`, `pn`, `mkskipped`)**:
- Đưa thêm `n` (chỉ số tin trong chuỗi gửi hiện tại) và `pn` (độ dài chuỗi gửi trước đó) vào `header`.
- Khi thấy `header["n"] > Nr`, Bob tạm xoay `ck_r` qua các nấc bị bỏ lỡ, **cất các khóa `(dh_pub, msg_idx) → mk_skipped` vào từ điển `mkskipped`** để mở khi gói tin đến muộn (và xóa ngay khỏi `mkskipped` sau khi dùng 1 lần để giữ Forward Secrecy!).
- Sau đó **`v5`** sẽ bổ sung **rollback nguyên tử** (nếu giải mã thất bại thì giữ nguyên trạng thái `ck_r`/`n`/`mkskipped`), giới hạn **`MAX_SKIP`** chống tấn công DoS ép xoay khóa vô hạn, và kiểm tra kiểu chặt chẽ cho từng trường trong `header`.

### 6.3. Lộ trình nâng cấp `v0 → v5`

| Phiên bản | Cơ chế bổ sung | Test chính thức | Thực nghiệm | Trạng thái |
| :--- | :--- | :---: | :---: | :--- |
| **`v0`** (`72e33db`) | 4 hàm gốc (Mục 3.1), CA ECDSA, ECDH tĩnh `rk_0` | 15/18 | `E01..E04`: 0/4 | Hoàn thành |
| **`v1`** (`67c066a`) | Header AAD (`str(header)`, Mục 3.2) + Gov Escrow (`_encrypt_key_for_gov`, Mục 3.3) | 17/18 | `E01..E04`: 2/4 | Hoàn thành |
| **`v2` (hiện tại)** (`bf10c0b`) | **Symmetric Ratchet** (`ck_s`, `ck_r`; `_init_session`, `_kdf_ck`; xóa `rk_0`) | **18/18** | **`e01`: 4/4; `e02`: 1/3** (`E04` PASS, `E05`/`E06` FAIL) | **Hoàn thành** |
| **`v3`** (tiếp theo) | **DH Ratchet** (xoay cặp khóa P-384 mới mỗi lượt qua `header["dh"]`) | 18/18 | Đạt `E05` Break-In Recovery | Kế tiếp |
| **`v4`** | `n`, `pn` và `mkskipped` (Bonus Mục 4.1) | 18/18 | Đạt `E06` True Out-of-Order | Chưa làm |
| **`v5`** | Rollback nguyên tử + `MAX_SKIP` + kiểm tra kiểu & khóa phản xạ | 18/18 | Chống DoS & gói tin độc | Chưa làm |

---

## 7. Bộ 7 câu hỏi tự kiểm tra cho buổi Vấn đáp (Oral Defense — 50% điểm)

1. **Hỏi:** *Tại sao `v2` lại tách hai chuỗi `ck_s`, `ck_r` và dùng điều kiện `self.identity_key["public"] < self.certs[name]` (kèm tie-break `(self.username or "") < name`) để gán vai trò? Chuyện gì xảy ra nếu Alice và Bob đều gán `ck_s = chain_a`?*
   - **Đáp:** Tách 2 chuỗi giúp hướng `Alice → Bob` và `Bob → Alice` tiến hoàn toàn độc lập, tránh đụng độ khóa khi hai bên nhắn đồng thời hoặc đan xen (`test_18`). Phép so sánh tất định trên khóa công khai DER đảm bảo `Alice.ck_s == Bob.ck_r` và `Bob.ck_s == Alice.ck_r` bất kể ai nhắn trước (`test_14`). Nếu cả hai cùng gán `ck_s = chain_a` thì bên gửi dùng `chain_a` còn bên nhận lại xoay `chain_b`, khiến **mọi tin nhắn đều thất bại với `MAC check failed`**.

2. **Hỏi:** *Tại sao trong `_init_session` (`L114-L123`), khóa gốc `rk_0` bắt buộc phải bị hủy ngay mà không lưu vào `self.conns[name]`?*
   - **Đáp:** Vì `rk_0` là đầu vào tạo ra `chain_a` và `chain_b` ban đầu. Nếu còn lưu `rk_0` trong `self.conns[name]`, kẻ tấn công đánh cắp state phiên sau tin #3 chỉ cần chạy lại `hkdf(rk_0, rk_0, "v2-symmetric-chains")` rồi xoay `_kdf_ck` từ bước 0 là khôi phục được toàn bộ khóa `mk_0, mk_1, mk_2` của quá khứ — **phá hủy hoàn toàn Forward Secrecy** (`E04` lập tức FAIL).

3. **Hỏi:** *Trong `_kdf_ck` (`L135-L136`), tại sao phải dùng hai chuỗi nhãn khác nhau (`"v0-msg-key"` vs `"v2-chain-key"`) và hai hàm khác nhau (`hmac_to_aes_key` vs `hmac_to_hmac_key`)?*
   - **Đáp:** Dùng hai nhãn khác nhau nhằm **tách miền khóa (Domain Separation)** để `mk` và `next_ck` độc lập về mặt mật mã — nếu dùng chung nhãn thì `mk_i == ck_{i+1}`, lộ một `mk` bất kỳ sẽ lộ luôn toàn bộ phần còn lại của chuỗi! Tách `hmac_to_aes_key` (sinh khóa mã hóa AES-256) và `hmac_to_hmac_key` (sinh khóa nuôi bước HMAC kế tiếp) nhằm tuân thủ đúng **Rule 3.4** của đề bài và giữ ranh giới kiểu khóa rõ ràng.

4. **Hỏi:** *Giải thích ngắn gọn vì sao `v2` đạt Forward Secrecy (trên `self.conns[name]`) nhưng lại KHÔNG đạt Break-In Recovery / Post-Compromise Security? Thực nghiệm nào chứng minh điều đó?*
   - **Đáp:** Forward Secrecy dựa trên **tính một chiều của HMAC-SHA256** kết hợp ghi đè `ck` tại chỗ: từ `ck_k` không thể suy ngược về `ck_{k-1}` hay `mk` cũ (`E04` PASS trên cả `e01` và `e02`). Ngược lại, **xoay xuôi là tất định**: nếu kẻ tấn công chụp được `ck_r` hiện tại, hắn chỉ cần gọi `_kdf_ck` xuôi về sau giống hệt Bob để mở mọi tin tương lai, vì `header["dh"]` chưa xoay để bơm entropy DH mới. **`E05_Break_In_Recovery`** trong [e02_v2_limits.py](../experiments/e02_v2_limits.py) chứng minh điều này khi `stolen_bob` vẫn giải mã được `'Post-compromise secret'`.

5. **Hỏi:** *Tại sao `test_17` và `test_18` (EXTRA CREDIT: shuffled messages) trong `test_messenger.py` đều PASS ở `v2`, dù `v2` chưa có `mkskipped`?*
   - **Đáp:** Vì trong cả hai test mẫu đó, **thứ tự nhận trên từng chuỗi đơn lẻ vẫn giữ nguyên tuần tự**. Ở `test_17`, Bob nhận đúng thứ tự `1 → 2 → 3`. Ở `test_18`, dù Bob gửi xen một tin trả lời (trên chuỗi `Bob → Alice` độc lập) giữa lúc nhận tin #1 và #2 của Alice, thứ tự nhận trên chuỗi `Alice → Bob` vẫn là `1 → 2 → 3`. Ngược lại, **`E06_Out_Of_Order_Delivery`** đảo thật (`pkt2` trước `pkt1`) và `v2` lập tức FAIL với `ValueError: MAC check failed`.

6. **Hỏi:** *Tại sao trong `receive_message` của `v2`, khối kiểm tra `required_fields.issubset(header.keys())` (`L183-L186`) lại được dời lên TRƯỚC `_init_session` (`L188-L189`) và `_kdf_ck` (`L191`)? Và vẫn còn rủi ro gì với thứ tự dòng `L191` và `L192-L194`?*
   - **Đáp:** Đặt kiểm tra schema trước để từ chối sớm gói tin thiếu trường mà không cấp phát `self.conns[name]` giả hay làm lệch `ck_r`. Rủi ro còn lại là nếu gói tin **đủ 5 trường nhưng sai tag/ciphertext hoặc bị replay**, dòng `L191` đã ghi đè `ck_r` *trước* khi `decrypt_with_gcm` (`L192-L194`) ném `MAC check failed` — dễ dẫn tới mất đồng bộ phiên (*desync DoS*) nếu kẻ tấn công bơm gói rác. Rủi ro này sẽ được khắc phục bằng **rollback nguyên tử** ở `v5`.

7. **Hỏi:** *Trong `v2`, nếu Mallory đánh cắp **chỉ `bob.conns["alice"]`**, hắn đọc được tin quá khứ hay tin tương lai? Nếu đánh cắp **toàn bộ máy `bob`** (gồm cả `bob.identity_key["private"]`), tình huống khác gì?*
   - **Đáp:** Nếu chỉ đánh cắp `bob.conns["alice"]` (gồm `ck_s`, `ck_r`), Mallory **không** đọc được tin quá khứ (`E04` PASS), nhưng **đọc được toàn bộ tin tương lai** (`E05` FAIL) do chưa có DH Ratchet. Nếu đánh cắp toàn bộ máy `bob` gồm cả `identity_key["private"]` dài hạn, vì `v2` vẫn dẫn xuất `rk_0 = compute_dh(sk_B, pk_A)` từ khóa dài hạn chưa xoay, Mallory thậm chí tính lại được `rk_0` và **đọc ngược cả quá khứ lẫn tương lai** — đó là lý do `v3` (DH Ratchet với khóa tạm thời xóa ngay sau mỗi lượt xoay) là mảnh ghép bắt buộc tiếp theo.

---

## Phụ lục: Các file tham chiếu chính của `v2`

- Mã nguồn `v2`: [starter-code/project2/src/messenger.py](../starter-code/project2/src/messenger.py) (195 dòng, `tag: v2` — commit `bf10c0b`)
- Tài liệu phiên bản trước: [docs/v0_explanation.md](v0_explanation.md) (`tag: v0` — commit `72e33db`) và [docs/v1_explaination.md](v1_explaination.md) (`tag: v1` — commit `67c066a`)
- Thư viện mật mã (không sửa): [starter-code/project2/src/lib.py](../starter-code/project2/src/lib.py) (`hkdf` tại `L188-L223`, `hmac_to_hmac_key` / `hmac_to_aes_key` tại `L151-L186`)
- Bộ test chính thức (không sửa): [starter-code/project2/tests/test_messenger.py](../starter-code/project2/tests/test_messenger.py)
- Runner tương thích Windows: [experiments/run_tests.py](../experiments/run_tests.py)
- Thực nghiệm `E01–E04`: [experiments/e01_v0_limits.py](../experiments/e01_v0_limits.py)
- Thực nghiệm `E04–E06`: [experiments/e02_v2_limits.py](../experiments/e02_v2_limits.py)
- Log thực tế đã lưu: [experiments/logs/v0_output.txt](../experiments/logs/v0_output.txt), [experiments/logs/v1_output.txt](../experiments/logs/v1_output.txt), [experiments/logs/v2_output.txt](../experiments/logs/v2_output.txt)
