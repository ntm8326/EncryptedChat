'# Giải thích Toàn diện Phiên bản `v1` (`tag: v1` — Commit `67c066a`)

Tài liệu này giải thích **mọi thay đổi và cơ chế mới trong phiên bản `v1`** (xây dựng trực tiếp trên nền [v0_explanation.md](v0_explanation.md), `tag: v0` — commit `72e33db`): từ mục tiêu giải quyết **Mục 3.2 (Header AAD)** và **Mục 3.3 (Government Access)**, nền tảng toán học của *Government Key Escrow* và *AES-GCM GHASH AAD*, giải phẫu từng dòng code mới & diff thực tế trong [messenger.py](../starter-code/project2/src/messenger.py), đối chiếu kết quả kiểm thử/thực nghiệm từ [v1_output.txt](../experiments/logs/v1_output.txt), phân tích hạn chế còn lại dẫn tới `v2`, cho đến bộ 7 câu hỏi luyện **Vấn đáp (50% điểm)**.

---

## 1. Mục tiêu & Ý tưởng nâng cấp `v0 → v1`

### 1.1. Hai lỗ hổng của `v0` được giải quyết dứt điểm trong `v1`

Ở `v0`, client chỉ cài đặt 4 phương thức tối giản theo Mục 3.1 (15/18 test pass, 0/4 thực nghiệm `e01_v0_limits.py` pass). Phiên bản `v1` giữ nguyên phần thiết lập khóa gốc tĩnh `rk_0` của `v0` (cố ý **chưa** thêm ratcheting để tách biệt rạch ròi từng bước tiến hóa trong báo cáo và vấn đáp) và tập trung giải quyết đúng **hai yêu cầu tiếp theo của đề bài**:

1. **Mục 3.2 — Message Header Authentication (AES-GCM AAD)**:
   - Ở `v0`, `authenticated_data` bị bỏ trống (`""`), nên kẻ tấn công đứng giữa có thể chèn hoặc sửa các trường trong `header` (trừ `receiver_iv`) mà bên nhận **không hề phát hiện** (`E02` FAIL).
   - Ở `v1`, toàn bộ chuỗi `str(header)` sau khi hoàn thiện đủ 5 trường được đưa vào `authenticated_data` của AES-GCM để khóa chặt tính toàn vẹn của mọi siêu dữ liệu đi kèm bản mã.
2. **Mục 3.3 — Government Access / Key Escrow (`v_gov`, `c_gov`, `iv_gov`)**:
   - Ở `v0`, `header` chỉ có `receiver_iv`, khiến hàm `gov_decrypt` trong [test_messenger.py](../starter-code/project2/tests/test_messenger.py#L29-L38) báo lỗi thiếu trường (`test_05`, `test_16`, `E01` đều FAIL/ERROR).
   - Ở `v1`, thêm hàm phụ nội bộ `_encrypt_key_for_gov(self, mk)` bọc khóa tin nhắn `mk` bằng cơ chế **ElGamal tạm thời (Ephemeral-Static ECDH) + AES-GCM Key Wrapping** và đính kèm `(v_gov, c_gov, iv_gov)` cùng trường `"dh"` vào `header`.

> [!NOTE]
> **Nguyên tắc cô lập thay đổi (`v0 → v1`)**: `v1` vẫn giữ nguyên `rk_0 = compute_dh(self.identity_key["private"], self.certs[name])` và `mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")`. Nhờ vậy, khi chạy lại bộ test và `e01_v0_limits.py`, ta chứng minh được một cách minh bạch rằng: chỉ riêng **Header AAD + Government Escrow** đã kéo điểm từ **15/18 → 17/18** test và **0/4 → 2/4** thực nghiệm (`E01`, `E02`), trong khi `test_07`, `E03`, `E04` vẫn FAIL do chưa có Symmetric Ratchet (`v2`).

### 1.2. Luồng trao đổi tin nhắn & giải mã song song (Bob vs Chính phủ) ở `v1`

```mermaid
sequenceDiagram
    participant Alice as "Alice (Nguoi gui)"
    participant Net as "Kenh mang (co Mallory)"
    participant Bob as "Bob (Nguoi nhan)"
    participant Gov as "Chinh phu (giu d_G)"

    Note over Alice: "1. Chuan bi khoa & IV cho tin nhan"
    Alice->>Alice: "mk = hmac_to_aes_key(rk_0, 'v0-msg-key')"
    Alice->>Alice: "receiver_iv = gen_random_salt(16)"

    Note over Alice: "2. Boc khoa mk cho Chinh phu (_encrypt_key_for_gov)"
    Alice->>Alice: "gov_eph = (r, v_gov = g^r) [generate_eg() moi]"
    Alice->>Alice: "gov_shared = compute_dh(r, pk_G = g^d_G)"
    Alice->>Alice: "gov_aes_key = hmac_to_aes_key(gov_shared, 'AES-GENERATION')"
    Alice->>Alice: "iv_gov = gen_random_salt(16)"
    Alice->>Alice: "c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov) [AAD='']"
    Alice->>Alice: "Huy r (bien cuc bo thoat khoi ham)"

    Note over Alice: "3. Hoan thien du 5 truong header TRUOC KHI ma hoa"
    Alice->>Alice: "header = {dh, receiver_iv, v_gov, c_gov, iv_gov}"
    Alice->>Alice: "ct = encrypt_with_gcm(mk, plaintext, receiver_iv, AAD=str(header))"

    Alice->>Net: "gui (header, ct)"
    Net-->>Bob: "chuyen (header, ct)"
    Net-->>Gov: "sao chep (header, ct)"

    Note over Bob: "Nhanh Bob - Giai ma binh thuong"
    Bob->>Bob: "Kiem tra du 5 truong trong header"
    Bob->>Bob: "mk = hmac_to_aes_key(rk_0, 'v0-msg-key')"
    Bob->>Bob: "plaintext = decrypt_with_gcm(mk, ct, receiver_iv, AAD=str(header))"

    Note over Gov: "Nhanh Chinh phu - gov_decrypt()"
    Gov->>Gov: "gov_shared = compute_dh(d_G, header['v_gov'])"
    Gov->>Gov: "gov_aes_key = hmac_to_aes_key(gov_shared, 'AES-GENERATION')"
    Gov->>Gov: "mk = decrypt_with_gcm(gov_aes_key, c_gov, iv_gov, decode_bytes=False)"
    Gov->>Gov: "plaintext = decrypt_with_gcm(mk, ct, receiver_iv, AAD=str(header))"
```

### 1.3. Sơ đồ kiến trúc hai lớp mã hóa trong `send_message` của `v1`

```mermaid
flowchart LR
    subgraph Input["Dau vao"]
        PT["plaintext (str)"]
        RK["rk_0 (32B tu self.conns)"]
        PG["gov_public_key (g^d_G)"]
        ID["identity_key['public']"]
    end

    subgraph KeyGen["Khoa tin nhan & IV"]
        MK["mk = hmac_to_aes_key(rk_0, 'v0-msg-key')"]
        RIV["receiver_iv = gen_random_salt()"]
    end

    subgraph Escrow["Nhanh 1: Government Key Escrow"]
        EPH["gov_ephemeral = generate_eg() -> (r, v_gov=g^r)"]
        DH["gov_shared = compute_dh(r, g^d_G)"]
        GK["gov_aes_key = hmac_to_aes_key(gov_shared, 'AES-GENERATION')"]
        IVG["iv_gov = gen_random_salt()"]
        CG["c_gov = AES-GCM(gov_aes_key, mk, iv_gov, AAD='')"]
    end

    subgraph Pack["Dong goi Header & Ma hoa Noi dung"]
        HDR["header = {dh, receiver_iv, v_gov, c_gov, iv_gov}"]
        CT["ciphertext = AES-GCM(mk, plaintext, receiver_iv, AAD=str(header))"]
    end

    RK --> MK
    MK --> CG
    PG --> DH
    EPH --> DH
    DH --> GK
    GK --> CG
    IVG --> CG
    ID --> HDR
    RIV --> HDR
    EPH -->|"v_gov"| HDR
    CG --> HDR
    IVG --> HDR
    HDR -->|"str(header) lam AAD"| CT
    MK --> CT
    RIV --> CT
    PT --> CT
```

---

## 2. Hai cơ chế mật mã mới trong `v1`

### 2.1. Government Key Escrow (ElGamal / Ephemeral-Static ECDH + AES-GCM Key Wrapping)

#### a) Cơ sở toán học: Ephemeral-Static Diffie-Hellman (dạng ElGamal tích hợp)

Chính phủ sở hữu cặp khóa dài hạn $(d_G, P_G = g^{d_G})$ trên đường cong **NIST P-384** (trong `lib.py` gọi là `generate_eg()`). Khóa công khai $g^{d_G}$ được truyền vào `__init__` của mọi client dưới dạng `self.gov_public_key`.

Với **mỗi tin nhắn**, Alice thực hiện:
1. Sinh cặp khóa tạm thời *(ephemeral)* mới hoàn toàn:
   $$r \xleftarrow{\$} \mathbb{Z}_q^*, \qquad v_{\text{gov}} = g^r$$
2. Tính bí mật chung tạm thời bằng `compute_dh(r, g^{d_G})`:
   $$S_{\text{gov}} = \text{HKDF-SHA256}\!\left((g^{d_G})^r\right) = \text{HKDF-SHA256}\!\left(g^{r d_G}\right)$$
3. Tách miền khóa bằng `hmac_to_aes_key` với hằng số bắt buộc `gov_encryption_data_str = "AES-GENERATION"` ([lib.py](../starter-code/project2/src/lib.py#L31)):
   $$K_{\text{gov}} = \text{HMAC-SHA256}(S_{\text{gov}}, \text{"AES-GENERATION"})$$
4. Sinh nonce `iv_gov = gen_random_salt()` (16 byte) và bọc khóa tin nhắn `mk` (32 byte) bằng AES-256-GCM:
   $$c_{\text{gov}} = (\text{ct}_k, \text{tag}_k) = \text{AES-GCM-Enc}(K_{\text{gov}}, \text{mk}, \text{iv}_{\text{gov}}, \text{AAD}="")$$
5. Đặt `v_gov`, `c_gov`, `iv_gov` vào `header` và **hủy khóa bí mật tạm `r`** (biến cục bộ `gov_ephemeral` tự thoát khỏi phạm vi sau khi hàm `_encrypt_key_for_gov` kết thúc).

Khi Chính phủ muốn giải mã gói `(header, ciphertext)`:
- Chính phủ dùng khóa bí mật dài hạn $d_G$ kết hợp `header["v_gov"]` $= g^r$:
  $$\text{compute\_dh}(d_G, g^r) = \text{HKDF-SHA256}\!\left((g^r)^{d_G}\right) = \text{HKDF-SHA256}\!\left(g^{r d_G}\right) = S_{\text{gov}}$$
- Dẫn xuất đúng $K_{\text{gov}}$, giải mã `header["c_gov"]` để khôi phục `mk`, rồi dùng `mk` để giải mã `ciphertext`.
- Kẻ nghe lén thụ động dù thấy `v_gov` $= g^r$ và `pk_G` $= g^{d_G}$ cũng **không thể** tính $g^{r d_G}$ do bài toán **Computational Diffie-Hellman (CDH)** khó trên đường cong P-384.

#### b) Tại sao bọc `mk` (Key Wrapping) thay vì mã hóa lại toàn bộ `plaintext`?

| Tiêu chí | Mã hóa lại `plaintext` cho Chính phủ | Bọc khóa `mk` (thiết kế của `v1`) |
| :--- | :--- | :--- |
| **Kích thước phần phụ (overhead)** | Tăng tuyến tính $O(\text{len(plaintext)})$ — gửi file/tin nhắn lớn làm băng thông **tăng gấp đôi**. | **Cố định** (~120B DER `v_gov` + 32B `ct_k` + 16B `tag_k` + 16B `iv_gov`), bất kể tin nhắn dài 1 byte hay 1 MB. |
| **Tính nhất quán (Consistency)** | Một người gửi độc hại có thể gửi nội dung thật cho Bob nhưng mã hóa chuỗi giả `"Hello"` cho Chính phủ. | Chính phủ nhận **đúng khóa `mk`** dùng để mở `ciphertext` của Bob; chỉ có duy nhất một bản mã `ciphertext` trên mạng. |
| **Hiệu năng & Hybrid Encryption** | Phải chạy thêm một lượt mã hóa đối xứng trên toàn bộ dữ liệu lớn. | AES-GCM chỉ bọc đúng **32 byte** khóa `mk`, cực nhanh và chuẩn hóa theo mô hình **Hybrid Encryption (KEM + DEM)**. |

#### c) Tại sao $(r, g^r)$ phải sinh mới ở MỖI tin nhắn và phải hủy $r$?

1. **Chống tái sử dụng khóa & nonce**: Mỗi tin nhắn có một `gov_aes_key` độc lập và một `iv_gov` ngẫu nhiên mới → không bao giờ có rủi ro *two-time pad* hay *Forbidden Attack* trên kênh escrow.
2. **Ẩn tính liên kết (Unlinkability)**: Nếu Alice dùng lại một cặp $(r, g^r)$ cố định cho nhiều tin, bất kỳ ai nghe lén trên mạng đều gom được tất cả tin nhắn có cùng `v_gov` và suy ra chúng do cùng một người gửi. Sinh mới `v_gov` khiến các gói tin trông độc lập về mặt khóa escrow.
3. **Cô lập thiệt hại nếu rò rỉ khóa tạm**: Hủy $r$ ngay sau khi hàm trả về đảm bảo kể cả khi kẻ tấn công đột nhập máy Alice sau đó (ngoài rủi ro `rk_0` tĩnh của `v1`), hắn cũng không thể truy lại $S_{\text{gov}}$ của các tin đã gửi. Nếu vô tình lộ một $r_i$ nào đó, chỉ duy nhất `mk_i` của tin nhắn thứ $i$ bị ảnh hưởng (từ phía escrow).

#### d) Đối chiếu từng dòng giữa code gửi (`v1`) và `gov_decrypt` (`test_messenger.py`)

| Bước | Phía Alice ([messenger.py](../starter-code/project2/src/messenger.py)) | Phía Chính phủ ([test_messenger.py](../starter-code/project2/tests/test_messenger.py#L29-L38)) | Lưu ý sống còn |
| :--- | :--- | :--- | :--- |
| 1. Kiểm tra trường | `L120-L126`: tạo dict đủ 5 khóa | `L32-L33`: kiểm tra `"v_gov"`, `"c_gov"`, `"iv_gov"` có trong `header` | Thiếu 1 trong 3 trường → raise `ValueError`. |
| 2. Thỏa thuận DH | `L93`: `compute_dh(gov_ephemeral["private"], self.gov_public_key)` | `L34`: `compute_dh(secret, header["v_gov"])` | Hai đối số luôn từ 2 lần `generate_eg()` khác nhau. |
| 3. Dẫn xuất khóa AES | `L94`: `hmac_to_aes_key(gov_shared, gov_encryption_data_str)` | `L35`: `hmac_to_aes_key(gov_key, gov_encryption_data_str)` | Bắt buộc dùng hằng số `gov_encryption_data_str = "AES-GENERATION"`. |
| 4. Bọc / Mở khóa `mk` | `L96`: `encrypt_with_gcm(gov_aes_key, mk, iv_gov)` (**không AAD**) | `L36`: `decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)` | **Hai chi tiết dễ sai nhất**: (1) `c_gov` **không** truyền AAD (`""`), nếu truyền `str(header)` vào `c_gov` sẽ lỗi vòng lặp và làm `gov_decrypt` fail; (2) `gov_decrypt` truyền **`decode_bytes=False`** vì `mk` là **32 byte ngẫu nhiên nhị phân**, không phải chuỗi UTF-8 hợp lệ (nếu decode UTF-8 sẽ văng `UnicodeDecodeError`), trong khi `encrypt_with_gcm` ([lib.py](../starter-code/project2/src/lib.py#L99-L100)) tự kiểm tra `if type(plaintext) == str:` nên nhận trực tiếp `bytes`. |
| 5. Mã hóa / Mở `plaintext` | `L127`: `encrypt_with_gcm(mk, plaintext, receiver_iv, authenticated_data=str(header))` | `L37`: `decrypt_with_gcm(master_key, ciphertext, header["receiver_iv"], str(header))` | `decode_bytes` giữ mặc định **`True`** để trả về `str` UTF-8 gốc của người dùng; **cả hai** đều truyền `str(header)` làm AAD. |

> [!WARNING]
> **Liên hệ Câu hỏi 5 của đề Lab (Tác động thực tế của Government Backdoor / Key Escrow)**:
> 1. **Tội phạm dễ dàng lách bằng *Super-encryption* (mã hóa chồng lớp)**: Giao thức escrow chỉ bọc khóa `mk` do ứng dụng tạo ra. Kẻ xấu chỉ cần mã hóa tin nhắn trước bằng một công cụ ngoài (ví dụ GPG, OpenSSL, hoặc một script AES riêng với mật khẩu thỏa thuận trước), rồi gửi bản mã đó qua ứng dụng chat. Khi đó `gov_decrypt` hoạt động hoàn toàn hợp lệ nhưng thứ Chính phủ thu được chỉ là chuỗi ciphertext vô nghĩa!
> 2. **Rủi ro *Single Point of Failure* khi lộ $d_G$**: Khác với người dùng thông thường (sau này có DH Ratchet bảo vệ từng phiên), khóa bí mật Chính phủ $d_G$ là **khóa tĩnh toàn cục** có mặt trong *mọi* gói tin của *mọi* người dùng. Nếu $d_G$ bị đánh cắp, tin tặc hoặc quốc gia thù địch có thể giải mã hàng loạt **toàn bộ kho lưu trữ tin nhắn quá khứ lẫn tương lai** của cả hệ thống chỉ với một chiếc khóa duy nhất — người dùng tuân thủ pháp luật là nhóm chịu thiệt hại nặng nề nhất, trong khi tội phạm vẫn vô can nhờ super-encryption.

---

### 2.2. Header Authentication với AES-GCM AAD (`authenticated_data=str(header)`)

#### a) Cơ chế GHASH trên `(AAD, ciphertext)`

Trong [lib.py](../starter-code/project2/src/lib.py#L94-L103), `encrypt_with_gcm` gọi:
```python
cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
cipher.update(str_to_bytes(authenticated_data))
ciphertext_info = cipher.encrypt_and_digest(plaintext)
```
Bên dưới **AES-GCM**, nhãn xác thực `tag` (16 byte = 128-bit) được tính bằng hàm đa thức **GHASH** trên trường hữu hạn $\text{GF}(2^{128})$ phủ lên **cả** khối dữ liệu xác thực bổ sung (`AAD`), bản mã (`ciphertext`) và độ dài của hai khối đó:
$$\text{tag} = \text{GHASH}_H\!\left(\text{AAD} \,\|\, \text{pad} \,\|\, \text{ct} \,\|\, \text{pad} \,\|\, \text{len}(\text{AAD}) \,\|\, \text{len}(\text{ct})\right) \oplus \text{AES}_{mk}(J_0)$$

Điều này mang lại **hai thuộc tính tách biệt nhưng bổ trợ**:
- **`AAD` không bị mã hóa** (đi rõ trong `header` để Bob biết `receiver_iv`, `dh`, và Chính phủ biết `v_gov`, `c_gov`, `iv_gov` trước khi giải mã).
- **`AAD` được bảo vệ toàn vẹn và xác thực tuyệt đối**: chỉ cần thay đổi 1 bit bất kỳ trong `str(header)` (sửa giá trị, xóa khóa, thêm khóa mới hoặc thậm chí đổi thứ tự khóa), giá trị `GHASH` thay đổi hoàn toàn → `decrypt_and_verify` raise `ValueError: MAC check failed` **trước khi** trả về bất kỳ byte bản rõ nào.

#### b) Tại sao `header` PHẢI hoàn thiện đủ 5 trường **trước khi** gọi `encrypt_with_gcm`?

Ở `v1`, `send_message` bắt buộc tuân thủ đúng trình tự:
1. Dẫn xuất `mk` (`L117`).
2. Sinh `receiver_iv` (`L118`).
3. Gọi `_encrypt_key_for_gov(mk)` để lấy `v_gov`, `c_gov`, `iv_gov` (`L119`).
4. Tạo đầy đủ `header = {"dh": ..., "receiver_iv": ..., "v_gov": ..., "c_gov": ..., "iv_gov": ...}` (`L120-L126`).
5. Sau cùng mới gọi `encrypt_with_gcm(mk, plaintext, receiver_iv, authenticated_data=str(header))` (`L127`).

Nếu ta sơ suất tính `ciphertext` khi `header` mới chỉ có `{"dh", "receiver_iv"}` rồi mới chèn thêm `v_gov`, `c_gov`, `iv_gov` vào sau đó:
- Alice tính `tag` trên chuỗi `str(header_2_fields)`.
- Bob và Chính phủ nhận gói tin có đủ 5 trường nên tính `GHASH` trên chuỗi `str(header_5_fields)`.
- Hai chuỗi khác nhau → **mọi tin nhắn hợp lệ đều bị từ chối với `MAC check failed`!**

> [!TIP]
> **Lưu ý về thứ tự khóa của `str(header)` trong Python**: Từ Python 3.7+, `dict` bảo toàn thứ tự chèn khóa (*insertion order*). Vì vậy, trên đường truyền nếu có tác nhân trung gian dựng lại dict với thứ tự khóa khác (ví dụ đặt `"v_gov"` trước `"dh"`), chuỗi `str(header)` sẽ đổi và GHASH sẽ từ chối. Trong phạm vi Lab Python này, `header` được truyền nguyên vẹn object/dict nên `str(header)` khớp 100% với `gov_decrypt` trong [test_messenger.py](../starter-code/project2/tests/test_messenger.py#L37).

#### c) Các kịch bản tấn công bị AAD chặn đứng ở `v1`

| Kịch bản tấn công | Diễn biến trên `v0` | Diễn biến trên `v1` |
| :--- | :--- | :--- |
| **Chèn trường giả mạo** (`E02`: `tampered["attacker_note"] = "mallory"`) | Bob chấp nhận và trả về `'Hello, Bob'` | `str(tampered) != str(header)` → **Bob raise `ValueError: MAC check failed`** |
| **Tráo/phá trường Government Escrow** (Mallory thay `v_gov`, `c_gov`, `iv_gov` bằng dữ liệu rác hoặc khóa của chính Mallory để vô hiệu hóa/đánh lừa Chính phủ) | Không có escrow | **Cả Bob lẫn Chính phủ đều từ chối** (`MAC check failed`), vì `v_gov`, `c_gov`, `iv_gov` đều nằm trong `str(header)` được xác thực bằng `mk`! |
| **Sửa trường `dh`** (chuẩn bị cho tấn công ép xoay khóa sai ở `v3`) | Không có trường `dh` | Bị phát hiện và chặn ngay ở bước kiểm tra GHASH `tag`. |
| **Xóa bớt trường bắt buộc trong `header`** | Chỉ kiểm tra `"receiver_iv"` | Bị chặn ngay bởi kiểm tra `required_fields.issubset(header.keys())` → `ValueError("Malformed message header!")`. |

---

## 3. Giải phẫu từng dòng code của `messenger.py` (`v1`) & So sánh Diff `v0 → v1`

Toàn bộ file [messenger.py](../starter-code/project2/src/messenger.py) ở `tag: v1` (commit `67c066a`) dài **157 dòng** (tăng đúng **29 dòng** so với 128 dòng của `v0`).

### 3.1. Bảng ánh xạ số dòng chính xác của `MessengerClient` (`v1`)

| Thành phần | Vị trí dòng (`v1`) | Thay đổi so với `v0` (`72e33db`) |
| :--- | :---: | :--- |
| Header comment mô tả phiên bản | `L1-L11` | Cập nhật tiêu đề và mô tả `v1` |
| `from lib import (...)` | `L12-L21` | **Thêm `gov_encryption_data_str` (`L20`)** — vẫn chỉ import thuần từ `lib` |
| `MessengerClient.__init__` | `L25-L36` | Không đổi (giữ `self.gov_public_key` đã khai báo từ `v0`) |
| `generate_certificate` | `L38-L56` | Không đổi |
| `receive_certificate` | `L58-L79` | Không đổi |
| **`_encrypt_key_for_gov`** | **`L81-L97`** | **Hàm helper mới (Mục 3.3)** |
| **`send_message`** | **`L99-L128`** | Gọi `_encrypt_key_for_gov`, dựng `header` 5 trường, truyền `authenticated_data=str(header)` |
| **`receive_message`** | **`L130-L157`** | Kiểm tra `required_fields.issubset(...)`, truyền `authenticated_data=str(header)` |

### 3.2. Diff thực tế `git diff v0..v1 -- starter-code/project2/src/messenger.py`

```diff
--- a/starter-code/project2/src/messenger.py
+++ b/starter-code/project2/src/messenger.py
@@ -17,6 +17,7 @@ from lib import (
     hmac_to_aes_key,
     encrypt_with_gcm,
     decrypt_with_gcm,
+    gov_encryption_data_str,
 )
@@ -77,6 +78,24 @@ class MessengerClient:
 
         self.certs[certificate["username"]] = certificate["public_key"]
 
+    def _encrypt_key_for_gov(self, mk: bytes) -> tuple[bytes, tuple[bytes, bytes], bytes]:
+        """
+        Wrap the per-message AES key for government escrow using a fresh
+        ephemeral DH key pair and AES-GCM (Section 3.3).
+
+        Inputs:
+            mk: bytes (per-message AES-256 key)
+
+        Returns:
+            (v_gov, c_gov, iv_gov): tuple(bytes, tuple(bytes, bytes), bytes)
+        """
+        gov_ephemeral = generate_eg()
+        gov_shared = compute_dh(gov_ephemeral["private"], self.gov_public_key)
+        gov_aes_key = hmac_to_aes_key(gov_shared, gov_encryption_data_str)
+        iv_gov = gen_random_salt()
+        c_gov = encrypt_with_gcm(gov_aes_key, mk, iv_gov)
+        return gov_ephemeral["public"], c_gov, iv_gov
+
@@ -97,8 +116,15 @@ class MessengerClient:
 
         mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
         receiver_iv = gen_random_salt()
-        header = {"receiver_iv": receiver_iv}
-        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv)
+        v_gov, c_gov, iv_gov = self._encrypt_key_for_gov(mk)
+        header = {
+            "dh": self.identity_key["public"],
+            "receiver_iv": receiver_iv,
+            "v_gov": v_gov,
+            "c_gov": c_gov,
+            "iv_gov": iv_gov,
+        }
+        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv, authenticated_data=str(header))
         return header, ciphertext
@@ -120,9 +146,12 @@ class MessengerClient:
             self.conns[name] = {"rk": rk_0}
 
         header, ciphertext = message
-        if not isinstance(header, dict) or "receiver_iv" not in header:
+        required_fields = {"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
+        if not isinstance(header, dict) or not required_fields.issubset(header.keys()):
             raise ValueError("Malformed message header!")
 
         mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
-        plaintext = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"])
+        plaintext = decrypt_with_gcm(
+            mk, ciphertext, header["receiver_iv"], authenticated_data=str(header)
+        )
         return plaintext
```

### 3.3. Vòng đời từng biến bên trong `_encrypt_key_for_gov` (`L81-L97`)

| Dòng | Biến | Kiểu dữ liệu | Nguồn gốc | Lưu lại sau khi hàm kết thúc? |
| :--- | :--- | :--- | :--- | :--- |
| `L92` | `gov_ephemeral` | `dict` (`public`, `private`) | `generate_eg()` (P-384 mới) | **Không** — chỉ `gov_ephemeral["public"]` được trả về; phần `"private"` ($r$) bị thu hồi (GC). |
| `L93` | `gov_shared` | `bytes` (32B) | `compute_dh(gov_ephemeral["private"], self.gov_public_key)` | **Không** — biến cục bộ, tự hủy. |
| `L94` | `gov_aes_key` | `bytes` (32B) | `hmac_to_aes_key(gov_shared, gov_encryption_data_str)` | **Không** — biến cục bộ, tự hủy. |
| `L95` | `iv_gov` | `bytes` (16B) | `gen_random_salt()` | **Có** — trả về và đặt vào `header["iv_gov"]`. |
| `L96` | `c_gov` | `tuple[bytes, bytes]` (32B ct, 16B tag) | `encrypt_with_gcm(gov_aes_key, mk, iv_gov)` | **Có** — trả về và đặt vào `header["c_gov"]`. |

### 3.4. Phân tích dòng kiểm tra `required_fields.issubset(header.keys())` (`L149-L151`)

```python
required_fields = {"dh", "receiver_iv", "v_gov", "c_gov", "iv_gov"}
if not isinstance(header, dict) or not required_fields.issubset(header.keys()):
    raise ValueError("Malformed message header!")
```

- **Tại sao dùng `issubset` thay vì kiểm tra bằng `==`?**
  - Nếu gói tin bị **thiếu** bất kỳ trường nào trong 5 trường bắt buộc, `required_fields.issubset(...)` trả về `False` → raise `ValueError("Malformed message header!")` ngay lập tức, trước khi tốn tài nguyên gọi AES-GCM.
  - Nếu gói tin bị **chèn thêm** trường lạ (như `tampered["attacker_note"] = "mallory"` trong `E02`), `issubset` vẫn trả về `True` và để cho lớp mật mã **AES-GCM AAD (`MAC check failed`)** bắt quả tang ở `L154-L156`! Nhờ vậy `E02` chứng minh đúng việc *xác thực mật mã GHASH* đang hoạt động chứ không phải chỉ do bộ lọc schema Python chặn.
- *(Ghi chú hướng tới `v5`)*: Hiện tại `v1` chưa kiểm tra **kiểu dữ liệu** của từng trường (ví dụ `bytes` vs `tuple`). Bước siết kiểu dữ liệu chặt chẽ sẽ được hoàn thiện ở `v5`.

### 3.5. Bảng Ablation: *"Nếu bỏ hoặc viết sai dòng này thì hỏng test/thực nghiệm nào?"*

| Dòng code trong `messenger.py` (`v1`) | Lỗi giả định nếu bỏ / viết sai | Test hoặc thực nghiệm bị hỏng ngay |
| :--- | :--- | :--- |
| `L92`: `gov_ephemeral = generate_eg()` | Dùng lại `self.identity_key` thay vì sinh cặp khóa tạm mới mỗi tin | Lộ liên kết người gửi giữa mọi gói tin; nếu dùng `self.identity_key` kết hợp không hủy khóa sẽ phá hủy hoàn toàn bí mật riêng của kênh escrow về sau. *(Ghi chú: về mặt cú pháp `test_05` vẫn pass nhưng vi phạm Mục 3.3 & mất tính ephemeral.)* |
| `L94`: `hmac_to_aes_key(gov_shared, gov_encryption_data_str)` | Quên gọi `hmac_to_aes_key`, hoặc sai chuỗi nhãn (ví dụ `"v1-gov-key"` thay vì `"AES-GENERATION"`) | `test_05`, `test_16`, `E01` fail với `ValueError: MAC check failed` trong `gov_decrypt`. |
| `L95`: `iv_gov = gen_random_salt()` | Tái sử dụng `receiver_iv` hoặc một IV hằng số | Vi phạm yêu cầu nonce độc lập cho `gov_aes_key`; nếu tái sử dụng cùng khóa + IV sẽ làm mất hoàn toàn bảo mật AES-GCM của `c_gov`. |
| `L96`: `encrypt_with_gcm(gov_aes_key, mk, iv_gov)` | Truyền thêm `authenticated_data=str(header)` vào `c_gov` | `test_05`, `test_16`, `E01` fail với `ValueError: MAC check failed` vì `gov_decrypt` giải mã `c_gov` với `AAD=""`. |
| `L119-L126`: Dựng đủ 5 trường `header` **trước** `L127` | Gọi `encrypt_with_gcm` trước khi gắn `v_gov`, `c_gov`, `iv_gov` vào `header` | **Toàn bộ** các test nhận tin (`test_03..05`, `test_07`, `test_09..10`, `test_12..18`) và `E01..E04` sập toàn diện với `MAC check failed`. |
| `L127` & `L154-L156`: `authenticated_data=str(header)` | Bỏ tham số `authenticated_data` (để mặc định `""`) | `E02` **FAIL** (chấp nhận header bị chèn `attacker_note`), và `test_05`, `test_16`, `E01` **FAIL** (`MAC check failed` vì `gov_decrypt` truyền `str(header)`). |
| `L127` có AAD nhưng quên ở `L154-L156` (hoặc ngược lại) | Bất đối xứng giữa `send_message` và `receive_message` | Mọi test Bob/Alice giải mã (`test_03..04`, `test_09..10`, `test_12..18`) đều báo `MAC check failed`. |
| `L149-L151`: `required_fields.issubset(header.keys())` | Xóa kiểm tra schema header | Gói tin thiếu trường `dh`/`v_gov`/`c_gov`/`iv_gov`/`receiver_iv` văng `KeyError` (hoặc đi tiếp xuống AES-GCM mới fail), thay vì raise rõ ràng `ValueError("Malformed message header!")`. |

---

## 4. Cấu trúc gói tin `(header, ciphertext)` & Trạng thái bộ nhớ ở `v1`

### 4.1. So sánh gói tin trên đường truyền: `v0` vs `v1`

| Trường trong `header` | Có ở `v0`? | Có ở `v1`? | Kiểu dữ liệu | Được mã hóa? | Được xác thực AAD? | Vai trò |
| :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| `"dh"` | Không | **Có** | `bytes` (DER P-384) | Không | **Có** | Khóa công khai của người gửi (ở `v1` vẫn là `self.identity_key["public"]` tĩnh; sẵn sàng làm khóa xoay DH ở `v3`). |
| `"receiver_iv"` | Có | **Có** | `bytes` (16B) | Không | **Có** | Nonce ngẫu nhiên cho AES-GCM của `ciphertext`. |
| `"v_gov"` | Không | **Có** | `bytes` (DER P-384) | Không | **Có** | Khóa công khai tạm thời $g^r$ cho Chính phủ tính `compute_dh(d_G, v_gov)`. |
| `"c_gov"` | Không | **Có** | `(bytes 32B, bytes 16B)` | **Có** (bởi $K_{\text{gov}}$) | **Có** (vừa có tag riêng của `c_gov`, vừa nằm trong AAD của `ciphertext`) | Khóa `mk` đã được bọc + tag xác thực riêng `tag_k`. |
| `"iv_gov"` | Không | **Có** | `bytes` (16B) | Không | **Có** | Nonce ngẫu nhiên cho AES-GCM của `c_gov`. |

Và phần thứ hai của gói tin là:
- `ciphertext`: tuple `(ct_bytes, tag_bytes)` — `ct_bytes` có độ dài bằng đúng độ dài UTF-8 của `plaintext`, còn `tag_bytes` dài 16 byte phủ lên `(str(header), ct_bytes)`.

### 4.2. Trạng thái bộ nhớ nội bộ của `MessengerClient` ở `v1`

| Thuộc tính trên `self` | Giá trị sau khi Alice gửi `"Msg 1"` & `"Msg 2"` cho Bob | So với `v0` |
| :--- | :--- | :--- |
| `self.ca_public_key` | Khóa công khai ECDSA của CA | Không đổi |
| `self.gov_public_key` | Khóa công khai P-384 của Chính phủ | Từ "chưa dùng" → **được đọc trong `_encrypt_key_for_gov`** |
| `self.username` | `"alice"` | Không đổi |
| `self.identity_key` | `{"public": pk_A, "private": sk_A}` | Không đổi |
| `self.certs` | `{"bob": pk_B}` | Không đổi |
| `self.conns` | `{"bob": {"rk": rk_0}}` | **Không đổi** — vẫn đúng 1 khóa `rk_0` tĩnh 32B cho mỗi liên hệ ($O(1)$) |
| Khóa tạm `gov_ephemeral["private"]` ($r$) | *(không tồn tại trên `self`)* | Tự hủy ngay khi `_encrypt_key_for_gov` return |

---

## 5. Kết quả Kiểm thử & Thực nghiệm thực tế (`v0` vs `v1`)

Số liệu dưới đây được lấy nguyên văn từ [v0_output.txt](../experiments/logs/v0_output.txt) và [v1_output.txt](../experiments/logs/v1_output.txt).

### 5.1. Bộ 18 bài test chính thức (`python G:\EncryptedChat\experiments\run_tests.py`)

| Chỉ số | `v0` (`72e33db`) | `v1` (`67c066a`) | Thay đổi |
| :--- | :---: | :---: | :--- |
| **Tổng số test PASS** | **15 / 18** | **17 / 18** | **+2 test chuyển sang PASS** |
| **Failures / Errors** | `Failures: 1, Errors: 2` | `Failures: 1, Errors: 0` | Hết sạch `Errors` |
| **Thời gian chạy** | `0.294s` | `0.502s` | Chậm thêm ~0.2s do mỗi tin nhắn sinh thêm 1 cặp khóa P-384 + 1 phép ECDH cho Chính phủ |

Chi tiết các test có sự thay đổi hoặc cần chú ý đặc biệt:

| Bài test | `v0` | `v1` | Giải thích từ output thực tế |
| :--- | :---: | :---: | :--- |
| **`test_05_government_can_decrypt`** | **ERROR** | **PASS** | `v1` đính kèm đủ `v_gov`, `c_gov`, `iv_gov` và bọc đúng `mk` bằng `gov_encryption_data_str` + `AAD=str(header)` → `gov_decrypt` giải mã đúng `"Hello, Bob"`. |
| **`test_16_gov_can_decrypt_simultaneous_convos`** | **ERROR** | **PASS** | Chính phủ giải mã đúng mọi tin nhắn hai chiều giữa Alice với Bob, Claire và Dave (vì mỗi tin đều mang `v_gov`, `c_gov`, `iv_gov` độc lập). |
| **`test_07_message_replay_attack_detected`** | **FAIL** | **FAIL** | `AssertionError: Exception not raised` — Bob vẫn chấp nhận gói tin phát lại lần 2 vì `rk_0` và `mk` tĩnh không thay đổi. |
| `test_17`, `test_18` (EXTRA CREDIT) | PASS* | PASS* | *Vẫn là kết quả **pass tầm thường*** vì chưa có ratcheting (khóa `mk` tĩnh không phụ thuộc thứ tự). |
| Các test còn lại (`test_01..04`, `test_06`, `test_08..15`) | PASS | PASS | Không có hồi quy (*regression*). |

### 5.2. Bộ 4 thực nghiệm bảo mật (`python G:\EncryptedChat\experiments\e01_v0_limits.py`)

| Mã | Kịch bản kiểm chứng | `v0` (`72e33db`) | `v1` (`67c066a`) | Output thực tế trên `v1` ([v1_output.txt](../experiments/logs/v1_output.txt)) |
| :--- | :--- | :---: | :---: | :--- |
| **E01** | Government Escrow (Mục 3.3) | `[FAIL]` | **`[PASS]`** | `government decrypted 'Hello'` |
| **E02** | Header Tampering AAD (Mục 3.2) | `[FAIL]` | **`[PASS]`** | `rejected tampered header (ValueError: MAC check failed)` |
| **E03** | Replay Attack (Mục 2.1) | `[FAIL]` | `[FAIL]` | `accepted replayed packet and returned 'Transfer $100'` |
| **E04** | Forward Secrecy (Mục 2.1) | `[FAIL]` | `[FAIL]` | `cracked past message #3 using stolen state ('Locker code: 4071')` |
| **Tổng** | **Điểm thực nghiệm** | **0 / 4** | **2 / 4** | Đúng 100% dự đoán lý thuyết của `v1`! |

> [!TIP]
> **Chi tiết hay trong `E04` của `e01_v0_limits.py` ([e01_v0_limits.py](../experiments/e01_v0_limits.py#L161-L169))**:
> Script thử giải mã với **cả hai** giá trị `aad in ("", str(header3))`. Do đó, dù `v1` đã bật `authenticated_data=str(header)`, kẻ tấn công trộm được `bob.conns["alice"]` (`rk_0`) và bắt được gói tin #3 trên mạng (chứa sẵn `header3`) vẫn dễ dàng tính lại `mk` và giải mã ra `'Locker code: 4071'`. Điều này chứng minh rõ ràng: **Header AAD đảm bảo toàn vẹn, KHÔNG tạo ra Forward Secrecy!**

---

## 6. Hạn chế còn lại của `v1` & Cầu nối sang `v2` (Symmetric Ratchet)

### 6.1. Vì sao `v1` vẫn bị Replay (`test_07`, `E03`) và mất Forward Secrecy (`E04`)?

Mặc dù mỗi gói tin ở `v1` đã có **3 giá trị ngẫu nhiên mới** (`receiver_iv`, `iv_gov`, và `v_gov` $= g^r$), **khóa mã hóa nội dung `mk`** vẫn được tính từ khóa gốc cố định:
$$\text{mk} = \text{HMAC-SHA256}(rk_0, \text{"v0-msg-key"})$$

Hệ quả trực tiếp:
1. **Replay Attack (`test_07`, `E03` FAIL)**: Bob không lưu bất kỳ bộ đếm hay trạng thái tiến hóa nào. Khi nhận lại nguyên vẹn gói tin "Transfer \$100", cả `mk`, `receiver_iv` lẫn `str(header)` đều hợp lệ như lần đầu → Bob giải mã và thực thi lại y nguyên!
2. **Không có Forward Secrecy (`E04` FAIL)**: Khóa `rk_0` nằm cố định trong `self.conns["alice"]["rk"]` suốt cả đời cuộc trò chuyện. Kẻ tấn công đánh cắp bộ nhớ Bob sau tin #100 vẫn tính lại được `mk` của tin #1, #2, #3 (`'Locker code: 4071'`).
3. **Không có Break-in Recovery**: Kể cả khi `v2` giải quyết xong 2 lỗi trên bằng **Symmetric Ratchet**, nếu kẻ tấn công trộm `ck` hiện tại thì vẫn theo dõi được các tin nhắn *tương lai* cho tới khi có **DH Ratchet** ở `v3`. (Trường `"dh"` đã được đặt sẵn trong `header` của `v1`, nhưng hiện vẫn mang giá trị tĩnh `self.identity_key["public"]`.)

### 6.2. Lộ trình nâng cấp `v0 → v5`

| Phiên bản | Cơ chế bổ sung | Test chính thức | Thực nghiệm | Trạng thái |
| :--- | :--- | :---: | :---: | :--- |
| **`v0`** (`72e33db`) | 4 hàm gốc (Mục 3.1), CA ECDSA, ECDH tĩnh `rk_0` | 15/18 | `E01..E04`: 0/4 | Hoàn thành |
| **`v1` (hiện tại)** (`67c066a`) | **Header AAD (`str(header)`, Mục 3.2) + Gov Escrow (`_encrypt_key_for_gov`, Mục 3.3)** | **17/18** | **`E01..E04`: 2/4** | **Hoàn thành** |
| **`v2`** (tiếp theo) | **Symmetric Ratchet** (`ck_s`, `ck_r` riêng hai chiều; `ck → mk, ck'`; xóa `ck`/`mk` cũ) | **18/18** (tuần tự) | Sửa `E03`, `E04` | Kế tiếp |
| **`v3`** | **DH Ratchet** (xoay cặp khóa P-384 mới mỗi lượt đổi chiều qua `header["dh"]`) | 18/18 | Đạt Break-in Recovery | Chưa làm |
| **`v4`** | `n`, `pn` và `mkskipped` (Bonus Mục 4.1) | 18/18 | True Out-of-Order | Chưa làm |
| **`v5`** | Rollback nguyên tử + `MAX_SKIP` $O(1)$ + kiểm tra kiểu & khóa phản xạ | 18/18 | Chống DoS & gói tin độc | Chưa làm |

---

## 7. Bộ 7 câu hỏi tự kiểm tra cho buổi Vấn đáp (Oral Defense — 50% điểm)

1. **Hỏi:** *Tại sao trong `_encrypt_key_for_gov`, ta lại mã hóa khóa `mk` (32 byte) cho Chính phủ thay vì mã hóa lại toàn bộ `plaintext` bằng `gov_aes_key`?*
   - **Đáp:** Theo mô hình Hybrid Encryption / Key Wrapping: (1) tiết kiệm băng thông và chi phí tính toán — overhead trong `header` luôn cố định bất kể tin nhắn dài bao nhiêu; (2) đảm bảo tính nhất quán — Chính phủ mở đúng `mk` giải ra đúng `ciphertext` mà Bob nhận, ngăn người gửi gian lận gửi hai nội dung khác nhau cho Bob và Chính phủ.

2. **Hỏi:** *Nếu trong `send_message`, Alice gọi `encrypt_with_gcm(mk, plaintext, receiver_iv, authenticated_data=str(header))` **trước** khi gán `v_gov`, `c_gov`, `iv_gov` vào `header` thì điều gì xảy ra?*
   - **Đáp:** **Tất cả tin nhắn đều bị từ chối với `ValueError: MAC check failed`.** Vì Alice tính GHASH trên `str(header)` chỉ có 2 trường, còn Bob và `gov_decrypt` nhận gói có 5 trường nên tính GHASH trên `str(header)` hoàn toàn khác.

3. **Hỏi:** *Tại sao trong `gov_decrypt` ([test_messenger.py](../starter-code/project2/tests/test_messenger.py#L36-L37)), bước mở `c_gov` lại truyền `decode_bytes=False` và không có AAD, còn bước mở `ciphertext` lại để `decode_bytes=True` và truyền `str(header)` làm AAD?*
   - **Đáp:** Vì `c_gov` bọc khóa đối xứng `mk` là **32 byte nhị phân ngẫu nhiên** (không thể decode UTF-8 nên phải giữ dạng `bytes` bằng `decode_bytes=False`), và `c_gov` được mã hóa ngay trước khi `header` hoàn chỉnh nên không thể đưa `str(header)` vào AAD của chính nó. Ngược lại, `ciphertext` chứa chuỗi văn bản UTF-8 gốc của người dùng (cần `decode_bytes=True` để trả về `str`) và được mã hóa sau khi `header` đủ 5 trường nên có thể dùng `str(header)` làm AAD.

4. **Hỏi:** *Tại sao không dùng lại `self.identity_key` của Alice làm cặp khóa gửi cho Chính phủ mà phải gọi `generate_eg()` mới trong `_encrypt_key_for_gov` và hủy khóa bí mật `r`?*
   - **Đáp:** Sinh cặp khóa tạm `(r, g^r)` mới cho từng tin giúp (1) mỗi tin có một `gov_aes_key` hoàn toàn độc lập, tránh rủi ro tái sử dụng khóa/nonce; (2) ẩn tính liên kết giữa các tin nhắn của cùng một người gửi đối với bên thứ ba nghe lén trên mạng; (3) hủy `r` ngay sau khi hàm kết thúc để nếu máy Alice bị lộ về sau thì khóa bí mật tạm của các tin cũ không còn tồn tại trong bộ nhớ.

5. **Hỏi:** *Nếu Mallory sửa `header["v_gov"]` hoặc `header["c_gov"]` để Chính phủ không đọc được tin, Bob có nhận biết được không? Cơ chế nào chặn việc đó?*
   - **Đáp:** **Bob phát hiện và chặn ngay** bằng `ValueError: MAC check failed`. Nhờ toàn bộ `str(header)` (bao gồm cả `v_gov`, `c_gov`, `iv_gov`) được đưa vào `authenticated_data` (GHASH) khi tính `tag` của `ciphertext`, mọi sửa đổi dù 1 bit trên các trường escrow đều làm `tag` không khớp ngay cả khi Mallory chỉ muốn qua mặt Chính phủ mà không đụng tới nội dung bản mã.

6. **Hỏi:** *Ở `v1`, tại sao `required_fields.issubset(header.keys())` lại được dùng thay vì kiểm tra `set(header.keys()) == required_fields`?*
   - **Đáp:** Dùng `issubset` để chặn sớm các gói tin **thiếu** trường bắt buộc (`ValueError("Malformed message header!")`), còn trường hợp gói tin bị **chèn thêm** trường lạ (như `E02` chèn `attacker_note = "mallory"`) sẽ đi xuống lớp mật mã AES-GCM và bị **GHASH AAD** bắt bằng `MAC check failed`, chứng minh cơ chế xác thực mật mã đang bảo vệ header một cách thực chất.

7. **Hỏi:** *Tại sao thêm cơ chế Government Escrow (như `v1` và Câu hỏi 5 của đề Lab) lại bị đánh giá là vừa **không chặn được tội phạm** vừa tạo ra **rủi ro lớn cho người dùng lương thiện**?*
   - **Đáp:** Tội phạm có thể dễ dàng lách bằng **super-encryption** (tự mã hóa nội dung trước khi gửi qua ứng dụng chat), khiến Chính phủ giải mã ra dữ liệu vô nghĩa. Trong khi đó, khóa bí mật Chính phủ $d_G$ là **Single Point of Failure** toàn cục — nếu bị rò rỉ hoặc đánh cắp, mọi tin nhắn quá khứ và tương lai của *tất cả* người dùng tuân thủ đều có thể bị giải mã hàng loạt từ `v_gov`, `c_gov`, `iv_gov` có sẵn trong mọi gói tin.

---

## Phụ lục: Các file tham chiếu chính của `v1`

- Mã nguồn `v1`: [starter-code/project2/src/messenger.py](../starter-code/project2/src/messenger.py) (157 dòng, `tag: v1` — commit `67c066a`)
- Tài liệu phiên bản trước: [docs/v0_explanation.md](v0_explanation.md) (`tag: v0` — commit `72e33db`)
- Thư viện mật mã (không sửa): [starter-code/project2/src/lib.py](../starter-code/project2/src/lib.py)
- Bộ test chính thức (không sửa): [starter-code/project2/tests/test_messenger.py](../starter-code/project2/tests/test_messenger.py) (`gov_decrypt` tại `L29-L38`)
- Runner tương thích Windows: [experiments/run_tests.py](../experiments/run_tests.py)
- Thực nghiệm `E01–E04`: [experiments/e01_v0_limits.py](../experiments/e01_v0_limits.py)
- Log thực tế đã lưu: [experiments/logs/v0_output.txt](../experiments/logs/v0_output.txt) và [experiments/logs/v1_output.txt](../experiments/logs/v1_output.txt)
