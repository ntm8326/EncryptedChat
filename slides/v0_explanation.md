# Giải thích Toàn diện Phiên bản `v0` (`tag: v0` — Commit `72e33db`)

Tài liệu này giải thích **mọi thứ có trong phiên bản `v0`**: từ ý tưởng thiết kế, nền tảng thuật toán mật mã ẩn sau [lib.py](../starter-code/project2/src/lib.py), giải phẫu từng dòng code trong [messenger.py](../starter-code/project2/src/messenger.py), vòng đời bộ nhớ, cơ chế kiểm thử & thực nghiệm ([run_tests.py](../experiments/run_tests.py), [e01_v0_limits.py](../experiments/e01_v0_limits.py), [v0_output.txt](../experiments/logs/v0_output.txt)), cho đến các lỗ hổng cố hữu dẫn tới `v1 → v5` và bộ câu hỏi luyện **Vấn đáp (50% điểm)**.

---

## 1. Mục tiêu & Ý tưởng thiết kế của `v0`

### 1.1. Tại sao `v0` lại được thiết kế tối giản như vậy?

Trong đề bài Lab `End-to-End Encrypted Chat`, toàn bộ giao diện công khai mà bộ chấm điểm gọi chỉ gồm **đúng 4 phương thức** (Mục 3.1):

1. `generate_certificate(username)`
2. `receive_certificate(certificate, signature)`
3. `send_message(name, plaintext)`
4. `receive_message(name, message)`

Thay vì nhảy thẳng vào viết đầy đủ Double Ratchet + Government Escrow + Header AAD ngay từ đầu (rất khó giải thích hành trình phát triển khi làm `slides.pdf` và vấn đáp), **`v0` cố ý chỉ cài đặt đúng 4 phương thức gốc** bằng cơ chế đơn giản nhất để hai người dùng có thể nhắn tin mã hóa đầu-cuối (E2EE) cơ bản được với nhau:

- **Không thêm bất kỳ hàm phụ nội bộ nào** trong `MessengerClient`.
- **Chưa có Header AAD** (Mục 3.2): `authenticated_data` để mặc định `""`.
- **Chưa có Government Access / Escrow** (Mục 3.3): chưa có `v_gov`, `c_gov`, `iv_gov`.
- **Chưa xoay khóa (no Ratcheting)**: mỗi cặp người dùng dùng một khóa gốc tĩnh `rk_0` suy ra từ chứng chỉ của hai bên.
- **Có tuân thủ đầy đủ quy tắc gốc của Lab**:
  - Chỉ sửa duy nhất `starter-code/project2/src/messenger.py`.
  - Chỉ import và sử dụng các hàm mật mã nguyên thủy từ `lib.py` (không gọi trực tiếp `PyCryptodome`).
  - Sinh IV/nonce ngẫu nhiên mới (`gen_random_salt()`) cho **mỗi tin nhắn**.

> [!NOTE]
> Tinh thần của `v0` giống hệt **Slide 10 (`First version (v0)`)** trong hướng dẫn trình bày: tạo một phiên bản nền tảng **chạy được, trung thực và có thể đo đạc được lỗi**, để từ đó mỗi phiên bản tiếp theo (`v1 → v5`) giải quyết đúng một bài toán cụ thể.

### 1.2. Luồng hoạt động tổng thể của `v0`

```mermaid
sequenceDiagram
    participant CA as "Certificate Authority (CA)"
    participant Alice as "Alice (MessengerClient)"
    participant Bob as "Bob (MessengerClient)"

    Note over Alice,Bob: Giai doan 1 - Khoi tao & Chung chi
    Alice->>Alice: "generate_certificate('alice') -> generate_eg()"
    Alice-->>CA: "gui cert_A = {username, public_key}"
    CA-->>Bob: "cert_A + sig_A = ECDSA_Sign(sk_CA, str(cert_A))"
    Bob->>Bob: "receive_certificate(cert_A, sig_A) -> verify_with_ecdsa()"

    Bob->>Bob: "generate_certificate('bob') -> generate_eg()"
    Bob-->>CA: "gui cert_B = {username, public_key}"
    CA-->>Alice: "cert_B + sig_B = ECDSA_Sign(sk_CA, str(cert_B))"
    Alice->>Alice: "receive_certificate(cert_B, sig_B) -> verify_with_ecdsa()"

    Note over Alice,Bob: Giai doan 2 - Thiet lap khoa chung tinh (khi nhan tin lan dau)
    Alice->>Alice: "rk_0 = compute_dh(sk_A, pk_B)"
    Alice->>Alice: "mk = hmac_to_aes_key(rk_0, 'v0-msg-key')"
    Alice->>Alice: "receiver_iv = gen_random_salt(16)"
    Alice->>Alice: "header = {'receiver_iv': receiver_iv}"
    Alice->>Alice: "ct = encrypt_with_gcm(mk, plaintext, receiver_iv)"
    Alice->>Bob: "gui (header, ct)"

    Bob->>Bob: "rk_0 = compute_dh(sk_B, pk_A)  [trung rk_0 cua Alice]"
    Bob->>Bob: "mk = hmac_to_aes_key(rk_0, 'v0-msg-key')"
    Bob->>Bob: "plaintext = decrypt_with_gcm(mk, ct, header['receiver_iv'])"
```

---

## 2. Nền tảng thuật toán mật mã ẩn sau 7 hàm của `lib.py` dùng trong `v0`

`v0` chỉ import **7 trên 9** hàm công khai mà `messenger.py` gốc cung cấp (chưa dùng `hmac_to_hmac_key` và `hkdf` — hai hàm này dành cho ratcheting ở `v2`/`v3`, và chưa dùng `gov_encryption_data_str` — dành cho `v1`).

| Hàm trong `lib.py` | Thuật toán thực sự bên dưới | Đầu vào → Đầu ra | Vai trò trong `v0` |
| :--- | :--- | :--- | :--- |
| `generate_eg()` | ECC trên đường cong **NIST P-384** (`ECC.generate(curve="P-384")`), xuất chuẩn DER | `()` → `{"public": bytes, "private": bytes}` | Sinh cặp khóa định danh dài hạn (identity key pair) cho client. |
| `verify_with_ecdsa()` | **ECDSA (FIPS 186-3)** với băm **SHA-384** trên P-384 | `(pub_key, message_str, sig)` → `bool` | Xác thực chữ ký của CA lên `str(certificate)` để chống giả mạo khóa (MITM). |
| `compute_dh()` | **ECDH** trên P-384 + dẫn xuất **HKDF-SHA256** (`key_len=32`, `salt=b"nonce"`) | `(my_priv, their_pub)` → `bytes` (32B) | Tính khóa bí mật chung tĩnh `rk_0` mà không gửi khóa bí mật qua mạng. |
| `hmac_to_aes_key()` | **HMAC-SHA256** | `(key_bytes, data_str)` → `bytes` (32B = 256-bit) | Dẫn xuất khóa AES-256 `mk` từ `rk_0` (tách miền khóa theo nhãn `"v0-msg-key"`). |
| `gen_random_salt(16)` | `Crypto.Random.get_random_bytes(16)` (CSPRNG của hệ điều hành) | `(16)` → `bytes` (16B) | Sinh IV/nonce ngẫu nhiên mới cho mỗi lần mã hóa AES-GCM. |
| `encrypt_with_gcm()` | **AES-256-GCM** (Authenticated Encryption) | `(key, plaintext, iv, aad="")` → `(ciphertext, tag)` | Mã hóa nội dung tin nhắn và gắn nhãn xác thực `tag` 16 byte. |
| `decrypt_with_gcm()` | **AES-256-GCM** (`decrypt_and_verify`) | `(key, (ct, tag), iv, aad="")` → `str` | Kiểm tra `tag` trước; nếu hợp lệ mới giải mã UTF-8 về bản rõ. |

### 2.1. Hiểu sâu 5 cơ chế toán học & mật mã cốt lõi

1. **Tại sao `generate_eg()` được gọi là "ElGamal" nhưng bên dưới lại dùng ECC P-384?**
   - Trong đề bài CS 255 / IT4010E, ElGamal trên nhóm đường cong Elliptic có cấu trúc toán học tương đương với ECDH (khóa bí mật là số nguyên $s$, khóa công khai là điểm $s \cdot G$, thường được ký hiệu kiểu nhân là $g^s$).
   - Đường cong **NIST P-384** cung cấp mức bảo mật xấp xỉ ~192-bit (cao hơn chuẩn 128-bit thông thường). Cả hai khóa được xuất dạng nhị phân **DER** để dễ lưu trong `dict` và so sánh bằng `bytes`.

2. **Tại sao `verify_with_ecdsa()` lại chống được tấn công Man-in-the-Middle (MITM)?**
   - Phép trao đổi khóa Diffie-Hellman thuần túy **không có tính xác thực danh tính**: nếu kẻ tấn công Mallory đứng giữa tráo khóa công khai của Bob bằng khóa của Mallory, Alice sẽ tính bí mật chung với Mallory mà không hề hay biết.
   - Khi CA (bên thứ ba tin cậy) dùng khóa bí mật `ca_priv` ký lên chuỗi `str(certificate)` chứa cả `"username"` và `"public_key"`, mọi sự thay đổi dù chỉ 1 ký tự (đổi tên hoặc đổi khóa công khai) đều làm `verify_with_ecdsa(ca_pub, ...)` trả về `False`.

3. **Tính giao hoán của `compute_dh()` (ECDH + HKDF)**
   - Gọi khóa bí mật của Alice là $s_A$, công khai là $g^{s_A}$; khóa bí mật của Bob là $s_B$, công khai là $g^{s_B}$.
   - Alice tính: `compute_dh(s_A, g^{s_B})` $\rightarrow$ điểm chung $g^{s_A s_B}$.
   - Bob tính: `compute_dh(s_B, g^{s_A})` $\rightarrow$ điểm chung $g^{s_B s_A} = g^{s_A s_B}$.
   - Sau đó `lib.py` đưa tọa độ điểm chung qua `HKDF(key_len=32, salt=b"nonce", hashmod=SHA256)` để phân bố đều bit ngẫu nhiên và luôn trả về đúng **32 byte** (256-bit).
   - **Lưu ý trong `lib.py` (L134)**: không được truyền `my_private_key` và `their_public_key` sinh ra từ cùng một lần gọi `generate_eg()`.

4. **Tách miền khóa (Domain Separation) với `hmac_to_aes_key()`**
   - Không bao giờ dùng trực tiếp khóa gốc `rk_0` (dùng để sinh khóa con) làm khóa mã hóa dữ liệu AES.
   - `v0` gọi `mk = hmac_to_aes_key(rk_0, "v0-msg-key")`. Nhờ tính chất PRF (Pseudorandom Function) của HMAC-SHA256, `mk` có độ dài 32 byte phù hợp trực tiếp cho **AES-256-GCM**, đồng thời về sau các mục đích khác (như khóa Chính phủ dùng `gov_encryption_data_str = "AES-GENERATION"`) sẽ dùng chuỗi nhãn khác để đảm bảo hai khóa không bao giờ trùng nhau.

5. **Tại sao IV/nonce của AES-GCM bắt buộc phải sinh mới ở mỗi tin nhắn?**
   - AES-GCM mã hóa dữ liệu bằng chế độ đếm **CTR** (tạo dòng khóa keystream rồi XOR với bản rõ: $c = m \oplus \text{keystream}(mk, iv)$) kết hợp xác thực **GHASH**.
   - Đặc biệt trong **`v0`**, khóa `mk` **không đổi** xuyên suốt cả cuộc hội thoại! Nếu tái sử dụng cùng một `iv`:
     - **Lộ nội dung**: $c_1 \oplus c_2 = (m_1 \oplus KS) \oplus (m_2 \oplus KS) = m_1 \oplus m_2$ (bài toán *two-time pad*).
     - **Mất toàn vẹn**: Kẻ tấn công có thể khôi phục khóa xác thực GHASH $H$ và giả mạo `tag` hợp lệ cho bản tin bất kỳ (*Forbidden Attack*).
   - Vì vậy, gọi `receiver_iv = gen_random_salt()` (16 byte ngẫu nhiên = 128-bit) cho **mọi tin nhắn** giúp xác suất trùng nonce trên cùng khóa `mk` nhỏ đến mức không thể xảy ra trong thực tế (giới hạn sinh nhật xấp xỉ $2^{64}$ tin nhắn).

---

## 3. Giải phẫu chi tiết từng phần & từng dòng code của `messenger.py` (`v0`)

Toàn bộ file [messenger.py](../starter-code/project2/src/messenger.py) ở `tag: v0` dài **128 dòng**, chỉ có class `MessengerClient` gồm `__init__` và **đúng 4 phương thức gốc**.

### 3.1. Phần Import (`L12-L20`)

```python
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    encrypt_with_gcm,
    decrypt_with_gcm,
)
```

- **Tại sao không import `PyCryptodome`?** Tuân thủ Rule 3.4 của đề bài: mọi thao tác mật mã phải đi qua lớp trừu tượng `lib.py`.
- **Tại sao không import `hmac_to_hmac_key`, `hkdf`, `gov_encryption_data_str`?** Ở `v0` chưa sử dụng các hàm đó; chỉ import đúng những gì cần để code sạch và phản ánh đúng phạm vi Mục 3.1.

---

### 3.2. Hàm khởi tạo `__init__` (`L24-L35`)

```python
def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
    self.ca_public_key = cert_authority_public_key
    self.gov_public_key = gov_public_key
    self.conns = {}  # data for each active connection
    self.certs = {}  # certificates of other users
    self.username = None
    self.identity_key = None
```

| Thuộc tính | Kiểu dữ liệu | Ý nghĩa |
| :--- | :--- | :--- |
| `self.ca_public_key` | `bytes` (DER) | Khóa công khai ECDSA của CA, dùng để kiểm tra chữ ký chứng chỉ của người khác. |
| `self.gov_public_key` | `bytes` (DER) | Khóa công khai P-384 của Chính phủ. Ở `v0` **được lưu giữ theo đúng chữ ký `__init__`** nhưng chưa sử dụng (sẽ dùng ở `v1`). |
| `self.conns` | `dict[str, dict]` | Bảng lưu trạng thái phiên mã hóa cho từng liên hệ (`name -> {"rk": bytes}`). |
| `self.certs` | `dict[str, bytes]` | Bảng ánh xạ `username -> public_key` của các đối tác đã qua xác thực CA. |
| `self.username` | `str \| None` | Tên người dùng của chính client này, được gán khi gọi `generate_certificate`. |
| `self.identity_key` | `dict \| None` | Cặp khóa `{"public": bytes, "private": bytes}` của chính client này. |

- **Nếu thiếu `self.identity_key`**: Sau khi `generate_certificate` kết thúc, biến cục bộ `key_pair` chứa khóa bí mật `private` sẽ bị thu hồi khỏi bộ nhớ → client không còn khóa bí mật để gọi `compute_dh` trong `send_message`/`receive_message`.

---

### 3.3. `generate_certificate(self, username)` (`L37-L55`)

```python
def generate_certificate(self, username: str) -> dict:
    key_pair = generate_eg()
    self.username = username
    self.identity_key = key_pair
    certificate = {
        "username": username,
        "public_key": key_pair["public"],
    }
    return certificate
```

- **Giải thích từng dòng**:
  - `L48`: Gọi `generate_eg()` để tạo cặp khóa P-384 mới.
  - `L49-L50`: Lưu `username` và toàn bộ `key_pair` (bao gồm `private`) vào bên trong đối tượng `self`.
  - `L51-L54`: Đóng gói chứng chỉ chỉ gồm `"username"` (tên trường bắt buộc theo Mục 3.1) và `"public_key"` (khóa công khai dạng `bytes` DER).
  - `L55`: Trả về `certificate` để CA ký và phân phối cho người dùng khác.
- **Nếu làm sai phần này thì sao?**
  - *Đưa `"private"` vào `certificate`* (lỗi thường gặp khi sửa nhầm starter code): Bất kỳ ai nhận được chứng chỉ đều đọc được khóa bí mật của bạn → toàn bộ hệ thống E2EE sụp đổ hoàn toàn.
  - *Đổi tên khóa `"username"` thành `"name"` hoặc `"user"`*: Vi phạm đặc tả Mục 3.1, phá vỡ hàm kiểm tra/lưu chứng chỉ theo tên.

---

### 3.4. `receive_certificate(self, certificate, signature)` (`L57-L78`)

```python
def receive_certificate(self, certificate: dict, signature: bytes) -> None:
    if (
        not isinstance(certificate, dict)
        or "username" not in certificate
        or "public_key" not in certificate
    ):
        raise ValueError("Tampering detected!")

    if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
        raise ValueError("Tampering detected!")

    self.certs[certificate["username"]] = certificate["public_key"]
```

- **Giải thích từng dòng**:
  - `L67-L72`: Kiểm tra hợp lệ cấu trúc (schema validation). Nếu kẻ tấn công gửi đối tượng không phải `dict` hoặc thiếu `"username"` / `"public_key"`, chặn ngay bằng `ValueError("Tampering detected!")` thay vì để xảy ra `KeyError` hay `TypeError` khó kiểm soát.
  - `L74-L75`: Kiểm tra chữ ký ECDSA của CA trên chuỗi `str(certificate)`.
    - **Tại sao là `str(certificate)`?** Vì trong [test_messenger.py](../starter-code/project2/tests/test_messenger.py#L26-L27), hàm `stringify_cert(cert)` trả về đúng `str(cert)`, và chữ ký được ký trên chuỗi đó (`sign_with_ecdsa(ca_priv, stringify_cert(cert))`).
    - **Tại sao phải raise đúng `ValueError("Tampering detected!")`?** Vì `test_06_invalid_certificates_are_rejected` ([test_messenger.py](../starter-code/project2/tests/test_messenger.py#L139-L141)) kiểm tra chính xác cả kiểu `ValueError` lẫn nội dung chuỗi `"Tampering detected!"`.
  - `L77`: **Chỉ lưu vào `self.certs` sau khi chữ ký đã hợp lệ**.
- **Nếu làm sai phần này thì sao?**
  - *Bỏ qua `verify_with_ecdsa`*: Dính tấn công MITM — Mallory gửi cert giả `"bob"` kèm khóa công khai của Mallory và đọc trộm mọi tin nhắn.
  - *Lưu `self.certs[...]` trước khi xác thực*: Dù hàm raise lỗi, chứng chỉ thật của Bob vẫn bị ghi đè bằng chứng chỉ giả (lỗi làm bẩn trạng thái — state poisoning).

---

### 3.5. `send_message(self, name, plaintext)` (`L80-L102`)

```python
def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
    if self.identity_key is None or name not in self.certs:
        raise ValueError("Missing identity or peer certificate!")

    if name not in self.conns:
        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
        self.conns[name] = {"rk": rk_0}

    mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
    receiver_iv = gen_random_salt()
    header = {"receiver_iv": receiver_iv}
    ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv)
    return header, ciphertext
```

- **Giải thích từng dòng**:
  - `L91-L92`: Đảm bảo client đã gọi `generate_certificate` và đã xác thực chứng chỉ của người nhận `name`.
  - `L94-L96`: **Khởi tạo phiên lười (lazy session initialization)**: Chỉ tính `compute_dh` đúng 1 lần khi hai bên bắt đầu liên lạc lần đầu, rồi lưu `rk_0` vào `self.conns[name]`. Các tin nhắn sau dùng lại `self.conns[name]["rk"]`.
  - `L98`: Dẫn xuất khóa AES-256 `mk` từ `rk` với chuỗi nhãn `"v0-msg-key"`.
  - `L99-L100`: Sinh ngẫu nhiên `receiver_iv` (16 byte) và đặt vào `header` dạng `{"receiver_iv": receiver_iv}` để bên nhận biết IV nào đã dùng khi giải mã.
  - `L101`: Gọi `encrypt_with_gcm(mk, plaintext, receiver_iv)`. Vì không truyền tham số thứ 4, `authenticated_data` mặc định là `""` (cố tình để dành Mục 3.2 cho `v1`). Kết quả `ciphertext` là tuple `(ct_bytes, tag_bytes)`.
  - `L102`: Trả về `(header, ciphertext)`.
- **Nếu làm sai phần này thì sao?**
  - *Dùng chung 1 biến `self.rk` thay vì `self.conns[name]`*: Tin nhắn gửi cho Claire sẽ dùng nhầm khóa của Bob (fail `test_12` → `test_15`).
  - *Không sinh mới `receiver_iv` ở mỗi lần gửi*: Vì `mk` không đổi trong `v0`, gửi 2 tin nhắn sẽ tái sử dụng nonce AES-GCM — lỗi bảo mật cực kỳ nghiêm trọng.
  - *Không trả `receiver_iv` trong `header`*: Bên nhận không biết nonce để khởi tạo AES-GCM, không thể giải mã được tin nhắn.

---

### 3.6. `receive_message(self, name, message)` (`L104-L128`)

```python
def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
    if self.identity_key is None or name not in self.certs:
        raise ValueError("Missing identity or peer certificate!")

    if name not in self.conns:
        rk_0 = compute_dh(self.identity_key["private"], self.certs[name])
        self.conns[name] = {"rk": rk_0}

    header, ciphertext = message
    if not isinstance(header, dict) or "receiver_iv" not in header:
        raise ValueError("Malformed message header!")

    mk = hmac_to_aes_key(self.conns[name]["rk"], "v0-msg-key")
    plaintext = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"])
    return plaintext
```

- **Giải thích từng dòng**:
  - `L115-L119`: Giống hệt logic kiểm tra và khởi tạo phiên ở `send_message`. Dù Bob là người **gửi trước** hay **nhận trước** (`test_14`), `self.conns["alice"]["rk"]` đều tính ra cùng một giá trị `rk_0`.
  - `L121-L123`: Tách gói `message = (header, ciphertext)` và kiểm tra `header` có phải `dict` chứa `"receiver_iv"` không.
  - `L125`: Tái tạo đúng khóa `mk` từ `self.conns[name]["rk"]` và nhãn `"v0-msg-key"`.
  - `L126-L127`: Gọi `decrypt_with_gcm(mk, ciphertext, header["receiver_iv"])`. Bên trong `PyCryptodome`, hàm `decrypt_and_verify` kiểm tra `tag`: nếu sai khóa (ví dụ gửi nhầm người nhận), bản mã bị sửa, hoặc `receiver_iv` bị sửa thì sẽ raise `ValueError: MAC check failed`.
- **Nếu làm sai phần này thì sao?**
  - *Bỏ kiểm tra `"receiver_iv" in header`*: Gói tin lỗi sẽ văng `KeyError` thay vì lỗi `ValueError("Malformed message header!")` rõ ràng.
  - *Không bắt buộc dùng chung nhãn `"v0-msg-key"` với `send_message`*: Hai bên sẽ dẫn xuất hai khóa AES khác nhau và giải mã luôn báo `MAC check failed`.

> [!NOTE]
> **Tại sao trong `v0`, đoạn `if name not in self.conns:` bị lặp ở cả `send_message` và `receive_message`?**
> Đây là sự đánh đổi có chủ ý để giữ `MessengerClient` **đúng 4 phương thức gốc** theo yêu cầu của `v0` (không thêm helper method). Ở các phiên bản sau khi giao thức phức tạp hơn (`v1` thêm Gov Escrow, `v3` thêm DH Ratchet), ta mới tách các helper nội bộ gọn gàng như `_encrypt_key_for_gov`, `_kdf_rk`, `_kdf_ck`.

---

## 4. Cấu trúc dữ liệu & Vòng đời trạng thái trong bộ nhớ

Theo dõi trạng thái nội bộ của **Alice** và **Bob** qua một kịch bản thực tế:

| Bước thực hiện | `alice.certs` | `alice.conns` | `bob.certs` | `bob.conns` |
| :--- | :--- | :--- | :--- | :--- |
| 1. Khởi tạo `MessengerClient` | `{}` | `{}` | `{}` | `{}` |
| 2. Cả hai gọi `generate_certificate` | `{}` (`identity_key` = $K_A$) | `{}` | `{}` (`identity_key` = $K_B$) | `{}` |
| 3. Trao đổi & xác thực cert CA | `{"bob": pk_B}` | `{}` | `{"alice": pk_A}` | `{}` |
| 4. Alice gửi `"Msg 1"` cho Bob | `{"bob": pk_B}` | `{"bob": {"rk": rk_0}}` | `{"alice": pk_A}` | `{}` |
| 5. Bob nhận `"Msg 1"` từ Alice | `{"bob": pk_B}` | `{"bob": {"rk": rk_0}}` | `{"alice": pk_A}` | `{"alice": {"rk": rk_0}}` |
| 6. Alice gửi `"Msg 2"` cho Bob | `{"bob": pk_B}` | `{"bob": {"rk": rk_0}}` | `{"alice": pk_A}` | `{"alice": {"rk": rk_0}}` |
| 7. Alice chat thêm với Claire | `{"bob": pk_B, "claire": pk_C}` | `{"bob": {"rk": rk_0}, "claire": {"rk": rk_AC}}` | không đổi | không đổi |

### Nhận xét quan trọng về bộ nhớ của `v0`:
- **Độ phức tạp không gian**: $O(1)$ cho mỗi liên hệ (mỗi người chỉ lưu đúng 1 khóa 32 byte `"rk"` — không lưu lịch sử tin nhắn hay khóa cũ).
- **Nhưng** chính vì chỉ có 1 khóa `"rk"` cố định không bao giờ thay đổi hay bị xóa:
  - Không có **trạng thái tiến hóa** để phân biệt tin nhắn #1 với tin nhắn #2 → dễ bị phát lại (**Replay Attack**).
  - Bất kỳ ai trộm được `self.conns["alice"]["rk"]` ở bước 6 đều tính lại được `mk` của **tất cả tin nhắn quá khứ lẫn tương lai**.

---

## 5. Hệ thống kiểm thử & Thực nghiệm chứng minh giới hạn của `v0`

### 5.1. Tại sao cần `experiments/run_tests.py` trên Windows?

File test gốc [test_messenger.py](../starter-code/project2/tests/test_messenger.py) sử dụng decorator `@timeout_decorator.timeout(5)`. Thư viện `timeout_decorator` mặc định gọi tín hiệu POSIX `signal.SIGALRM` vốn **không tồn tại trên Windows**, gây lỗi `AttributeError: module 'signal' has no attribute 'SIGALRM'`.

Do Rule 3.4 **cấm sửa bất kỳ file nào trong `starter-code/project2/` ngoài `messenger.py`**, script [run_tests.py](../experiments/run_tests.py) giải quyết bằng cách:
1. Thay tạm `timeout_decorator.timeout` **trong bộ nhớ** bằng một wrapper dùng `concurrent.futures.ThreadPoolExecutor(max_workers=1)` có timeout 5 giây.
2. Thực thi nguyên vẹn file `test_messenger.py` bằng `runpy.run_path(...)`.

### 5.2. Kết quả chạy 18 bài test chính thức (từ [v0_output.txt](../experiments/logs/v0_output.txt))

Lệnh chạy:
```powershell
python G:\EncryptedChat\experiments\run_tests.py
```

Kết quả: **15/18 PASS** trong `0.294s` (`Failures: 1, Errors: 2`).

| Nhóm test | Trạng thái | Lý do chi tiết ở `v0` |
| :--- | :---: | :--- |
| `test_01..04` (Import cert, gửi, nhận, hội thoại 2 chiều) | **PASS** | Chứng chỉ ECDSA hợp lệ + `rk_0` chung giữa Alice và Bob + AES-GCM hoạt động đúng. |
| **`test_05_government_can_decrypt`** | **ERROR** | `gov_decrypt` kiểm tra và raise `ValueError: Header must have the fields 'v_gov', 'c_gov', and 'iv_gov'`. |
| `test_06_invalid_certificates_are_rejected` | **PASS** | `receive_certificate` xác thực ECDSA và raise đúng `ValueError("Tampering detected!")`. |
| **`test_07_message_replay_attack_detected`** | **FAIL** | `AssertionError: Exception not raised` — Bob nhận lại gói tin cũ lần 2 mà vẫn giải mã thành công vì `mk` tĩnh không đổi. |
| `test_08_alice_reject_messages_not_intended_recipient` | **PASS** | Gói Bob gửi Claire được mã hóa bằng `rk_BC`; Alice giải mã bằng `rk_AC` → sai khóa → AES-GCM raise `MAC check failed`. |
| `test_09..15` (Gửi liên tiếp, đổi lượt, nhiều đối tác đồng thời) | **PASS** | `self.conns[name]` cô lập khóa riêng theo từng người dùng; `receiver_iv` mới cho mỗi tin. |
| **`test_16_gov_can_decrypt_simultaneous_convos`** | **ERROR** | Giống `test_05`: thiếu 3 trường Chính phủ `v_gov`, `c_gov`, `iv_gov`. |
| `test_17..18` (EXTRA CREDIT: xáo trộn thứ tự tin nhắn) | **PASS*** | **Cảnh báo:** `v0` *tình cờ* pass hai bài này **chỉ vì khóa `mk` tĩnh không phụ thuộc thứ tự**, KHÔNG phải vì đã cài đặt bộ đệm `mkskipped` của Bonus 4.1! |

> [!WARNING]
> **Điểm cực hay để ghi vào Slides & nói khi Vấn đáp**: `test_17` và `test_18` pass trên `v0` là một trường hợp **Pass giả tạo về mặt bảo mật** (*trivially passing*): nếu không có ratcheting thì thứ tự nào cũng giải mã được, nhưng đồng thời cũng mất hoàn toàn chống Replay và Forward Secrecy. Khi lên `v2`/`v3` (có ratcheting), hai test này sẽ tự động lộ vấn đề cho đến khi cài đặt `mkskipped` ở `v4`!

### 5.3. Kết quả 4 thực nghiệm bảo mật trong [e01_v0_limits.py](../experiments/e01_v0_limits.py)

Lệnh chạy:
```powershell
python G:\EncryptedChat\experiments\e01_v0_limits.py
```

Kết quả thực tế (từ [v0_output.txt](../experiments/logs/v0_output.txt)): **0/4 PASS** (cả 4 đều phơi bày đúng 4 thiếu sót của `v0`):

| Mã thực nghiệm | Kịch bản kiểm chứng | Output thực tế trên `v0` | Ý nghĩa |
| :--- | :--- | :--- | :--- |
| **E01** | Government Escrow (Mục 3.3): Gọi `gov_decrypt` trên gói tin của Alice | `[FAIL] ... gov_decrypt raised ValueError: Header must have the fields 'v_gov', 'c_gov', and 'iv_gov'` | Chính phủ chưa thể giải mã vì chưa có cơ chế bọc khóa `mk` bằng ElGamal tạm `(r, g^r)`. |
| **E02** | Header Tampering AAD (Mục 3.2): Giữ nguyên `receiver_iv`, chèn thêm `tampered["attacker_note"] = "mallory"` | `[FAIL] ... accepted tampered header and returned 'Hello, Bob'` | Vì `authenticated_data` đang rỗng `""`, kẻ tấn công sửa/thêm trường trong `header` mà Bob **không hề phát hiện**. |
| **E03** | Replay Attack (Mục 2.1): Chuyển gói `"Transfer \$100"` đến Bob **2 lần** | `[FAIL] ... accepted replayed packet and returned 'Transfer $100'` | Gói tin chuyển tiền cũ có thể bị phát lại vô hạn lần. |
| **E04** | Forward Secrecy (Mục 2.1): Alice gửi 3 tin; trộm `bob.conns["alice"]` sau khi Bob đã đọc xong và thử giải mã tin #3 | `[FAIL] ... cracked past message #3 using stolen state ('Locker code: 4071')` | Lộ trạng thái hiện tại làm lộ toàn bộ lịch sử hội thoại cũ. |

> [!TIP]
> **Mẹo tinh tế trong `E02`**: Tại sao `e01_v0_limits.py` lại chèn `tampered["attacker_note"] = "mallory"` thay vì sửa `receiver_iv`?
> Vì dù `v0` chưa có AAD, AES-GCM vốn dĩ **đã sử dụng `receiver_iv` làm nonce** nên nếu sửa `receiver_iv` thì phép giải mã vẫn thất bại. Phải sửa một trường trong `header` **không phải `receiver_iv`** mới chứng minh được một cách trung thực rằng `header` chưa được đưa vào `authenticated_data`!

---

## 6. Bốn lỗ hổng cố hữu của `v0` & Lộ trình nâng cấp sang `v1 → v5`

| Phiên bản | Tính năng bổ sung | Vấn đề của phiên bản trước được giải quyết | Dự kiến Test & Thực nghiệm |
| :--- | :--- | :--- | :--- |
| **`v0` (hiện tại)** | 4 hàm gốc (Mục 3.1), CA ECDSA, ECDH tĩnh `rk_0`, AES-GCM + IV mới | Nền tảng giao tiếp E2EE cơ bản chạy được | **15/18** test; `E01..E04`: **0/4** |
| **`v1`** | Thêm **Header AAD** (`authenticated_data=str(header)`, Mục 3.2) & **Government Access** (`v_gov`, `c_gov`, `iv_gov`, Mục 3.3) | Sửa lỗi **E01** (Chính phủ đọc được tin) và **E02** (chống sửa/chèn trường `header`) | **17/18** test (`test_05`, `test_16` pass) |
| **`v2`** | Thêm **Symmetric Ratchet** (`ck → mk, ck'`, Mục 2.1), xóa `ck` và `mk` cũ ngay sau khi dùng | Sửa lỗi **E03** / `test_07` (chống Replay) và **E04** (đạt Forward Secrecy) | **18/18** test (tuần tự); vẫn thiếu Break-in Recovery |
| **`v3`** | Thêm **DH Ratchet** (xoay cặp khóa P-384 mới mỗi lượt đổi chiều, Mục 2.2 & 2.3) | Đạt **Break-in Recovery** (Post-Compromise Security): trộm khóa tạm thời vẫn bị khóa ra ngoài sau 1 lượt trao đổi mới | **18/18** test + vượt bài test Break-in Recovery |
| **`v4`** | Thêm `n`, `pn` và bảng `mkskipped` (Bonus Mục 4.1) | Hỗ trợ tin nhắn mất, đến trễ, đảo thứ tự **xuyên qua bước xoay khóa DH** | **18/18** test + True Out-of-Order |
| **`v5`** | Cập nhật trạng thái nguyên tử (Atomic State Rollback) + giới hạn `MAX_SKIP` $O(1)$ + kiểm tra khóa phản xạ | Chống gói tin giả làm hỏng phiên & chống tấn công DoS `n` cực lớn làm tràn RAM | Bộ nhớ $O(1)$ + an toàn trước gói tin độc hại |

---

## 7. Bộ 7 câu hỏi tự kiểm tra cho buổi Vấn đáp (Oral Defense — 50% điểm)

1. **Hỏi:** *Trong `v0`, nếu Alice gửi câu `"Hello"` hai lần liên tiếp cho Bob thì hai bản mã `ciphertext` có giống nhau không? Tại sao?*
   - **Đáp:** **Khác nhau hoàn toàn.** Dù khóa `mk` chưa đổi, mỗi lần gọi `send_message` đều tạo một `receiver_iv = gen_random_salt()` (16 byte ngẫu nhiên) mới cho chế độ AES-GCM/CTR, nên keystream và `tag` của hai bản mã hoàn toàn khác nhau.

2. **Hỏi:** *Trong `v0`, tại sao `test_08` (Alice từ chối tin nhắn Bob gửi cho Claire) lại pass dù không có chữ ký riêng trên từng tin nhắn?*
   - **Đáp:** Vì Alice giải mã bằng khóa `rk_AC = compute_dh(sk_A, pk_C)`, còn Bob mã hóa bằng khóa `rk_BC = compute_dh(sk_B, pk_C)`. Hai khóa AES `mk` khác nhau khiến nhãn xác thực `tag` của AES-GCM không khớp và `decrypt_with_gcm` raise `ValueError: MAC check failed`.

3. **Hỏi:** *Ở `v0`, nếu kẻ tấn công đổi 1 byte trong `header["receiver_iv"]` thì `receive_message` có báo lỗi không? Nếu có thì tại sao `E02` vẫn báo `FAIL`?*
   - **Đáp:** Có báo lỗi, vì `receiver_iv` được truyền trực tiếp làm `nonce` của AES-GCM nên đổi IV làm sai keystream và `tag`. Tuy nhiên **`header` chưa được đưa vào `authenticated_data` (AAD)**, nên khi `E02` thêm trường `attacker_note = "mallory"` (giữ nguyên `receiver_iv`), `tag` vẫn hợp lệ và Alice/Bob chấp nhận gói tin đã bị chỉnh sửa.

4. **Hỏi:** *Vì sao ở `receive_certificate`, ta bắt buộc phải truyền `str(certificate)` vào `verify_with_ecdsa` và phải raise đúng `ValueError("Tampering detected!")`?*
   - **Đáp:** Vì hàm `stringify_cert` trong `test_messenger.py` dùng `str(cert)` để ký, nên xác thực phải khớp từng ký tự với chuỗi lúc ký. Đồng thời `test_06` kiểm tra chính xác kiểu ngoại lệ `ValueError` và thông điệp `"Tampering detected!"`.

5. **Hỏi:** *Tại sao `test_17` và `test_18` (xáo trộn tin nhắn — Bonus) lại pass trên `v0` dù ta chưa viết `mkskipped`?*
   - **Đáp:** Do `v0` dùng một khóa `mk` tĩnh duy nhất không phụ thuộc vào số thứ tự hay chiều hội thoại nên giải mã theo thứ tự nào cũng đúng — đây là **kết quả pass tầm thường**, đồng thời chính là nguyên nhân làm hỏng bảo mật (`test_07`, `E03`, `E04`).

6. **Hỏi:** *Nếu đặt nhầm `key_pair["private"]` vào `certificate` trả về từ `generate_certificate` thì điều gì xảy ra?*
   - **Đáp:** Mọi người nhận chứng chỉ đều có khóa bí mật $s_A$ của Alice và có thể tự tính `rk_0 = compute_dh(s_A, pk_B)` để giải mã mọi cuộc trò chuyện của Alice cũng như giả mạo Alice gửi tin cho bất kỳ ai.

7. **Hỏi:** *Vì sao `v0` không đạt Forward Secrecy dù hàm `hmac_to_aes_key` (HMAC-SHA256) là hàm một chiều?*
   - **Đáp:** Vì tính một chiều chỉ ngăn kẻ tấn công đảo ngược từ `mk` về `rk_0`, nhưng trong `v0` client **vẫn giữ nguyên `rk_0` gốc trong `self.conns[name]`** suốt cả đời phiên chat. Khi kẻ tấn công đánh cắp bộ nhớ, hắn không cần đảo ngược `mk` mà chỉ cần tính *xuôi* lại `hmac_to_aes_key(rk_0, "v0-msg-key")` để giải mã toàn bộ tin nhắn cũ.

---

## Phụ lục: Các file tham chiếu chính của `v0`

- Mã nguồn `v0`: [starter-code/project2/src/messenger.py](../starter-code/project2/src/messenger.py) (128 dòng, `tag: v0` — commit `72e33db`)
- Thư viện mật mã (không sửa): [starter-code/project2/src/lib.py](../starter-code/project2/src/lib.py)
- Bộ test chính thức (không sửa): [starter-code/project2/tests/test_messenger.py](../starter-code/project2/tests/test_messenger.py)
- Runner tương thích Windows: [experiments/run_tests.py](../experiments/run_tests.py)
- Thực nghiệm giới hạn `E01–E04`: [experiments/e01_v0_limits.py](../experiments/e01_v0_limits.py)
- Output thực tế đã lưu: [experiments/logs/v0_output.txt](../experiments/logs/v0_output.txt)
