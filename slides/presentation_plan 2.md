# The story behind our work
I have to admit that I'm pretty lazy. That's why, right after receiving the starter code and instructions, I went straight to my chatbot and asked: "What do I need to know to figure out what to write in these four functions? And if I had no AI support, how should I learn so that I could write them myself, even in the most basic way? How could I also identify what I'm missing in order to improve them further?"

## A1: prompts and AI answers, word for word
#### The first prompt: "What do I need to know to figure out what to write in these four functions? And if I had no AI support, how should I learn so that I could write them myself, even in the most basic way? How could I also identify what I'm missing in order to improve them further?"

#### AI answer: Instructions and guides to what I need

After received the answer, I started to read lib.py and messenger.py to know what exactly each function does and then I completed the first 4 functions.
However, 4 completed functions only helped passing 15/18 tests and I had to figure out what happen with the fail tests.


#### Version 0: Hoàn thành 4 phương thức gốc của starter code để Alice và Bob có thể nhắn tin mã hóa đầu cuối 
###### Số test đã pass: 15/18
###### Những việc đã giải quyết
- Chống giả mạo danh tính (MITM): có verify certificate bởi 1 bên thứ 3 bằng hàm verify_with_ecdsa()
- Mã hóa xác thực cơ bản: Dẫn khóa AES-256 "mk", sinh "receiver_iv" mới mỗi tin và mã hóa bằng encrypt_with_gcm()
- Thiết lập bí mật chung tĩnh: Khi liên lạc lần đầu với `name`, hai bên cùng tính $rk_0 = g^{s_A s_B}$ bằng compute_dh(my_priv, peer_pub)

###### Khó khăn gặp phải:
- Chính phủ không thể giải mã vì Chính phủ không phải là 1 người chat online để có thể trao đổi chứng chỉ qua lại (fail test 5, 16, E01)
- **Header** truyền dạng rõ hoàn toàn không được bản vệ toàn vẹn  (fail E02): kẻ tấn công có thể giữ nguyên receiver_iv nhưng chèn them header


#### Version 1: Bổ sung Header AAD và Government Access ( Mục 3.2 và 3.3)

###### Những việc đã giải quyết
- Giải quyết bài toàn Government bằng Ephemeral-Static ECDH + key wrapping
- Giải quyết bài toán giả mạo bằng AES-GCM Authenticated Data

###### Khó khăn
- Replay Attack (fail test 7)
- No Forward Secrecy (fail E04)

#### Version 2: Symmetric Ratchet (2.1)

###### Những thứ đã them: 
- _init_session: từ rk0 -> dung hkdf tách thành 2 chuỗi chain_a, chain_b -> phân công chiều gửi/nhận -> bỏ rk_0
- _kdf_ck(ck): dẫn xuất mk, next_ck, ghi đè xóa ck cũ

###### Khó khăn mới: 
- Break-in recovery/PCS: chép được ck_r 1 lần -> băm theo và đọc lén

#### Version 3: Full DH double ratchet (mục 2.2 và 2.3
