# API Watcher

## Chương trình này làm gì?

Đây là một **proxy** chen vào giữa trình duyệt và server. Hình dung trong Chrome DevTools có tab Network, và bạn có một con bot ngồi canh tab đó:

```
Trình duyệt  ──►  Proxy (chương trình này)  ──►  Server API
              ◄──                            ◄──
```

1. Mỗi request đi qua, proxy kiểm tra URL có khớp **rule** bạn khai báo không (ví dụ URL chứa /api/users).
2. Nếu khớp, **lần đầu tiên** nó lưu response JSON ra file, gọi là **bản gốc (origin)**.
3. **Những lần sau**, nó so response mới với bản gốc. Nếu khác nhau, nó ghi ra `file *_diff.json` và hiện thông báo (toast) trên desktop.

> 🎯 **Mục đích:** là phát hiện khi nào API âm thầm thay đổi dữ liệu.

## Hướng dẫn chạy dự án (macOS)

### Yêu cầu

- Go **1.27.4** trở lên (theo `go.mod`). Kiểm tra bằng lệnh `go version`.

### Bước 1: Tải thư viện (chỉ cần chạy 1 lần đầu)

```bash
go mod tidy
```

### Bước 2: Chạy proxy

- **Chạy mặc định** (đọc `rules.json`, mở proxy tại `http://127.0.0.1:8888`):

```bash
go run .
```

- **Chạy kèm cờ CLI tuỳ chọn** (gõ `go run . -h` để xem toàn bộ cờ):

```bash
go run . -addr 127.0.0.1:8888 -watch "/api/orders=./output/orders.json" -ignore-keys "timestamp,requestId"
```

### Bước 3: Tin tưởng chứng chỉ `ca.crt` (chỉ cần làm 1 lần để bắt API `https://`)

> ⚠️ **Lưu ý bảo mật:** `ca.crt` là chứng chỉ CA mặc định của thư viện goproxy, và **khoá riêng (private key) của nó được công khai** trong mã nguồn goproxy. Khi đã tin tưởng chứng chỉ này, bất kỳ ai có khoá đó đều có thể giả mạo các trang HTTPS trên máy bạn. Vì vậy chỉ tin tưởng chứng chỉ khi đang dùng tool, và **xoá nó khỏi Keychain Access sau khi dùng xong**.

1. Lần chạy đầu tiên, chương trình sẽ tự tạo file `ca.crt` trong thư mục dự án.
2. Mở file chứng chỉ:

```bash
open ca.crt
```

3. Trong **Keychain Access**, click đúp chứng chỉ vừa thêm → mục **Trust** → chọn **Always Trust**.

### Bước 4: Trỏ trình duyệt đi qua Proxy `127.0.0.1:8888`

Chọn 1 trong 2 cách:

- **Chỉ áp dụng cho Chrome (khuyên dùng):** dùng extension **ZeroOmega / SwitchyOmega** trỏ HTTP & HTTPS proxy về `127.0.0.1:8888`, hoặc mở Chrome bằng lệnh dưới đây. Lệnh này mở một profile Chrome riêng, nên vẫn chạy đúng khi Chrome đang mở sẵn (nếu không có `--user-data-dir`, Chrome đang chạy sẽ bỏ qua cờ `--proxy-server`):

```bash
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome --proxy-server="http://127.0.0.1:8888" --user-data-dir=/tmp/chrome-proxy
```

- **Áp dụng toàn máy:** **System Settings → Network → Wi-Fi → Details → Proxies** → bật **Web Proxy (HTTP)** và **Secure Web Proxy (HTTPS)** với server `127.0.0.1`, port `8888`.
  - Khi bật cách này, **mọi ứng dụng** trên máy đều đi qua proxy và bị giải mã HTTPS, nên một số app có thể lỗi kết nối.
  - Nhớ **tắt 2 mục proxy này sau khi dùng xong**, nếu không thì khi tắt tool, cả máy sẽ mất mạng.

> 💡 Nhấn `Ctrl + C` ở terminal để dừng proxy. Kết quả JSON và file `*_diff.json` sẽ được lưu trong thư mục `./output`.

## Dành cho người đóng góp code

Repo có sẵn pre-commit hook trong thư mục `.githooks`. Hook này kiểm tra cú pháp, tự format code Go bằng `gofmt` và chạy `go vet` trước mỗi lần commit. Sau khi clone repo, chạy lệnh sau 1 lần để bật hook:

```bash
git config core.hooksPath .githooks
```
