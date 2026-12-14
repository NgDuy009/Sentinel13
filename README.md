# Sentinel — Phát hiện đăng nhập bất thường và bảo vệ tài khoản

Website PHP và MySQL/MariaDB cho Đề tài 13. Sentinel lưu lịch sử đăng nhập, cảnh báo khi có dấu hiệu bất thường và cho phép người dùng hoặc quản trị viên xử lý theo quyền. Bản này dùng cho thực hành trên **localhost** với tài khoản và dữ liệu mẫu.

## Chạy trên XAMPP

Cần Apache 2.4 có hỗ trợ `.htaccess`, MySQL hoặc MariaDB và PHP từ 8.1 với `pdo_mysql`, `openssl`, `ctype`, `session`.

1. Giải nén vào `C:\xampp\htdocs\`. Kiểm tra đường dẫn `C:\xampp\htdocs\Sentinel_XAMPP\index.php` và giữ nguyên các tệp `.htaccess`.
2. Bật **Apache** và **MySQL** trong XAMPP Control Panel.
3. Mở thư mục `Sentinel_XAMPP`, chạy `BAT_DAU.bat` để kiểm tra môi trường. Nếu trình duyệt chưa mở, truy cập [http://localhost/Sentinel_XAMPP/](http://localhost/Sentinel_XAMPP/).
4. **Khi cài mới**, tạo quản trị viên đầu tiên. Tên đăng nhập dài 3–32 ký tự, dùng chữ cái a–z, số và dấu gạch dưới. Mật khẩu từ 15 ký tự. Ứng dụng tự tạo cơ sở dữ liệu và các bảng từ `private/schema.sql` nếu tài khoản MySQL có đủ quyền. Không cần nhập SQL thủ công.
5. Đăng nhập, mở **Bảo mật cá nhân** để bật xác thực hai bước và lưu mã dự phòng ở nơi riêng. Tạo người dùng mẫu trong **Tài khoản** hoặc đăng ký ở một cửa sổ riêng tư.

> **Nếu đã cài trước đó**, sao lưu cơ sở dữ liệu và thư mục dữ liệu riêng trước khi thay mã nguồn. Giữ nguyên cấu hình kết nối, đăng nhập bằng tài khoản cũ. Nếu bất ngờ thấy màn hình tạo quản trị viên, kiểm tra lại cấu hình trước khi tiếp tục.

## Cấu hình và dữ liệu

Các giá trị mặc định nằm trong `private/config.php`. Có thể thay đổi bằng biến môi trường.

| Thiết lập | Mặc định | Biến môi trường |
|---|---|---|
| Địa chỉ web | `http://localhost/Sentinel_XAMPP` | `SENTINEL_BASE_URL` |
| MySQL | `127.0.0.1`, cổng `3306` | `SENTINEL_DB_PORT` cho cổng |
| Cơ sở dữ liệu | `sentinel_v11` | `SENTINEL_DB_NAME` |
| Tài khoản khởi tạo | `root`, mật khẩu trống | `SENTINEL_DB_USER`, `SENTINEL_DB_PASS` |
| Thư mục dữ liệu riêng | `C:\xampp\sentinel-data-v11` khi cài như trên | `SENTINEL_VAULT` |

Sau khi cài, chạy `GIOI_HAN_MYSQL.bat` và chọn **Y** để cấp tài khoản MySQL riêng cho website. Bước này cần quyền tạo người dùng và cấp quyền MySQL. Nếu đã có `runtime.json`, công cụ giữ nguyên cấu hình đó.

Giữ thư mục dữ liệu riêng ngoài `htdocs` và cho phép Apache ghi vào đó. Khi sao lưu, giữ đúng cặp cơ sở dữ liệu và khóa `mfa.key` nếu đã bật xác thực hai bước. Giữ kín cả `runtime.json` nếu có. Không đưa khóa, thông tin kết nối hoặc thư thử nghiệm vào gói nộp.

## Sử dụng theo vai trò

- **Người dùng** mở **Lịch sử** để đối chiếu thời gian, IP và trình duyệt. Trong **Cảnh báo → Cần xác nhận**, chọn **Đây là tôi** hoặc **Không phải tôi**. Thao tác báo cáo gửi thông tin đến quản trị viên. Để ngắt phiên lạ, vào **Bảo mật** và chọn **Thu hồi phiên**.
- **Quản trị viên** mở **Tổng quan → Ưu tiên xử lý**, xem diễn biến, đối chiếu lịch sử rồi ghi kết luận. Trong **Tài khoản → Chi tiết**, chọn **Xác nhận quyền** để thao tác với tài khoản. Quyền nâng cao có hiệu lực 5 phút. Kiểm tra các thay đổi ở **Nhật ký quản trị**.

**Tạm khóa** chặn đăng nhập mới và giữ các phiên hợp lệ. **Khóa khẩn cấp** đồng thời thu hồi mọi phiên của người dùng và yêu cầu ghi lý do. Mở khóa không khôi phục phiên đã thu hồi.

## Quy tắc mặc định

| Dấu hiệu | Hệ thống xử lý |
|---|---|
| Sai mật khẩu 4 lần trên cùng tài khoản trong 10 phút | Cảnh báo sắp khóa |
| Sai lần thứ 5 trong cùng khoảng theo dõi | Tạm khóa 15 phút, tự hết hạn |
| Một IP vượt 30 yêu cầu đăng nhập trong 60 giây | Từ chối yêu cầu vượt ngưỡng với HTTP 429 và thời gian chờ |
| Sai 5 mã xác thực bước hai trong 5 phút khi đăng nhập | Tạm dừng bước hai 5 phút |
| Một tài khoản đăng nhập sai từ ít nhất 3 IP trong chuỗi lỗi | Cảnh báo nhiều nguồn |
| Một IP đăng nhập sai với ít nhất 10 tên khác nhau trong 5 phút | Cảnh báo quản trị, có thể chặn IP 60 giây nếu tiếp diễn |
| IP hoặc trình duyệt mới sau khi đã có lịch sử | Ghi nhận để chủ tài khoản kiểm tra |

Đăng nhập thành công đặt lại chuỗi sai mật khẩu. Xem các ngưỡng đang áp dụng trong **Chính sách bảo vệ**. Khi bật tự động, tab đang hiển thị kiểm tra thay đổi khoảng 3 giây một lần.

## Kiểm tra và xử lý sự cố

- **Thử quy tắc** bằng **Chính sách bảo vệ → Phòng mô phỏng**. Các tình huống dùng dữ liệu giả lập, không ghi thêm vào lịch sử đăng nhập.
- **Kiểm thử mã nguồn** bằng `RUN_TESTS.bat` khi MySQL đang chạy. Bộ kiểm thử trong `tests/` dùng PHP dòng lệnh. Phần tích hợp cần quyền tạo và xóa cơ sở dữ liệu thử riêng.
- **Xem thư xác minh và khôi phục** bằng `OPEN_LOCAL_MAILBOX.bat`. Chế độ mặc định lưu thư trên máy, không gửi qua Internet.
- **Lỗi kết nối** thường liên quan đến dịch vụ MySQL, cổng hoặc tài khoản kết nối. Kiểm tra lại các giá trị ở trên rồi chạy `BAT_DAU.bat`.
- **Kiểm tra quyền truy cập** trên máy cài đặt. Nếu trình duyệt đọc được nội dung `private/schema.sql`, dừng ứng dụng và kiểm tra `.htaccess` cùng cấu hình `AllowOverride` của Apache.
