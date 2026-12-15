# Sentinel V15 — Phát hiện đăng nhập bất thường và bảo vệ tài khoản

Website PHP và MySQL/MariaDB cho Đề tài 13. Sentinel lưu lịch sử đăng nhập, cảnh báo khi có dấu hiệu bất thường và cho phép người dùng hoặc quản trị viên xử lý theo quyền. Bản này dùng cho thực hành trên **localhost** với tài khoản và dữ liệu mẫu.

## Nâng cấp từ bản đang dùng

1. Sao lưu mã nguồn, cơ sở dữ liệu và thư mục dữ liệu riêng ra ngoài `htdocs`. Ghi lại các thiết lập đã tùy chỉnh trong `private/config.php`.
2. Dừng Apache. Thay thư mục mã nguồn bằng `Sentinel_XAMPP` trong gói ZIP, giữ đúng một cấp thư mục dưới `htdocs`. Áp dụng lại cấu hình cũ nếu đã sửa. Giữ nguyên cơ sở dữ liệu và thư mục dữ liệu riêng. Không xóa hoặc nhập lại cơ sở dữ liệu.
3. Bật Apache và MySQL rồi chạy **`BAT_DAU.bat`** trong thư mục mới. Công cụ tạo bảng `support_requests` nếu thiếu và cấp quyền đọc, thêm, cập nhật bảng này cho tài khoản MySQL riêng đã cấu hình. Bước nâng cấp từ V14 cần tài khoản cài đặt có quyền tạo bảng và cấp quyền nếu dùng tài khoản riêng.
4. Mở [Sentinel](http://localhost/Sentinel_XAMPP/) và nhấn **Ctrl + F5**. Dùng tài khoản cũ. Nếu thấy yêu cầu tạo quản trị viên đầu tiên, hãy kiểm tra lại kết nối và tên cơ sở dữ liệu trước khi tiếp tục.

## Cài mới trên XAMPP

Cần Apache 2.4 có hỗ trợ `.htaccess`, MySQL hoặc MariaDB và PHP từ 8.1 với `pdo_mysql`, `openssl`, `ctype`, `session`.

1. Giải nén vào `C:\xampp\htdocs\`. Kiểm tra đường dẫn `C:\xampp\htdocs\Sentinel_XAMPP\index.php` và giữ nguyên các tệp `.htaccess`.
2. Bật **Apache** và **MySQL** trong XAMPP Control Panel.
3. Mở thư mục `Sentinel_XAMPP`, chạy `BAT_DAU.bat` để kiểm tra môi trường. Nếu trình duyệt chưa mở, truy cập [http://localhost/Sentinel_XAMPP/](http://localhost/Sentinel_XAMPP/).
4. **Khi cài mới**, tạo quản trị viên đầu tiên. Tên đăng nhập dài 3–32 ký tự, dùng chữ cái a–z, số và dấu gạch dưới. Mật khẩu từ 15 ký tự. Ứng dụng tự tạo cơ sở dữ liệu và các bảng từ `private/schema.sql` nếu tài khoản MySQL có đủ quyền. Không cần nhập SQL thủ công.
5. Đăng nhập, mở **Bảo mật cá nhân** để bật xác thực hai bước và lưu mã dự phòng ở nơi riêng. Tạo người dùng mẫu trong **Tài khoản** hoặc đăng ký ở một cửa sổ riêng tư.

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

## Yêu cầu hỗ trợ khi bị khóa hoặc quên mật khẩu

1. Mở **Đăng nhập → Yêu cầu hỗ trợ**. Nhập tên đăng nhập, tên hiển thị đúng như trong hồ sơ và email khôi phục nếu đã xác minh. Không gửi mật khẩu, mã 2FA hoặc giấy tờ cá nhân.
2. Chọn **Chỉ mở khóa** nếu còn nhớ mật khẩu, hoặc **Đặt mật khẩu mới và mở khóa**. Giữ trang đăng nhập ở cùng phiên trình duyệt để nhận trạng thái. Mỗi yêu cầu chờ duyệt tối đa 24 giờ.
3. Ở một hồ sơ trình duyệt khác, quản trị viên mở **Hỗ trợ truy cập → Chờ duyệt → Xác nhận quyền**. Đối chiếu thông tin với hồ sơ. Từ chối khi chưa xác minh được chủ tài khoản. Tên hiển thị trùng khớp chưa đủ chứng minh danh tính.
4. Thực hiện theo bảng dưới đây rồi xem **Lịch sử xử lý** hoặc **Nhật ký quản trị**. Yêu cầu đã quyết định được xóa phần tên và email do người gửi cung cấp.

| Tình huống | Quyết định và kết quả |
|---|---|
| Còn nhớ mật khẩu | Sau khi xác minh độc lập, quản trị viên duyệt mở khóa tạm thời. Trang đăng nhập báo đã mở khóa. Người dùng đăng nhập với mật khẩu hiện tại. |
| Quên mật khẩu, có email đã xác minh | Duyệt gửi liên kết dùng một lần đến địa chỉ đã lưu. Trong bản localhost, mở `OPEN_LOCAL_MAILBOX.bat` trên máy chủ. Thư thử nghiệm không được chuyển ra Internet. |
| Quên mật khẩu, chưa xác minh email | Trong phòng thực hành, quản trị viên xác minh trực tiếp với chủ tài khoản mẫu trước khi cấp mã. Mã chỉ hiện một lần, tự ẩn sau 60 giây. Giao riêng cho chính người đã xác minh. Người dùng chọn **Nhập mã và đặt mật khẩu**. |
| Hồ sơ không khớp hoặc tài khoản bị vô hiệu hóa, khóa vô thời hạn | Không duyệt khôi phục qua phiếu. Quản trị viên kiểm tra riêng theo chính sách truy cập. |

Mã và liên kết hết hạn sau **15 phút**. Người dùng tự đặt mật khẩu mới. Khi hoàn tất, hệ thống tự xóa khóa tạm, đặt lại bộ đếm sai, thu hồi các phiên cũ và giữ nguyên 2FA. Nếu có quyết định khóa mới, yêu cầu cấp lại trước đó sẽ mất hiệu lực. Mục **Quên mật khẩu?** riêng vẫn cho phép đặt lại qua email mà giữ nguyên trạng thái khóa.

## Theo dõi và xử lý cảnh báo

Thanh đếm trước đăng nhập phản ánh các lần thử trong phiên hiện tại. Máy chủ tính ngưỡng trên toàn tài khoản. Khi quản trị viên mở khóa sớm, trang đã phát sinh khóa ở ngưỡng 5/5 hoặc đã gửi yêu cầu mở khóa sẽ nhận thông báo tự động. Không có chức năng tra cứu công khai trạng thái tài khoản khác.

**Người dùng**

- Mở **Tổng quan** để xem tình trạng truy cập hiện tại. Đối chiếu thời gian, IP và trình duyệt trong **Lịch sử**.
- Trong **Cảnh báo → Cần xác nhận**, chọn **Đây là tôi** hoặc **Không phải tôi**. Lựa chọn thứ hai gửi báo cáo tới quản trị viên. Muốn ngắt phiên lạ, vào **Bảo mật → Thu hồi phiên**.
- Mở **Cảnh báo → Từ quản trị** để xem tiến độ xử lý, các quyết định về quyền truy cập và đánh dấu đã đọc. Nếu phiên vừa bị thu hồi, trình duyệt có thể hiện thông báo một lần khi trở về trang đăng nhập. Lịch sử thông báo vẫn có thể xem sau khi đăng nhập lại.

**Quản trị viên**

1. Mở **Cảnh báo → Cần xử lý**, chọn sự kiện và xem lịch sử liên quan. Đổi sang **Đang kiểm tra** để chủ tài khoản nhận thông báo.
2. Ghi kết luận nội bộ rồi chọn **Đã xử lý** hoặc **Cảnh báo nhầm**. Có thể mở lại khi có thông tin mới. Người dùng nhận trạng thái và mã sự kiện. Ghi chú nội bộ chỉ dành cho quản trị viên. Sửa ghi chú mà giữ nguyên trạng thái sẽ không gửi trùng.
3. Vào **Tài khoản → Chi tiết** để xem thông báo gần nhất cùng trạng thái đọc. Khi có bằng chứng khóa tự động còn hiệu lực, mục **Lần sai gây khóa** hiển thị số lần sai dẫn đến quyết định đó. Chọn **Xác nhận quyền** để thao tác trong 5 phút. Kiểm tra lại các quyết định trong **Nhật ký quản trị**.

**Đã xử lý** chỉ khép lại cảnh báo. Khóa tạm thời tự hết hạn hoặc quản trị viên chọn **Mở khóa** riêng. **Tạm khóa** chặn đăng nhập mới và giữ phiên hợp lệ. **Khóa khẩn cấp** đồng thời thu hồi mọi phiên của người dùng. Mở khóa không khôi phục phiên đã thu hồi.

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
- **Xem thư thử nghiệm** bằng `OPEN_LOCAL_MAILBOX.bat`. Ngoài thư xác minh và khôi phục, các địa chỉ đã xác minh có thể nhận thông báo bảo mật. Mặc định thư được lưu trên máy và không gửi qua Internet. Chỉ dùng địa chỉ mẫu và giới hạn người có quyền truy cập thư mục này.
- **Dọn dữ liệu cũ** sau khi sao lưu. Chạy `php tools/cleanup.php` từ thư mục dự án để xem hướng dẫn. Tham số `--apply` xóa cả yêu cầu hết hạn, nhật ký sự kiện và dữ liệu cũ theo chính sách của công cụ.
- **Lỗi kết nối** thường liên quan đến dịch vụ MySQL, cổng hoặc tài khoản kết nối. Kiểm tra lại các giá trị ở trên rồi chạy `BAT_DAU.bat`.
- **Kiểm tra quyền truy cập** trên máy cài đặt. Nếu trình duyệt đọc được nội dung `private/schema.sql`, dừng ứng dụng và kiểm tra `.htaccess` cùng cấu hình `AllowOverride` của Apache.
