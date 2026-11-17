# Hướng dẫn gán nhãn: CWE-918, tập GHSA (pip và npm)

Nhãn được gán **trước khi chạy CodeQL** trên bất kỳ snapshot nào của tập này, chỉ từ advisory, bản vá
của bên bảo trì và mã của hai commit. Tệp này nằm trong danh sách băm của giao thức.

## 1. Được dùng và không được dùng

**Được dùng:**

- gói nhãn `packets/<ca>.md`: advisory, diff bản vá, các dòng giống lời gọi gửi yêu cầu (chỉ để
  đọc nhanh, không phải nhãn);
- lệnh git chỉ đọc trên `repos/<owner>__<repo>`: `git show <commit>:<tệp>`, `git grep -n <mẫu>
  <commit>`, `git diff <cha> <bản vá>`, `git ls-tree`. Không checkout, không chạy mã của kho.

**Không được dùng:**

- công cụ phân tích nào (CodeQL, Semgrep, Bandit, ESLint, LSP, linter);
- kết quả của bất kỳ lượt quét nào (không có thư mục `runs/` lúc gán nhãn);
- mạng: không tải advisory, issue hay PR; chỉ dùng văn bản trong gói;
- nhãn của người gán khác.

## 2. Kết quả cho mỗi ca

```json
{
  "case": "<tên ca>",
  "case_label": "labeled | chưa xác định",
  "weakness_kind": "request_sink | non_http_connection | validator | other",
  "locations": [
    {
      "file": "<đường dẫn trong kho>",
      "start": 0, "end": 0,
      "pre": "Có lỗi",
      "certainty": "cao | trung bình",
      "post": "An toàn | Chưa xác định",
      "call": "<mã của lời gọi, rút gọn>",
      "evidence_advisory": "<câu trích từ advisory>",
      "evidence_patch": "<hunk hay dòng của bản vá liên quan>",
      "reasoning": "<vì sao dòng này là điểm yếu advisory nói tới>"
    }
  ],
  "notes": "<bắt buộc khi chưa xác định hay khi có điều bất thường>"
}
```

- `start`, `end`: số dòng (đếm từ 1) trên **commit trước bản vá**, của cả biểu thức lời gọi: từ dòng
  có tên hàm được gọi (`requests.get(`, `axios.get(`, `fetch(`) tới dòng có dấu đóng ngoặc.
- `pre` luôn là `Có lỗi` cho vị trí được ghi. `post` là nhãn của vị trí tương ứng trên commit bản vá.

## 3. Loại điểm yếu

- **`request_sink`:** mã trong kho gửi một yêu cầu HTTP hay tải một URL (requests, httpx, aiohttp,
  urllib, `urlopen`, `fetch`, axios, got, `http(s).get/request`, undici, superagent, needle, trình
  duyệt không giao diện như `page.goto`), và advisory cho biết đích (URL, máy, cổng hay đường dẫn) do
  kẻ tấn công điều khiển hay vượt qua được phép kiểm. Vị trí là **lời gọi thư viện thực hiện yêu cầu**
  trong mã của kho. Nếu yêu cầu đi qua một hàm bọc của dự án, ghi lời gọi thư viện bên trong hàm bọc;
  nếu bản vá chặn nhiều lời gọi khác nhau trên đường đi advisory mô tả, ghi từng lời gọi.
- **`non_http_connection`:** như trên nhưng là kết nối không phải HTTP (socket, FTP, SMTP, DNS,
  WebSocket). Ghi lời gọi kết nối.
- **`validator`:** điểm yếu là một phép kiểm sai (kiểm IP, URL, danh sách cho phép) và trong kho
  **không có** lời gọi gửi yêu cầu tới đích bị điều khiển: yêu cầu nằm ở mã của người dùng thư viện.
  Ghi vị trí là các dòng của phép kiểm mà bản vá sửa.
- **`other`:** SSRF gián tiếp, ví dụ nội dung HTML do kẻ tấn công đưa vào được một trình duyệt hay bộ
  dựng PDF tải; hay cấu hình proxy. Ghi lời gọi gây ra việc tải nếu xác định được.

Chỉ ca `request_sink` có nhãn mới vào mẫu số phát hiện. Các loại khác được báo riêng.

## 4. Mức chắc chắn và trạng thái chưa xác định

- **`cao`:** advisory nêu điểm cuối, hàm, tham số hay tệp, bản vá đổi lời gọi đó hay phép kiểm trên
  đường đi tới nó, và trên đường đi đó chỉ có lời gọi này gửi yêu cầu.
- **`trung bình`:** lời gọi được xác định bằng cách đọc mã: advisory mơ hồ, hay có nhiều lời gọi khả dĩ
  và nhãn chọn những lời gọi bản vá bảo vệ.
- **`chưa xác định`** (cho cả ca, `locations` rỗng, `notes` nêu lý do): commit không khớp advisory;
  advisory không phải SSRF phía máy chủ dù có nhãn CWE-918; không tìm được lời gọi hay phép kiểm trong
  mã của kho; hay không đủ căn cứ để chọn.

## 5. Nhãn sau bản vá

- **`An toàn`:** bản vá rõ ràng chặn đích bị điều khiển tại chính lời gọi đó: gỡ lời gọi, đích thành
  hằng hay thuộc danh sách cho phép, hoặc phép kiểm áp lên đúng giá trị được dùng để gửi yêu cầu.
- **`Chưa xác định`:** bản vá chỉ chặn một phần (một số giao thức, một số địa chỉ), phụ thuộc cấu hình
  tắt theo mặc định, chỉ thêm tùy chọn, hay không đọc được bản vá có áp lên lời gọi đó không.

## 6. Ghi chép

- Mỗi ca ghi xong là lưu ngay vào tệp kết quả của lô.
- Không đổi nhãn sau khi đã xem kết quả của bất kỳ công cụ nào. Nhãn của người gán thứ hai và cách
  giải quyết bất đồng được ghi riêng (`label-review.json`).
