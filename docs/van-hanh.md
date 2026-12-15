# Hướng dẫn vận hành

Tài liệu này dành cho người chạy ứng dụng hằng ngày: khởi động, nâng cấp, sao lưu, xử lý sự cố. Kiến
trúc nằm ở [architecture.md](architecture.md); cách làm demo nằm ở
[demo/kich-ban-trinh-dien.md](demo/kich-ban-trinh-dien.md).

## 1. Thành phần và cổng

| Service | Vai trò | Cổng trên máy (mặc định) |
|---|---|---|
| `frontend` | Nginx phục vụ giao diện, chuyển `/api/` sang `api` | `127.0.0.1:5173` (`FRONTEND_PORT`) |
| `api` | FastAPI; ghi trạng thái và kết quả, không tự quét | `127.0.0.1:8000` (`API_PORT`) |
| `worker` | Celery; chạy Semgrep, CodeQL, Bandit, ESLint (Joern nếu được dựng kèm) | không mở cổng |
| `postgres` | metadata, cảnh báo, kết quả, phiếu thẩm định | không mở cổng |
| `redis` | hàng đợi lượt quét, bản ghi worker còn sống | không mở cổng |
| `seaweedfs` | kho S3: archive mã nguồn, SARIF thô, log | không mở cổng |
| `migrate`, `storage-init` | chạy một lần rồi kết thúc `Exited (0)` | — |

Mọi cổng chỉ mở trên `127.0.0.1`. Ứng dụng không có đăng nhập, phân quyền hay TLS. Đây là công cụ cho
**một người dùng trên máy cục bộ**: không mở nó ra mạng và không dùng chung.

## 2. Khởi động

Cần Docker Desktop hoặc Docker Engine kèm Compose ≥ 2.24.4, khoảng 8 GB RAM trống cho một lượt quét
CodeQL, và khoảng 20 GB đĩa cho image.

```bash
docker compose up --build -d          # lần đầu: tải image, dựng worker kèm CodeQL đã ghim
docker compose ps -a                  # migrate, storage-init: Exited (0); các service khác: Up/healthy
curl http://127.0.0.1:8000/api/v1/health/ready
```

`/health/ready` trả `{"status":"ok"}` khi PostgreSQL, Redis, kho S3 và ít nhất một worker đều sẵn sàng.
Danh sách `workers[].tools` cho biết phiên bản từng công cụ; Joern là `null` khi worker được dựng không
có nó. Giao diện: <http://127.0.0.1:5173>. Swagger: <http://127.0.0.1:8000/api/docs>.

Dừng và chạy lại: `docker compose stop` và `docker compose start`. `docker compose down` giữ dữ liệu
(named volume). **Không** dùng `down -v`, `down --volumes` hay `docker volume prune`: các lệnh này xóa
toàn bộ dự án, lượt quét và phiếu thẩm định.

## 3. Nâng cấp một stack đang có dữ liệu

Bản `feat/app-completion` thêm hai migration, đều chỉ thêm và có downgrade:

- `0012`: bảng `unit_reviews` (phiếu thẩm định);
- `0013`: cột `source_snapshots.upload_name` và loại nguồn gốc `user_upload`.

Không dòng dữ liệu cũ nào bị sửa.

1. Ghi lại image đang chạy để quay lui:
   ```bash
   docker compose images
   docker tag security-triage-api:latest security-triage-api:pre-upgrade      # tương tự cho worker, frontend
   ```
2. Sao lưu cơ sở dữ liệu (mục 4).
3. Dựng và chạy bản mới từ thư mục mã nguồn của bản đó:
   ```bash
   docker compose up --build -d
   docker compose logs migrate                 # phải thấy "Running upgrade 0011 -> 0012" và "0012 -> 0013"
   docker compose exec api alembic current     # 0013 (head)
   docker compose exec api alembic check       # "No new upgrade operations detected."
   ```
4. Kiểm tra: `/health/ready` ok; mở trang Tổng quan, Lượt quét và Cảnh báo; mở một lượt quét cũ. Ở trang
   Tổng quan, chọn lần lượt `minimal-v0.3`, `minimal-v0.2` và **Tất cả cấu hình chuẩn**, và đối chiếu với
   `GET /api/v1/overview?profile=…` (với **Tất cả cấu hình chuẩn**:
   `?profile=minimal-v0.3&profile=minimal-v0.2`).
5. Quay lui nếu cần:
   - dừng `api`, `worker` và `frontend`;
   - chạy `docker compose run --rm migrate alembic downgrade 0011`, việc này xóa bảng phiếu thẩm định và
     tên các bản tải lên;
   - gắn lại các tag `pre-upgrade` và chạy lại.

   Nếu đã có bản tải lên, phải phục hồi bản sao lưu ở bước 2 thay vì downgrade.

## 4. Sao lưu và phục hồi

Cơ sở dữ liệu (nhất quán, chạy được khi stack đang chạy):

```bash
docker compose exec postgres pg_dump -U triage -d triage -Fc -f /tmp/triage.dump
docker compose cp postgres:/tmp/triage.dump ./triage-$(date +%Y%m%d).dump
docker compose exec postgres rm /tmp/triage.dump
```

Kho S3 (archive, SARIF, log) nằm trong volume `<project>_seaweed_data`. Sao chép khi `seaweedfs` đã
dừng:

```bash
docker compose stop seaweedfs
docker run --rm -v security-triage_seaweed_data:/from:ro -v "$PWD/backup":/to alpine cp -a /from/. /to/
docker compose start seaweedfs
```

Phục hồi vào một stack mới: chạy `postgres`, dùng `pg_restore -U triage -d triage --no-owner` với bản dump,
chép lại volume S3, rồi `docker compose up -d` (migrate tự đưa lược đồ lên head).

## 5. Chạy một stack thứ hai để thử bản mới

Có thể chạy song song stack đang dùng với một stack thử, ví dụ project `st-app`, cổng API 28000 và giao
diện 25173. Mỗi compose project có volume riêng nên hai stack không dùng chung dữ liệu. Tệp override chỉ
cần đổi cổng:

```yaml
services:
  api:
    ports: !override
      - "127.0.0.1:28000:8000"
  frontend:
    ports: !override
      - "127.0.0.1:25173:80"
```

```bash
docker compose -p st-app -f compose.yaml -f compose.st-app.yaml up --build -d
```

**Mọi lệnh cho stack thử phải có `-p st-app`.** `compose.yaml` khai báo `name: security-triage`, nên một
lệnh thiếu `-p` sẽ chạm vào stack chính và dữ liệu của nó.

## 6. Giới hạn và cấu hình

| Giới hạn | Giá trị | Ở đâu |
|---|---|---|
| ZIP tải lên | ≤ 50 MB | `MAX_ARCHIVE` (backend); Nginx cho phép 55 MB vì phần đầu multipart |
| Số tệp trong một bản mã nguồn | ≤ 20 000 | `MAX_FILES` |
| Dung lượng sau giải nén | ≤ 200 MB | `MAX_UNPACKED` |
| Thời gian xử lý một lượt quét | giới hạn mềm tính sẵn, hoặc `SCAN_TIME_LIMIT_SECONDS` | API và worker phải cùng giá trị |
| Lease của lượt quét đang chạy | `SCAN_LEASE_SECONDS`, mặc định 180 s | quá hạn → "bị gián đoạn" |

Biến môi trường chính nằm ở [README.md](../README.md#cấu-hình): `POSTGRES_PASSWORD`, `S3_ACCESS_KEY`,
`S3_SECRET_KEY`, `API_PORT`, `FRONTEND_PORT`, `SCANNER_WORKERS`, `JOERN_IMAGE`. Giá trị mặc định chỉ dành
cho máy cục bộ.

Từ 15/12/2026, cấu hình mặc định là `minimal-v0.3`, cho cả biểu mẫu và một yêu cầu API không ghi `profile`.
`minimal-v0.2` được giữ lại để tái lập thực nghiệm của đề án. Trước 15/12, yêu cầu API không ghi `profile`
chạy `command-injection-v0.1`; script cũ cần cấu hình đó phải ghi nó ra, như `experiments/diagnostics/scan_parity.py`.
So sánh hai phiên bản: [plans/app-completion-v03.md](plans/app-completion-v03.md).

## 7. Vận hành hằng ngày

- **Theo dõi:** trang **Hệ thống** cho biết API, PostgreSQL, Redis, S3, worker và công cụ của từng worker.
  Trang **Lượt quét** liệt kê mọi lượt quét và tự làm mới khi có lượt đang chạy.
- **Lượt quét treo:** lượt đang chạy mà worker chết sẽ thành "bị gián đoạn" sau tối đa
  `SCAN_LEASE_SECONDS`. Mở lượt quét và bấm **Quét lại**. Lượt đang chờ hoặc đang chạy có nút
  **Hủy lượt quét**.
- **Tải mã nguồn lên:** tab **Mã nguồn** của dự án nhận tệp ZIP hoặc một thư mục. Trình duyệt tự đóng gói
  thư mục, mặc định bỏ `node_modules/`, `.git/`, `dist/`, `build/`, môi trường ảo và cache.
  - Cùng nội dung tải lần hai sẽ trả lại bản mã nguồn cũ.
  - Mã tải lên chỉ được phân tích tĩnh, không bao giờ được chạy hay cài phụ thuộc.
- **Phiếu thẩm định:** kết luận của người rà (lỗ hổng thật, cảnh báo sai, cần xem thêm) được lưu riêng.
  - Phiếu không làm đổi kết quả phân tích, danh sách, SARIF hay báo cáo.
  - Tải phiếu ở trang lượt quét, dạng CSV (mở được bằng Excel) hoặc JSON.
- **Số liệu thống kê theo cấu hình:** trang **Tổng quan**, trang **Cảnh báo** và tab **Cảnh báo** của dự án
  có bộ lọc **Cấu hình phân tích**.
  - Mặc định là cấu hình cải tiến đang dùng `minimal-v0.3`. Chọn được `minimal-v0.2` (cấu hình thực
    nghiệm đề án) hoặc **Tất cả cấu hình chuẩn** (hai cấu hình đó).
  - Trong một cấu hình, mỗi bản mã nguồn chỉ tính lượt quét mới nhất có kết quả (hoàn tất hoặc hoàn tất
    một phần). Quét lại cùng bản mã nguồn bằng cùng cấu hình không làm số tăng.
  - Lượt quét đang chờ, đang chạy, thất bại, bị gián đoạn hoặc đã hủy được đếm ở ô **Lượt quét** nhưng không
    bao giờ được tính vào đơn vị cảnh báo.
  - **Tất cả cấu hình chuẩn** hiện bảng mỗi cấu hình một hàng. Một bản mã nguồn quét bằng hai cấu hình
    được tính một lần cho mỗi cấu hình. Vì vậy trang không cộng các cấu hình thành một tổng số đơn vị: tổng
    đó không phải số vị trí lỗi duy nhất. Cảnh báo của các cấu hình khác nhau không được hợp nhất.
  - Khi chưa đánh dấu **Hiện cấu hình nghiên cứu và thử nghiệm**, mọi con số chỉ tính `minimal-v0.3` và
    `minimal-v0.2`: các ô, bảng, số liệu tổng và danh sách đơn vị ở trang Cảnh báo. Các cấu hình khác có
    lượt quét chỉ được nêu số lượng trong một dòng; lượt quét cũ không ghi cấu hình được nêu riêng trong
    dòng đó, không bị tính là cấu hình nghiên cứu.
  - Sau khi đánh dấu, lựa chọn đó thành **Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)**: bảng có một hàng
    cho mỗi cấu hình, kể cả hàng **Lượt quét không ghi cấu hình**, và các con số gồm mọi cấu hình.
  - Các ô phân biệt **dự án**, **bản mã nguồn** (mọi bản đã lưu, kèm số bản có kết quả được tính),
    **lượt quét** và **đơn vị cảnh báo**.
  - Bấm một số là mở trang Cảnh báo với cùng cấu hình, danh sách, phạm vi và chế độ. Bộ lọc nằm trong URL
    (`profile`, `research`, `scope`), nên gửi đường dẫn là mở đúng số liệu đó.
  - Phạm vi **Mọi lượt quét có kết quả** cộng dồn cả lần quét lặp lại. Phạm vi này để xem lại lịch sử,
    không dùng làm số liệu thống kê, nên chỉ có sau khi đánh dấu **Hiện cấu hình nghiên cứu và thử nghiệm**.
    Đường dẫn có `scope=all` mà không có `research=true` được tính theo lượt quét mới nhất.
  - Đường dẫn ghi một cấu hình không tồn tại (gõ sai) hiện "Không có cấu hình phân tích tên …" và nút
    chuyển về cấu hình mặc định.
  - API tương ứng: `GET /api/v1/overview?profile=minimal-v0.3` và `GET /api/v1/units?profile=…`.
    - `profile` lặp lại được (`?profile=minimal-v0.3&profile=minimal-v0.2`): số của tập là tổng từng cấu
      hình, mỗi cấu hình vẫn tính riêng. Phản hồi ghi tập đã lọc trong `profiles`.
    - Bỏ `profile` thì mọi cấu hình được tính, kể cả lượt quét không ghi cấu hình, mỗi cấu hình riêng trong
      `by_profile`. `by_profile` luôn đủ mọi cấu hình, dù lọc thế nào.
    - Profile không tồn tại (bất kỳ tên nào trong tập) trả 404 (`Scan profile not found`), không trả 0.
  - Kết luận người rà gắn với từng lượt quét. Quét lại một bản mã nguồn thì lượt quét mới chưa có kết luận
    nào, và số "đã có kết luận" của cấu hình đó tính theo lượt quét mới. Kết luận cũ vẫn xem được ở trang
    của lượt quét cũ.
- **Cấu hình nghiên cứu và thử nghiệm:** biểu mẫu tạo lượt quét và các bộ lọc chỉ liệt kê `minimal-v0.3` và
  `minimal-v0.2`.
  - Mọi cấu hình khác (`multi-cwe-*`, `command-injection-*`, `path-traversal-*`, `minimal-v0.1`…) vẫn được
    đăng ký, API vẫn nhận và lượt quét cũ vẫn ghi đúng tên cấu hình.
  - Các cấu hình này hiện sau khi đánh dấu **Hiện cấu hình nghiên cứu và thử nghiệm**. Không cấu hình nào
    bị xóa, vì cần chúng để tái lập nghiên cứu.
- **Log:** `docker compose logs -f api worker`. Mỗi lượt quét lưu log và SARIF thô của từng công cụ trong
  kho S3; trang lượt quét liệt kê công cụ nào không hoàn tất.

## 8. Sự cố thường gặp

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| Tạo lượt quét trả 503 "scan queue (Redis) is unavailable" | Redis không chạy | `docker compose up -d redis`; lượt quét đã được ghi là thất bại, bấm Quét lại |
| `/health/ready` có `worker: missing` | worker chưa sẵn sàng hoặc đã dừng vì `check_worker` thấy phiên bản công cụ hay profile không khớp bản ghim | xem `docker compose logs worker`; dựng lại worker |
| Lượt quét "hoàn tất một phần" | một công cụ hoặc bước bằng chứng không xong | trang lượt quét nêu công cụ và các tệp nó không phân tích; kết quả của các bước còn lại vẫn đọc được |
| Tải lên bị từ chối 422 | đường dẫn tuyệt đối hoặc `..`, tệp mã hóa, quá 20 000 tệp hoặc 200 MB, không phải ZIP | đọc lý do trong hộp thoại; với thư mục lớn, bỏ bớt thư mục build hay phụ thuộc |
| Tải lên bị từ chối 413 | ZIP lớn hơn 50 MB | nén lại không kèm `node_modules`, build, dữ liệu |
| Trang trắng sau khi nâng cấp | trình duyệt giữ bản cũ | tải lại trang (Ctrl+F5) |

## 9. Kiểm thử

```bash
cd backend && uv run pytest -q                    # SQLite
docker compose -p st-app --profile test run --build --rm test   # PostgreSQL, trong Docker; luôn có -p
cd frontend && npm run check && npm run test:e2e
```

Kiểm thử trình duyệt trên stack đầy đủ: [demo/kich-ban-trinh-dien.md](demo/kich-ban-trinh-dien.md),
mục "Kiểm tra tự động".
