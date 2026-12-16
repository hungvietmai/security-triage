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

Các lệnh trên chạy trong một bản checkout và dựng **môi trường phát triển**: project `security-triage`, tên mà
`compose.yaml` khai báo. Bản trình diễn bảo vệ là một project khác (`st-defence`, mục 5), nên các lệnh này không
bao giờ chạm tới nó.

Dừng và chạy lại: `docker compose stop` và `docker compose start`. `docker compose down` giữ dữ liệu
(named volume). **Không** dùng `down -v`, `down --volumes` hay `docker volume prune`: các lệnh này xóa
toàn bộ dự án, lượt quét và phiếu thẩm định.

## 3. Nâng cấp một stack đang có dữ liệu

Bản `feat/app-completion` thêm bốn migration so với bản bảo vệ (`0011`), đều có downgrade:

- `0012`: bảng `unit_reviews` (phiếu thẩm định);
- `0013`: cột `source_snapshots.upload_name` và loại nguồn gốc `user_upload`;
- `0014` và `0015`: quản lý dữ liệu (xem đoạn dưới và mục 8.6).

`0012` và `0013` không sửa dòng dữ liệu cũ nào.

Bản `feat/data-management` (15/12/2026) thêm migration `0014`: trạng thái lưu trữ và thùng rác
(`archived_at`, `trashed_at`) cho dự án, bản mã nguồn và lượt quét, cột bảo vệ của dự án
(`protection`, `protection_reason`) và bảng `storage_deletions`. Nó **đánh dấu mọi dự án đang có là
dữ liệu nghiên cứu được bảo vệ**, trừ các dự án mà bộ kiểm thử đầu cuối tạo ra (tên chứa `E2E`, phân
biệt hoa thường). Quy trình nâng cấp và kiểm tra riêng cho bản này: mục 8.6.

1. Ghi lại image đang chạy để quay lui:
   ```bash
   docker compose images
   docker tag security-triage-api:latest security-triage-api:pre-upgrade      # tương tự cho worker, frontend
   ```
2. Sao lưu cơ sở dữ liệu (mục 4).
3. Dựng và chạy bản mới từ thư mục mã nguồn của bản đó:
   ```bash
   docker compose up --build -d
   docker compose logs migrate                 # phải thấy từng bước "Running upgrade" tới "0014 -> 0015"
   docker compose exec api alembic current     # 0015 (head)
   docker compose exec api alembic check       # "No new upgrade operations detected."
   ```
4. Kiểm tra: `/health/ready` ok; mở trang Tổng quan, Lượt quét và Cảnh báo; mở một lượt quét cũ. Ở trang
   Tổng quan, chọn lần lượt `minimal-v0.3`, `minimal-v0.2` và **Tất cả cấu hình chuẩn**, và đối chiếu với
   `GET /api/v1/overview?profile=…` (với **Tất cả cấu hình chuẩn**:
   `?profile=minimal-v0.3&profile=minimal-v0.2`).
5. Quay lui nếu cần:
   - dừng `api`, `worker` và `frontend`;
   - chạy `docker compose run --rm migrate alembic downgrade <revision của bản cũ>` bằng image mới, trước khi
     gắn lại tag cũ. Về bản bảo vệ là `0011`, việc này xóa bảng phiếu thẩm định và tên các bản tải lên. Về một bản
     `0013` thì bỏ trạng thái lưu trữ, Thùng rác và bảo vệ (mục 8.6);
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
docker run --rm -v <project>_seaweed_data:/from:ro -v "$PWD/backup":/to alpine cp -a /from/. /to/
docker compose start seaweedfs
```

Phục hồi vào một stack mới: chạy `postgres`, dùng `pg_restore -U triage -d triage --no-owner` với bản dump,
chép lại volume S3, rồi `docker compose up -d` (migrate tự đưa lược đồ lên head). Với bản trình diễn và môi
trường tập dượt, dùng script của chúng (mục 5): `defence.ps1 -Action backup|restore`, `rehearsal.ps1 -Action reset`.

## 5. Các môi trường và tên Compose project

Docker Compose gom container, volume và network theo **tên project**. Mọi bản checkout của kho (thư mục chính và
các worktree) khai báo `name: security-triage` trong `compose.yaml`. Vì vậy một lệnh không có `-p`, chạy ở bất kỳ
bản checkout nào, đều thuộc project `security-triage`.

Từ 15/12/2026, bản trình diễn bảo vệ **không** dùng tên đó nữa. Mỗi môi trường có tên, volume và network riêng.
- **Tên được khai báo ngay trong tệp compose ghi đè** của từng môi trường (`name: st-defence`, `st-rehearsal`,
  `st-test`). Dùng tệp ghi đè đó thì ra đúng tên, kể cả khi quên `-p`.
- **Mỗi script luôn truyền `-p`**, và dựng tên container, volume từ một hằng.
- **`defence.ps1` kiểm thêm** rằng một lệnh gõ trong `D:\security-triage-release` vẫn ra `st-defence`, và từ chối
  nếu không.
- **Mọi thao tác xóa hay thay dữ liệu** đều đòi gõ câu xác nhận. `restore` và `reset` còn kiểm mã băm của bản sao
  lưu trước khi đổi gì.
- **Script xóa các biến nội suy** (`API_PORT`, `POSTGRES_PASSWORD`, `S3_*`…) còn sót trong phiên PowerShell trước
  khi gọi Compose.

| Môi trường | Project | Dựng từ | Cổng (giao diện / API) | Script (trên máy chạy demo, ngoài kho) |
|---|---|---|---|---|
| Bảo vệ (bản trình diễn chính thức) | `st-defence` | `D:\security-triage-release`, image ghim theo ID | 5180 / 8080, chỉ loopback | `D:\st-audit\defence\defence.ps1 -Action status\|start\|stop\|backup\|restore` |
| Tập dượt | `st-rehearsal` | image của bản trình diễn, dữ liệu từ bản sao lưu của nó | 25173 / 28000 | `D:\st-audit\rehearsal\rehearsal.ps1 -Action status\|start\|stop\|reset` |
| Kiểm thử | `st-test` | `D:\security-triage-app` | 35173 / 38000 | `D:\st-audit\test\test.ps1 -Action status\|start\|stop\|pgtest\|destroy` |
| Phát triển | `security-triage` | bản checkout đang làm việc | 5273 / 8100 qua script, hoặc 5173 / 8000 nếu chạy tay | `D:\st-audit\dev\dev.ps1 -Action status\|start\|stop\|destroy` |

- **Bản trình diễn** chỉ bật, tắt, sao lưu hay phục hồi bằng `defence.ps1`, hoặc bằng `docker compose` chạy
  trong `D:\security-triage-release`.
  - Tệp `.env` của thư mục đó (không vào git) chỉ đặt `COMPOSE_FILE`, để thêm tệp ghim image
    `D:\st-audit\defence\compose.defence.yaml`. Tên `st-defence` nằm trong tệp ghim.
  - Worktree đó bị khóa (`git worktree lock`).
  - Image còn có bản lưu (`docker load -i …`):
    - api, worker, migrate, storage-init: `D:\st-audit\defence\images-frozen-2026-12-15.tar`, tag
      `st-defence-*:frozen-2026-12-15`. Tệp này còn chứa giao diện cũ, đã gỡ khỏi Docker từ 16/12/2026;
    - giao diện thiết kế lại, chạy từ 16/12/2026: `image-frontend-2026-12-16.tar`, tag
      `st-defence-frontend:2026-12-16`.
  - `restore` thay CSDL và kho S3 bằng một bản sao lưu, sau khi gõ `RESTORE st-defence`.
  - `backup` ghi vào một thư mục mới, khôi phục thử bản dump và kiểm số dòng.
- **Tập dượt:** `reset` (gõ `RESET st-rehearsal`) đưa môi trường về đúng dữ liệu đóng băng.
- **Kiểm thử và phát triển:** `destroy` (gõ `DESTROY <project>`) xóa container và volume của riêng project đó.
- Một lệnh gõ tay, kể cả `docker compose down -v`, trong bất kỳ bản checkout nào **trừ** thư mục riêng của bản
  trình diễn `D:\security-triage-release`, chỉ chạm tới project `security-triage`. Đã kiểm bằng
  `docker compose --dry-run` trên 38 thư mục: không dòng nào nhắc tới `st-defence`.
- Lệnh dùng tệp ghi đè của tập dượt hay kiểm thử, kể cả trên `compose.yaml` của thư mục release và thiếu `-p`, ra
  đúng `st-rehearsal` hay `st-test`.
- Script không ngăn được một lệnh `docker` gõ tay có ghi rõ `-p st-defence`, hay một lệnh `docker volume rm` theo
  tên. Đừng chạy các lệnh đó.
- **Cổng.**
  - Từ 15/12/2026, bản trình diễn dùng 5180 / 8080, ghi trong tệp ghim. Các cổng mặc định 5173 / 8000 của
    `compose.yaml` thuộc môi trường phát triển.
  - Công cụ hay script mặc định gọi `localhost:8000` hay `:5173` (một số script nghiên cứu trong
    `experiments/evaluation`, phần hướng dẫn của vài spec cũ) không tới được bản trình diễn. Đã kiểm: khi chỉ bản
    trình diễn chạy, hai địa chỉ đó không có gì trả lời.
  - Giao diện gọi API qua địa chỉ tương đối `/api/v1`, cùng nguồn, qua nginx, nên đổi cổng không cần đổi CORS.
- **Rủi ro còn lại, không do tên project:**
  - Các volume cũ `security-triage_*` (bản chép trước khi đổi tên) nay thuộc project phát triển. Một `down -v`, một
    `volume prune` hay một lần `dev.ps1 start` sẽ đụng tới chúng.
  - `docker system prune -a` khi bản trình diễn đang dừng sẽ xóa container và image của nó. Khi đó phục hồi bằng
    `docker load -i` với hai tệp `D:\st-audit\defence\images-frozen-2026-12-15.tar` và
    `image-frontend-2026-12-16.tar`, rồi `defence.ps1 -Action start`.

## 6. Giới hạn và cấu hình

| Giới hạn | Giá trị | Ở đâu |
|---|---|---|
| ZIP tải lên | ≤ 50 MB | `MAX_ARCHIVE` (backend); Nginx cho phép 55 MB vì phần đầu multipart |
| Số tệp trong một bản mã nguồn | ≤ 20 000 | `MAX_FILES` |
| Dung lượng sau giải nén | ≤ 200 MB | `MAX_UNPACKED` |
| Thời gian xử lý một lượt quét | giới hạn mềm tính sẵn, hoặc `SCAN_TIME_LIMIT_SECONDS` | API và worker phải cùng giá trị |
| Lease của lượt quét đang chạy | `SCAN_LEASE_SECONDS`, mặc định 180 s | quá hạn → "bị gián đoạn" |
| Thử lại xóa tệp chờ | `STORAGE_DRAIN_INTERVAL_SECONDS`, mặc định 60 s | API, mục 8.4 |
| Quét dọn lại thư mục lượt quét vừa xóa | `STORAGE_RESWEEP_SECONDS`, mặc định 900 s | API, mục 8.4 |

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
      Kèm `project_id`, một profile chưa đăng ký chỉ được nhận khi lượt quét của chính dự án đó đã dùng nó
      (như `GET /scan-profiles?project_id=`), kể cả khi dự án đang lưu trữ hay ở Thùng rác.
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

## 8. Quản lý dữ liệu: lưu trữ, thùng rác, xóa vĩnh viễn

Từ 15/12/2026 (migration `0014`) người dùng xóa được dự án, bản mã nguồn và lượt quét ngay trên giao diện,
theo ba bước có thể quay lại trước bước cuối.

| Trạng thái | Ý nghĩa | Dữ liệu được bảo vệ |
|---|---|---|
| Đang dùng | hiện ở mọi danh sách và số liệu | — |
| **Lưu trữ** | ẩn khỏi danh sách và số liệu mặc định, không mất gì, bỏ lưu trữ được | được phép |
| **Thùng rác** (xóa mềm) | ẩn ở mọi nơi trừ trang Thùng rác, khôi phục được | **không** được phép |
| Xóa vĩnh viễn | chỉ từ Thùng rác, phải gõ đúng tên (một mục) hoặc câu xác nhận có mã của tập mục (chọn nhiều) do bản xem trước trả về | **không** được phép |

### 8.1 Cấp độ và phạm vi

- Trạng thái chỉ ghi lên đúng mục người dùng chọn. Chuyển dự án vào Thùng rác thì mọi bản mã nguồn và lượt
  quét của nó cùng bị ẩn; khôi phục dự án thì đúng những gì đi cùng nó trở lại. Một lượt quét đã bị đưa vào
  Thùng rác riêng từ trước vẫn nằm trong Thùng rác.
- Chọn cùng lúc một dự án và mục bên trong nó (hay một bản mã nguồn và lượt quét của nó) rồi chuyển vào Thùng
  rác là chuyển dự án: mục bên trong không ghi trạng thái riêng ("chuyển vào Thùng rác cùng dự án chứa nó"),
  nên khôi phục riêng dự án là nó trở lại.
- Mục nằm trong một dự án (hay bản mã nguồn) đang ở Thùng rác chỉ khôi phục được sau khi khôi phục dự án đó,
  hoặc cùng lúc: một yêu cầu khôi phục xử lý dự án trước, bản mã nguồn sau, lượt quét cuối.
- Trang của một dự án vẫn hiện nội dung của nó dù dự án đang lưu trữ hay ở Thùng rác, kèm dải thông báo.
- Không có thao tác xóa hay ẩn từng cảnh báo, đơn vị hay kết quả công cụ. Kết luận cảnh báo đúng hay sai
  chỉ ghi qua **phiếu thẩm định**.
- Dự án, bản mã nguồn hay lượt quét đang lưu trữ hoặc ở Thùng rác không nhận lượt quét mới, bản tải lên,
  lượt quét lại; mục ở Thùng rác không nhận kết luận thẩm định (409 kèm lý do).

### 8.2 Bảo vệ dữ liệu thực nghiệm

- `research` (**Dữ liệu nghiên cứu**): do migration `0014` đặt cho mọi dự án có trước 15/12/2026, lý do
  "Dữ liệu có trước ngày 15/12/2026 — hồ sơ thực nghiệm của đề án". API không cho đặt hay bỏ (409). Sau
  migration, chỉ người vận hành đặt được, bằng lệnh trên máy chủ (không có đường dẫn API nào):
  ```bash
  docker compose exec api python -m scripts.protect_project --list    # mọi dự án, bảo vệ và trạng thái
  docker compose exec api python -m scripts.protect_project --research <id-dự-án> --reason "Vòng đo H10, 20/12"
  ```
  Lệnh từ chối dự án ở Thùng rác (khôi phục trước) và lý do rỗng. Không có lệnh bỏ `research`: nếu đặt nhầm,
  sửa thẳng trong PostgreSQL (`UPDATE projects SET protection = NULL, protection_reason = NULL WHERE id = …`)
  sau khi sao lưu.
- `user` (**Được bảo vệ**): người dùng bật hoặc tắt ở trang dự án (`PUT /projects/{id}/protection`). Bỏ bảo vệ
  mở hộp thoại xác nhận; API chỉ nhận yêu cầu bỏ có `confirm_removal: true` (thiếu thì 409).
- **Vòng đo phải dùng dự án được bảo vệ.** Dự án tạo sau migration `0014` không được bảo vệ, kể cả dự án của
  một vòng đo. Trước khi chạy một vòng đo (script trong `experiments/` tạo hay tìm dự án theo tên), tạo dự án
  rồi đặt `research` cho nó bằng lệnh trên, hoặc ít nhất bật bảo vệ `user`; kiểm tra bằng `--list`.
- Script nghiên cứu tìm dự án bằng `GET /projects?q=<tên>&limit=1` và tạo mới khi không thấy. Dự án lưu trữ
  hay ở Thùng rác không có trong danh sách đó, nên từ 15/12/2026 API **từ chối tạo dự án trùng tên** (không
  phân biệt hoa thường, bỏ khoảng trắng hai đầu) với một dự án đang lưu trữ hay ở Thùng rác: 409 nêu tên, id
  của dự án đó và cách khôi phục (bỏ lưu trữ, hoặc khôi phục từ Thùng rác). Script vì thế dừng kèm lỗi thay vì
  lặng lẽ tạo một dự án trùng tên không được bảo vệ. Trùng tên với dự án đang dùng vẫn được phép.
- Dự án được bảo vệ, cùng mọi bản mã nguồn và lượt quét của nó, không thể chuyển vào Thùng rác hay xóa
  vĩnh viễn: backend trả 409 kèm lý do, giao diện khóa nút và ghi lý do. Lưu trữ vẫn được phép. Một ràng
  buộc trong CSDL (`ck_project_protected_not_trashed`) chặn dự án được bảo vệ nằm trong Thùng rác.

### 8.3 Trước khi xóa: phạm vi ảnh hưởng

Mọi thao tác chuyển vào Thùng rác và xóa vĩnh viễn (kể cả chọn nhiều mục) mở hộp thoại xem trước, lấy từ
`GET /data/{projects|snapshots|scans}/{id}/impact` hoặc `POST /data/impact`: số bản mã nguồn, lượt quét
theo trạng thái, đơn vị cảnh báo, đánh giá ưu tiên, hồ sơ bằng chứng, cảnh báo thô, lượt chạy công cụ, kết
luận thẩm định, tệp SARIF và các tệp khác (kèm dung lượng), archive mã nguồn (và archive còn được bản mã
nguồn khác dùng, sẽ được giữ), cùng lý do bị chặn: dữ liệu được bảo vệ, lượt quét đang chờ hoặc đang chạy
(kèm mã lượt quét; hủy lượt quét trước), chưa ở Thùng rác. Nút **Hủy lượt quét trước** chỉ có với dữ liệu
không được bảo vệ (dữ liệu được bảo vệ bị từ chối dù có lượt quét đang chạy hay không, nên API không nêu lượt
quét của nó là lý do) và hỏi xác nhận, liệt kê các lượt quét sẽ bị hủy. Bản xem trước của thao tác xóa vĩnh viễn còn đếm
các tệp trong thư mục `scans/<id>/` mà không dòng nào ghi nhận (lần chạy thất bại hay bị gián đoạn trước khi
ghi kết quả; chúng bị xóa cùng thư mục). Khi phạm vi có hơn 200 lượt quét hoặc kho S3 không đọc được, dòng
đó ghi "có thể có" thay vì một con số.

### 8.4 Xóa vĩnh viễn và tính toàn vẹn

- Các dòng (dự án, bản mã nguồn, lượt quét, lượt chạy công cụ, cảnh báo, đơn vị, đánh giá, liên kết, kết
  luận thẩm định) bị xóa trong **một giao dịch**. Cùng giao dịch đó ghi vào `storage_deletions` mọi tệp phải
  xóa khỏi SeaweedFS: thư mục `scans/<id>/` của từng lượt quét và archive `snapshots/<id>.tgz` không còn
  dòng nào khác dùng.
- Sau khi giao dịch thành công, API gỡ khỏi hàng đợi Redis thông điệp của lượt quét đã xóa (lượt quét đã
  hủy khi còn chờ vẫn để lại thông điệp) và xóa các tệp đó trong tối đa 10 giây, để yêu cầu trả lời kịp; phần
  còn lại do API xóa nền mỗi `STORAGE_DRAIN_INTERVAL_SECONDS` (mặc định 60 giây). Tệp xóa không được (kho S3
  hỏng) vẫn nằm trong `storage_deletions` kèm lỗi và được thử lại cùng lúc đó.
- Kết quả ghi số mục chờ xóa thật của chính thao tác này (`pending_storage_deletions`: thất bại hoặc để xóa
  nền) và số lần quét dọn lại đã hẹn (`scheduled_storage_deletions`); hộp thoại nêu cả hai. Nginx chờ
  `/api/v1/data/` tới 300 giây (các đường dẫn API khác 30 giây) và giao diện cũng chờ chừng ấy, nên một thao
  tác lớn đã ghi xong không hiện thành lỗi.
- Giao dịch thất bại thì không dòng nào bị xóa và không tệp nào bị xóa.
- Chọn nhiều mục thì câu xác nhận là `xóa vĩnh viễn N mục #xxxxxx`: sáu chữ số hex là mã của đúng tập mục được
  phép xóa lúc xem trước. Khi xóa, tập này được tính lại sau khi khóa dòng; nếu nó đã khác (một mục được khôi
  phục, một lượt quét vừa kết thúc…) thì không mục nào bị xóa, API trả 409 "Phạm vi xóa đã thay đổi" và hộp
  thoại tải lại phạm vi cùng câu xác nhận mới.
- Lượt quét đang chờ hay đang chạy không bao giờ bị xóa: phải hủy trước. Worker của một lượt quét đã hủy
  dừng ở bước kế tiếp (trước công cụ, ngôn ngữ hay lần tải tệp kế tiếp) khi tín hiệu sống của nó thấy lượt
  quét không còn thuộc về nó, rồi trả thông điệp hàng đợi. Một lần tải tệp mà worker đã kiểm tra ngay trước
  khi bị hủy vẫn có thể đến kho sau khi thư mục `scans/<id>/` đã bị xóa. Vì vậy xóa vĩnh viễn một lượt quét
  có worker giữ trong `STORAGE_RESWEEP_SECONDS` (mặc định 900 giây) gần nhất còn ghi thêm một lần quét dọn
  thư mục đó, đến hạn sau `STORAGE_RESWEEP_SECONDS`. Trước hạn, kiểm tra toàn vẹn chỉ ghi chú nó.
- Mỗi archive chỉ thuộc một bản mã nguồn (`snapshots/<id-bản>.tgz`); cùng nội dung tải lên lại trong cùng
  dự án dùng lại bản cũ, ở dự án khác là một archive riêng. Archive được dòng khác tham chiếu thì giữ lại.

### 8.5 Kiểm tra toàn vẹn

Luôn chạy báo cáo trước, đọc nó, rồi mới chọn cách sửa:

```bash
docker compose exec api python -m scripts.check_integrity                  # chỉ báo cáo; mã thoát 1 nếu có vấn đề
docker compose exec api python -m scripts.check_integrity --json           # báo cáo dạng JSON
docker compose exec api python -m scripts.check_integrity --retry-pending  # chỉ thử lại tệp chờ xóa (an toàn)
docker compose exec api python -m scripts.check_integrity --delete-orphans # liệt kê tệp, thông điệp mồ côi; hỏi rồi xóa
```

- `--retry-pending` chỉ làm các lần xóa mà một thao tác xóa vĩnh viễn đã ghi trong `storage_deletions` và đã
  đến hạn. API cũng tự làm việc này mỗi `STORAGE_DRAIN_INTERVAL_SECONDS`, nên thường chỉ cần chờ.
- `--delete-orphans` xóa tệp dưới `snapshots/`, `scans/` không thuộc dòng nào và gỡ thông điệp chờ của lượt
  quét không còn: những thứ không thao tác nào đã quyết định xóa. Lệnh in danh sách trước, rồi chỉ xóa khi gõ
  `yes` ở dấu nhắc (cần terminal: `docker compose exec`, không có `-T`) hoặc khi có `--yes`; không có cả hai
  thì không xóa gì (mã thoát 2). Một mục mà trong lúc chờ xác nhận đã có dòng dùng lại thì được giữ.
- Hai lệnh sửa đều in lại báo cáo ở cuối. `--repair` cũ đã được tách thành hai lệnh trên và nay bị từ chối.

Lệnh báo **vấn đề** (mã thoát 1): dòng mất dòng cha; dự án được bảo vệ hay lượt quét đang chạy nằm trong
Thùng rác; tệp CSDL tham chiếu nhưng không có trong kho; tệp dưới `snapshots/` hay `scans/<id>/` không thuộc
dòng nào (cũ hơn 10 phút, để không tính bản đang tải lên hay lượt quét đang ghi); thông điệp hàng đợi hay tác
vụ worker đang giữ của lượt quét không còn; lượt quét đang chờ mà mất thông điệp; tệp chờ xóa. Nó ghi
**ghi chú** (không lỗi) cho: tệp lượt quét chưa được ghi nhận (lần chạy thất bại hay bị gián đoạn, sẽ đi
cùng thư mục của lượt quét khi xóa), thông điệp của lượt quét đã kết thúc (worker bỏ qua), lượt quét đang
chạy đã hết hạn tín hiệu sống, lần quét dọn lại thư mục của lượt quét vừa xóa chưa đến hạn
(`scheduled_deletions`), và tác vụ worker còn giữ của chính lượt quét đó (`held_messages_for_deleted_scans`:
worker đang dừng, không ghi gì).

### 8.6 Nâng cấp stack trình diễn lên bản có quản lý dữ liệu

1. Sao lưu CSDL và volume S3 (mục 4); ghi tag `pre-upgrade` cho image (mục 3).
2. Dựng bản mới: `docker compose up --build -d`; `docker compose logs migrate` phải có
   `Running upgrade 0013 -> 0014` và `Running upgrade 0014 -> 0015`; `docker compose exec api alembic current`
   là `0015 (head)`.
3. Kiểm tra cờ bảo vệ đã đặt đúng:
   ```bash
   docker compose exec postgres psql -U triage -d triage -c \
     "SELECT protection, count(*) FROM projects GROUP BY protection ORDER BY protection;"
   docker compose exec postgres psql -U triage -d triage -c \
     "SELECT id, name, created_at FROM projects WHERE protection IS NULL ORDER BY created_at;"
   ```
   Danh sách thứ hai chỉ được chứa dự án có `E2E` trong tên.
4. Dọn dữ liệu kiểm thử: trang **Dự án** → chọn các dự án `E2E` → **Chuyển vào Thùng rác** (xem phạm vi);
   trang **Thùng rác** → chọn tất cả → **Xóa vĩnh viễn** và gõ câu xác nhận. Lượt quét đang chờ hoặc chạy
   phải được hủy trước.
5. Lưu trữ dự án nghiên cứu không dùng khi trình diễn: chọn chúng → **Lưu trữ**. Chúng vẫn được bảo vệ, chỉ
   ẩn khỏi danh sách và số liệu mặc định; bật "Lưu trữ" trong bộ lọc để thấy lại.
6. `docker compose exec api python -m scripts.check_integrity` phải in "Kết quả: sạch".

Quay lui: `docker compose run --rm migrate alembic downgrade 0013` bỏ trạng thái, cờ bảo vệ và bảng tệp chờ
xóa (mục đang ở Thùng rác hiện lại như thường); dữ liệu đã xóa vĩnh viễn chỉ lấy lại được từ bản sao lưu.

**Nâng cấp lại sau khi quay lui:** migration `0014` lại đánh dấu `research` cho **mọi** dự án có lúc đó (trừ tên
chứa `E2E`), kể cả dự án tạo sau lần nâng cấp đầu, dù trước đó chúng không được bảo vệ hay chỉ có bảo vệ `user`:
cột ghi điều đó đã mất khi quay lui. Trước khi quay lui, lưu lại bảo vệ:
```bash
docker compose exec postgres psql -U triage -d triage -c \
  "COPY (SELECT id, protection, protection_reason FROM projects) TO STDOUT WITH CSV HEADER" > bao-ve.csv
```
Sau khi nâng cấp lại, so `scripts.protect_project --list` với tệp đó và trả các dự án không phải dữ liệu nghiên
cứu về như cũ bằng `UPDATE projects SET protection = …, protection_reason = … WHERE id = …` (sau khi sao lưu).

### 8.7 Tách dữ liệu kiểm thử khỏi CSDL trình diễn

- Test backend dùng CSDL riêng: SQLite trong bộ nhớ, hoặc một schema PostgreSQL tạm cho từng test (bị xóa
  sau test). Không test nào ghi vào dữ liệu của stack.
- Các spec đầu cuối có ghi dữ liệu (`app-completion-full-stack`, `data-management-full-stack` và các spec
  `multi-cwe*-full-stack`, tức mọi spec tạo dự án) **từ chối chạy** khi một trong hai điều sau đúng
  (`frontend/tests/e2e/support/stack-guard.ts`):
  1. địa chỉ là của stack trình diễn: máy này (`localhost`, `localhost.`, `127.x.x.x`, `0.0.0.0`, `[::1]`,
     `[::]`, IPv4-mapped `[::ffff:127.0.0.1]`) ở cổng 5180 hay 8080, hay ở cổng cũ 5173 hay 8000, trừ khi đặt
     `FULL_STACK_ALLOW_DEMO=1`
     (spec bị bỏ qua, kèm lý do);
  2. trước test đầu tiên, spec hỏi API (`GET /api/v1/projects?state=active` rồi `state=archived`, đọc hết mọi
     trang) và thấy một dự án có bảo vệ `research`, hoặc không hỏi được (API lỗi, không trả lời): spec thất
     bại ngay, chưa ghi gì. Một stack dựng từ bản sao dữ liệu trình diễn (ví dụ `st-rehearsal`) có dữ liệu
     nghiên cứu, nên chỉ chạy spec có ghi trên đó khi chủ ý đặt `FULL_STACK_ALLOW_RESEARCH_DATA=1`.
- Ba spec full-stack còn lại (`path-traversal-ledger`, `review-scope`, `scan-compare`) chỉ đọc lượt quét đã có,
  không ghi. Các spec `multi-cwe*` không tự dọn dự án của chúng: sau khi chạy, xóa chúng ở trang Thùng rác.
- Chạy các spec có ghi trên một stack thử riêng, với CSDL và kho trống (mục 5). Tạo tệp override ở thư mục gốc
  của repo (tệp này không được commit; tên tùy ý), ví dụ `compose.st-data.yaml`:
  ```yaml
  services:
    api:
      ports: !override
        - "127.0.0.1:58000:8000"
    frontend:
      ports: !override
        - "127.0.0.1:55173:80"
  ```
  (hoặc không cần tệp: `API_PORT=58000 FRONTEND_PORT=55173 docker compose -p st-data …`, vì chỉ `api` và
  `frontend` mở cổng ra máy). Rồi:
  ```bash
  docker compose -p st-data -f compose.yaml -f compose.st-data.yaml up --build -d   # cổng 55173/58000
  cd frontend && FULL_STACK_URL=http://127.0.0.1:55173 npx playwright test app-completion-full-stack
  docker compose -p st-data exec api python -m scripts.check_integrity
  docker compose -p st-data down --volumes   # chỉ stack thử: xóa CSDL và kho của nó
  ```
  Mọi lệnh cho stack thử phải có `-p st-data`; thiếu `-p` là chạm vào project phát triển `security-triage` (bản
  trình diễn là `st-defence`, xem mục 5).
  `app-completion-full-stack.spec.ts` hủy, chuyển vào Thùng rác rồi xóa vĩnh viễn mọi dự án nó tạo sau lần
  chạy (kể cả khi một bước thất bại), nên kiểm tra toàn vẹn sau đó phải sạch (có thể còn ghi chú
  `scheduled_deletions` cho lượt quét vừa hủy, mục 8.4).
  `data-management-full-stack.spec.ts` làm việc đó qua giao diện thật: chọn hai dự án, chuyển vào Thùng rác
  (dự án được bảo vệ bị từ chối kèm lý do), xóa vĩnh viễn từ trang Thùng rác sau khi gõ tên, rồi bỏ bảo vệ dự
  án còn lại qua hộp thoại xác nhận. Chạy các spec có ghi lần lượt, không song song: một spec tạo dự án trong
  lúc spec kia đối chiếu số trên trang Tổng quan với API thì hai con số lệch nhau.
- Trên stack trình diễn chỉ chạy spec **chỉ đọc**: `DEMO_SMOKE_URL=http://127.0.0.1:5180 npx playwright test
  demo-smoke`. Nó mở các trang chính, một đơn vị và hồ sơ của nó, kiểm tra tải SARIF; mọi yêu cầu khác
  GET/HEAD bị chặn và làm spec thất bại, nên nó không ghi gì.

## 9. Sự cố thường gặp

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| Tạo lượt quét trả 503 "scan queue (Redis) is unavailable" | Redis không chạy | `docker compose up -d redis`; lượt quét đã được ghi là thất bại, bấm Quét lại |
| `/health/ready` có `worker: missing` | worker chưa sẵn sàng hoặc đã dừng vì `check_worker` thấy phiên bản công cụ hay profile không khớp bản ghim | xem `docker compose logs worker`; dựng lại worker |
| Lượt quét "hoàn tất một phần" | một công cụ hoặc bước bằng chứng không xong | trang lượt quét nêu công cụ và các tệp nó không phân tích; kết quả của các bước còn lại vẫn đọc được |
| Tải lên bị từ chối 422 | đường dẫn tuyệt đối hoặc `..`, tệp mã hóa, quá 20 000 tệp hoặc 200 MB, không phải ZIP | đọc lý do trong hộp thoại; với thư mục lớn, bỏ bớt thư mục build hay phụ thuộc |
| Tải lên bị từ chối 413 | ZIP lớn hơn 50 MB | nén lại không kèm `node_modules`, build, dữ liệu |
| Trang trắng sau khi nâng cấp | trình duyệt giữ bản cũ | tải lại trang (Ctrl+F5) |
| Chuyển vào Thùng rác hay xóa trả 409 "được bảo vệ" | dự án là dữ liệu nghiên cứu hoặc người dùng đã bảo vệ | dùng **Lưu trữ**; với bảo vệ của người dùng, bỏ bảo vệ ở trang dự án trước |
| 409 "Còn … lượt quét đang chờ hoặc đang chạy" | mục chứa lượt quét chưa xong | hủy các lượt quét được nêu, rồi làm lại |
| Xóa vĩnh viễn báo "chưa xóa xong… tiếp tục xóa trong nền" | xóa nhiều, hoặc kho S3 không trả lời lúc xóa | API tự xóa tiếp và thử lại; kiểm tra bằng `python -m scripts.check_integrity`, rồi nếu cần `--retry-pending` |

## 10. Kiểm thử

```bash
cd backend && uv run pytest -q                    # SQLite
powershell -File D:\st-audit\test\test.ps1 -Action pgtest    # PostgreSQL trong Docker, project st-test
cd frontend && npm run check && npm run test:e2e
```

Spec trên stack đầy đủ và spec chỉ đọc cho stack trình diễn: mục 8.7.

Kiểm thử trình duyệt trên stack đầy đủ: [demo/kich-ban-trinh-dien.md](demo/kich-ban-trinh-dien.md),
mục "Kiểm tra tự động".
