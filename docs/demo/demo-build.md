# Dựng stack trình diễn từ một commit xác định (chuẩn bị, chưa chạy trên stack nghiên cứu)

Tài liệu sống. Viết ngày 2026-12-01 sau đợt sửa lỗi nghiệm thu E
(`artifacts/audit-2026-12-01/E/FIX-REPORT.md`). Quy trình này **không** đụng tới stack nghiên cứu
`security-triage-*` đang chạy dài ngày: stack trình diễn có tên Compose riêng (mặc định `st-demo`), tag
ảnh riêng, cổng riêng và volume riêng. Script từ chối mọi tên project bắt đầu bằng `security-triage`.

## 1. Dựng (hôm trước buổi trình diễn)

```
python docs/demo/build_demo_stack.py --commit <commit sẽ nộp> --out D:/demo/build-<ngày> --up
```

- Script xuất đúng commit đó bằng `git archive` vào `<out>/src` (không dùng cây làm việc), viết
  `<out>/override.yaml` (tag `st-demo-<service>:<12 ký tự đầu của commit>`, API `127.0.0.1:18080`,
  giao diện `127.0.0.1:15180`), dựng năm ảnh rồi ghi `<out>/BUILD-RECORD.json`: commit và ngày commit,
  phiên bản công cụ đã ghim (`tools/pins.env`, `tools/joern/pins.env`, `tools/pyright/pins.env`), ID của
  từng ảnh, cấu hình Compose đã phân giải, thời gian dựng, lệnh khởi động và lệnh dừng. Với `--up`, script
  bật stack và ghi thêm câu trả lời của `/api/v1/health/ready`: worker nào đang sống và công cụ nó thật sự
  có.
- Joern **không** được dựng kèm theo mặc định (quyết định để sau ma trận chiến lược). Nếu cần trình
  diễn quy tắc G9, thêm `--joern-image security-triage-joern:v4.0.690` (ảnh đó chỉ được đọc làm tầng
  build, không bị sửa hay gắn tag lại); khi không có Joern, trang Hệ thống ghi "Joern: không có" và form
  báo trước rằng chế độ Rà sâu sẽ không có xác nhận của Joern.
- Kiểm tra sau khi dựng: trang **Hệ thống** phải xanh ở cả năm ô (API, PostgreSQL, Redis, SeaweedFS S3,
  Worker quét) và liệt kê phiên bản Semgrep, CodeQL, Bandit, ESLint của worker. Ảnh worker dựng từ bản đã
  sửa D2 tự từ chối khởi động (và từ chối được dựng) nếu người dùng `appuser` không đọc được truy vấn
  CodeQL biên dịch sẵn.

## 2. Một kết quả ghi sẵn (pre-recorded) làm phương án dự phòng

Cũng làm hôm trước, trên chính stack vừa dựng:

1. Tạo dự án tên **"Kết quả ghi sẵn (pre-recorded) — <ngày>"**, quét commit sẽ trình diễn bằng chế độ
   quét thường. Lượt quét này cũng làm ấm bộ đệm biên dịch CodeQL.
2. Ghi mã lượt quét và đường dẫn trang của nó vào ghi chú trình diễn, dưới tiêu đề "KẾT QUẢ GHI SẴN".
3. Tải "báo cáo JSON" và "SARIF hợp nhất" từ trang lượt quét, lưu cạnh `BUILD-RECORD.json` trong thư
   mục `<out>/pre-recorded/` cùng ảnh chụp trang kết quả.

Khi trình diễn, nếu phải mở kết quả này thì **nói rõ đây là kết quả ghi sẵn**, ghi ngày và commit của nó;
tên dự án cũng nói điều đó trên giao diện.

## 3. Lượt quét trực tiếp (live) trong buổi trình diễn

1. Tạo dự án mới tên **"Quét trực tiếp (live) — <giờ>"**, gửi lượt quét cùng commit.
2. Trang lượt quét hiện trạng thái tiếng Việt ("Đang chờ", "Đang quét"), worker đang giữ lượt quét và
   hạn gia hạn tín hiệu sống. Có nút "Hủy lượt quét".
3. Nếu worker chết hay khởi động lại giữa chừng, lượt quét chuyển sang "Bị gián đoạn" trong vài giây sau
   khi worker sẵn sàng lại (hoặc sau tối đa `SCAN_LEASE_SECONDS`, mặc định 180 giây, nếu worker không trở
   lại), có lý do và nút "Quét lại". Nếu Redis không sẵn sàng lúc gửi, form báo "Hàng đợi quét (Redis)
   không sẵn sàng" sau khoảng 4 giây (`SCAN_ENQUEUE_TIMEOUT_SECONDS`), không quay vòng rồi báo sai.
4. Thời gian tham khảo đo ngày 2026-12-01 trên máy phát triển (8 CPU, có tác tử khác chạy song song):
   xem `artifacts/audit-2026-12-01/E/FIX-REPORT.md` mục D2. Lượt đầu trên worker mới tạo vẫn chậm hơn các
   lượt sau vì CodeQL biên dịch các gói truy vấn riêng của dự án; vì vậy lượt ghi sẵn ở mục 2 nên chạy
   trên cùng container worker sẽ dùng khi trình diễn (chỉ `stop`/`start`, không `down`/`--force-recreate`).

## 4. Dừng và giữ dữ liệu

```
docker compose -p st-demo -f <out>/src/compose.yaml -f <out>/override.yaml stop
```

Không dùng `down -v` cho stack trình diễn trước buổi bảo vệ: lệnh đó xóa cả lượt quét ghi sẵn. Không
bao giờ chạy lệnh nào với `-p security-triage`.
