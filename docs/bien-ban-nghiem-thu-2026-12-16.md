# Biên bản nghiệm thu cuối cùng — ứng dụng sàng lọc cảnh báo SAST

- **Ngày lập:** 16/12/2026. Đây là bản ghi lịch sử: trạng thái về sau ghi ở [validation.md](validation.md) và
  [van-hanh.md](van-hanh.md).
- **Phạm vi:** đợt nghiệm thu cuối của mục tiêu "Hoàn thiện ứng dụng" (14/12/2026), theo phạm vi chủ đề án điều chỉnh
  ngày 16/12. Đợt này không thêm chức năng, không tái cấu trúc và không mở vòng nghiên cứu mới.
- **Kết luận:**
  - Tám tiêu chí của mục tiêu có bằng chứng ở mục 1.
  - Các ngoại lệ đã được chủ đề án chấp thuận (mục 2).
  - Không lỗi còn mở nào ảnh hưởng tới cấu hình mặc định `minimal-v0.3`, tính toàn vẹn dữ liệu, an toàn vận hành hay
    chức năng thiết yếu (mục 3), nên đợt này không sửa mã.

## 1. Đối chiếu tiêu chí với bằng chứng

| # | Tiêu chí | Bằng chứng | Kết quả |
|---|---|---|---|
| 1 | Chức năng thiết yếu chạy đầu-cuối với dữ liệu thật, không còn chỗ giữ chỗ | Spec toàn stack `app-completion-full-stack` 7/7 và `data-management-full-stack` 1/1. Lượt duyệt kịch bản trình diễn 24/24 trên `st-rehearsal` (mục 4). Tiêu chí 1 trong lượt rà độc lập ([plans/app-completion.md](plans/app-completion.md) mục 3–4) | Đạt |
| 2 | Lỗi đã biết được sửa, có kiểm thử hồi quy | Thuật ngữ, thông báo 404, locator CF-10 (`test_cf10_javascript_locator.py`), thẻ phiếu thẩm định của lượt quét lưu trữ (`61b2aba`, có kiểm thử). Danh mục ở plans/app-completion.md | Đạt |
| 3 | Mọi kiểm thử và bản dựng đều qua | CI trên commit nội dung cuối `cf06e32` (mục 6). Cục bộ: backend 3721 đạt, 2 bỏ qua, 62 xfail, độ phủ ≥ 90 %; `experiments` 203 đạt, 1 bỏ qua; frontend qua hook đẩy | Đạt |
| 4 | Docker Compose chạy ổn định | Bản trình diễn `st-defence`: api và worker *healthy*. Toàn vẹn "sạch" (98 821 đối tượng). Bốn môi trường có tên project riêng ([van-hanh.md](van-hanh.md) mục 5) | Đạt |
| 5 | Luồng chính được kiểm trên trình duyệt | Kịch bản 24/24 trên `st-rehearsal`; `demo-smoke` 2/2 và lượt duyệt chỉ đọc 35 trang trên bản trình diễn ở cổng 5180 | Đạt |
| 6 | Số trên giao diện khớp backend | Đối chiếu CSDL–API 43 phép, 0 lệch. Mẫu 51 lượt quét của lượt rà độc lập, 0 lệch | Đạt |
| 7 | Không còn lỗi nghiêm trọng chưa xử lý | Phân loại từng lỗi còn mở ở mục 3 | Đạt, kèm hạn chế ở mục 8 |
| 8 | Có tài liệu vận hành, kịch bản trình diễn và bằng chứng kiểm thử | [van-hanh.md](van-hanh.md), [demo/kich-ban-trinh-dien.md](demo/kich-ban-trinh-dien.md), [validation.md](validation.md), [plans/app-completion.md](plans/app-completion.md) | Đạt |

## 2. Ngoại lệ được chủ đề án chấp thuận

- **Dự án nghiệm thu `defence-2026-12-02`** được lưu trữ. Nó vẫn mở được qua bộ lọc **Lưu trữ**, và phiếu thẩm định
  của nó đếm đúng.
- **`minimal-v0.2`** được giữ nguyên để tái lập, kể cả các hạn chế lịch sử (CF-10). **`minimal-v0.3`** là cấu hình
  mặc định.
- **Sai lệch `reconcile.py`** được chấp thuận có điều kiện (mục 5).
- **Không kiểm thử ghi dữ liệu trên bản trình diễn chính thức.** Luồng có ghi được kiểm trên môi trường cách ly
  tương đương (mục 4).
- **Không sửa lỗi của các cấu hình nghiên cứu cũ** khi lỗi không chạm cấu hình đang dùng hay tính toàn vẹn của minh
  chứng.
- **Quyết định ngày 15/12:**
  - giữ ba volume cũ `security-triage_*`;
  - đổi cổng bản trình diễn sang 5180/8080, chỉ trên loopback.

## 3. Lỗi còn mở: tái hiện, mức độ, phạm vi

Cấu hình đã giải ra từ `profiles/*/profile.json` và tệp cấu hình của từng thành viên:
- Trong cả `minimal-v0.2` lẫn `minimal-v0.3`, hai thành viên dùng Bandit (`command-injection-py-min-v0.2`,
  `sql-injection-v0.10`) đặt `"report": "json-to-sarif-v1"`.
- Thành viên CWE-78 JavaScript của `minimal-v0.3` (`command-injection-js-min-v0.2`) dùng bộ đọc
  `javascript-sinks-v2`.

| Lỗi | Tái hiện | Cấu hình chịu ảnh hưởng | Mức độ, tác động tới buổi bảo vệ | Xử lý |
|---|---|---|---|---|
| Bộ định dạng SARIF của Bandit 1.9.4 sập (`list index out of range`), hoặc ghi đoạn trích của dòng khác, khi đoạn trích không chứa dòng đầu của khoảng dòng (chuỗi nhiều dòng) | Xác định được trên hai ca thật đã ghi (`datasette/fixtures.py`, `kayak/pypika`; `backend/app/scanners/bandit_report.py`). Mẫu tổng hợp ngày 16/12 không kích hoạt được | Hồ sơ nghiên cứu có thành viên CWE-78 là `command-injection-v0.3` (các hồ sơ ghép `multi-cwe-*`), và `command-injection-v0.1`–`v0.4`. Không chạm `minimal-v0.2` hay `minimal-v0.3` | Thấp. Lượt bị sập hiện rõ là bước công cụ lỗi, không âm thầm. Trình diễn không dùng các hồ sơ này | Ghi nhận hạn chế, không sửa |
| Bandit lỗi trên PraisonAI (đợt mục 32) | Thông điệp lưu lại trùng thông điệp của lỗi trên ("Unable to output report using 'sarif' formatter: list index out of range"). Dòng kích hoạt chưa xác định, vì đó là nguồn có nhãn và không được quét lại | Như dòng trên (thành viên CWE-78 dùng SARIF của Bandit) | Thấp, như dòng trên | Không đủ dữ liệu để xác minh dòng kích hoạt; ghi nhận hạn chế |
| Bộ định vị JavaScript bỏ qua vài cách khai báo `child_process` (`var exec = childProcess.exec; exec(...)`, `child_process.exec(...)`) | Đã thấy 4 ca trong 43 lượt quét hoàn tất của đợt kiểm tra độc lập thứ hai. Kiểm thử `test_javascript_matching.py` chứng minh bộ định vị đã sửa định vị được lời gọi qua bí danh hai bước | `command-injection-v0.1` và `v0.2` (`sink-locator-v0`). `minimal-v0.2` và `minimal-v0.3` dùng bộ định vị đã sửa | Thấp: cảnh báo không mất, chỉ thành ứng viên `unmatched_location` ở hàng U thay vì được gộp | Giữ nguyên để tái lập |
| CF-10: `minimal-v0.2` đọc sai đối số khi danh sách đối số có chú thích hay biểu thức chính quy chứa ngoặc | `test_cf10_javascript_locator.py` | Chỉ `minimal-v0.2` | Biểu mẫu ghi rõ. `minimal-v0.3` đã sửa bằng `javascript-sinks-v2` | Không sửa hành vi lịch sử |
| `javascript-sinks-v2`: cảnh báo trong một callback vẫn được gán cho lời gọi bao ngoài | Mô tả trong `check_javascript_locator` (`backend/app/scanners/profile.py`) | `minimal-v0.3`, thành viên CWE-78 JavaScript | Thấp: cấu hình nạp profile từ chối bộ đọc này nếu có quy tắc lọc nào, nên không quy tắc nào lọc nhầm được vì cách gán này. Ảnh hưởng chỉ là cách gộp khi hiển thị | Ghi nhận hạn chế |
| Đọc nguồn có chuyển đổi xuống dòng (CRLF) làm cắt lệch đoạn lời gọi | Truy nguyên I2 (mục 5) | Chỉ lượt quét ngày 14/11 trước bản sửa `539746b`. Mã hiện tại đọc giữ nguyên xuống dòng | Không còn tác động trên cấu hình đang dùng | Đã sửa trước đây |

Bốn mục khác giữ nguyên như ghi ở [validation.md](validation.md) mục 3, đều không phải lỗi nghiêm trọng:
- hai lưu ý Windows (`PYTHONUTF8`, `npm ci`);
- lượt quét `failed` vẫn lưu đơn vị;
- ba bản bộ đọc mang cùng tên `minimal-v0.3`.

## 4. Kiểm chứng nghiệp vụ trên môi trường cách ly

**Môi trường.** `st-rehearsal` được dựng từ bản sao lưu dữ liệu của bản trình diễn. So cấu hình Compose đã giải của
hai project (16/12):
- Tám dịch vụ, image theo ID, biến môi trường, volume mount và lệnh khởi chạy giống hệt.
- Chỉ khác tên project và cổng phía máy: 25173/28000 so với 5180/8080. Cả hai chỉ mở trên loopback, cổng trong
  container như nhau (80 và 8000).
- Cơ sở dữ liệu ở revision 0015.

**Kịch bản.** Lượt duyệt Playwright toàn kịch bản trình diễn đạt 24/24 trên `st-rehearsal` (15/12, sau khi cách ly
tên project), rồi `reset` về đúng trạng thái ban đầu. Các thao tác ghi (tạo dự án, tải thư mục lên, quét, lưu kết
luận) đi qua giao diện, không gọi thẳng API.

**Đổi cổng.**
- Giao diện gọi API qua `/api/v1`, cùng nguồn, qua nginx.
- Backend không kiểm `Host`, `Origin` hay CSRF; CORS chỉ áp cho lời gọi khác nguồn. Vì vậy chỉ đổi cổng phía máy
  không làm thay đổi đường đi của yêu cầu.
- Trên bản trình diễn ở cổng mới, chỉ chạy kiểm tra không ghi:
  - `demo-smoke` 2/2;
  - lượt duyệt 35 trang, 0 yêu cầu ghi, 0 lỗi trang;
  - đối chiếu 43/0; toàn vẹn "sạch".
- 127.0.0.1:8000 và :5173 không còn trả lời.
- Chốt E2E từ chối cả cổng mới lẫn cổng cũ (kiểm thử đơn vị 28/28).

## 5. Hồ sơ sai lệch nghiên cứu

Nguồn: [REGISTERED_FILE_DEVIATIONS.md](../experiments/evaluation/REGISTERED_FILE_DEVIATIONS.md). Đợt liên quan là
đợt kiểm tra độc lập I2 (SecBench.js, 43 lượt quét hoàn tất).

**Đã tái lập:**
- Kết quả đăng ký được dựng lại đúng từng byte theo hai cách: từ export đã lưu, và bằng mã đăng ký `c0e00a9` ở chế
  độ `translate` (46/46).
- Đọc giữ nguyên xuống dòng, mọi phiên bản mã đã phát lại, kể cả mã hiện tại, cho đúng mọi số tổng của kết quả đăng
  ký: 43 vị trí; mọi nguồn 32, CodeQL 27, Semgrep 12, ESLint 27, hai bậc đầu 29; báo 35, bỏ sót 17.
- Đầu ra `minimal-v0.2` dùng cho kết quả thứ tự ưu tiên rà soát (gate-v2, H7-flow, H5-JS) được tái lập đúng từng
  byte: 36/36, 33/33, 65/65.

**Có sai lệch, đã ghi kèm hệ quả và được chấp thuận:**
- `reconcile.py` đổi sau khi đăng ký (commit `ebb9f21`).
  - Riêng tệp này không đổi kết quả nào (46/46).
  - Cùng với bộ đọc JavaScript v1 và `types.py` của cùng commit, vị trí `lsof_0.1.0:lib/lsof.js:37` chuyển từ P1
    xuống P2 (P1 14 → 13, P2 15 → 16). Vị trí đó vẫn được ba công cụ báo, vẫn trong hai bậc đầu và không bị lọc.
- Truy nguyên I2: hai tệp CRLF (`node-latex-pdf.js:10`, `wc-cmd index.js:49`).
  - Mã từ `89f905c` trở đi, phát lại ở chế độ `translate`, mất hai vị trí: 43 → 41; mọi nguồn 32 → 30, CodeQL 27 →
    26, ESLint 27 → 25, Semgrep 12 → 11.
  - Đây là tổ hợp chưa từng chạy thật, vì bản sửa xuống dòng `539746b` có trước commit đăng ký.
  - Hai vị trí đổi bậc giữa P1 và P2 (`node-latex-pdf` P2 → P1, `lsof` P1 → P2) là một hiện tượng khác, không liên
    quan tới các số đếm trên.

**Chưa đủ dữ liệu để xác minh:**
- Môi trường gốc của lượt quét ngày 14/11 (`1d581a6` cộng một cây chưa commit).
- Các cây từ `24afe44` đến `3d4a46f`: phát lại dừng ở hai nguồn CRLF, nên không có số.
- `independent-python` và `independent-filter`: không có snapshot nguồn trên máy.
- `independent-labeled`: chưa phát lại.

**Ảnh hưởng tới đề án.** Bản đề án chính thức (PDF, tóm tắt, slide) không dùng số liệu nào của đợt I2. Kết quả lịch
sử, khóa, nhãn và artifacts không bị sửa.

## 6. Phiên bản, CI, image, dữ liệu và sao lưu

- **Ứng dụng:** mã ứng dụng `0e33319` (tag cục bộ `defence-demo-2026-12-15`). Từ đó tới `cf06e32`, `git diff` của
  `compose.yaml`, `infra/`, `backend/`, `frontend/src` và `frontend/nginx.conf` rỗng: các commit sau chỉ đổi tài liệu,
  kiểm thử và chốt E2E.
- **CI:** `cf06e32` (run 49599114786), `324a91e` (run 49594457786) và `1a39ae9` (run 49589832238) đều xanh.
  Riêng `1a39ae9` đã kiểm từng job: cả năm job xanh. Commit thêm biên bản này chỉ đổi tài liệu.
- **Image đang chạy** đúng ID đã ghim trong `compose.defence.yaml`: api `4b6e958b61cc`, worker `dd4e0800669d`, frontend
  `a779a30a7bcc`, migrate `7d96710abcc4`, storage-init `552a845eb933`. Bản lưu
  `images-frozen-2026-12-15.tar` khớp mã băm `42ad5b9b24227f14…`.
- **Dữ liệu** (đọc 16/12):
  - 300 dự án, 1 213 snapshot, 1 784 lượt quét, 36 749 đơn vị, 36 749 đánh giá, 55 208 cảnh báo, 16 733 lượt
    công cụ, 0 phiếu thẩm định;
  - revision 0015.
- **Sao lưu:**
  - `D:\st-audit\defence\backup-2026-12-15`: bốn tệp khớp `SHA256SUMS.txt`, đã khôi phục thử;
  - `deploy-2026-12-15f`: bốn tệp khớp `FROZEN.sha256`.
- **Khôi phục:** `D:\st-audit\defence\ROLLBACK.md` (khôi phục từ bản sao lưu, hoàn tác đổi tên, nạp image, quay lại
  cổng cũ) và `defence.ps1 -Action restore`, có câu xác nhận.

## 7. Cây thư mục bàn giao và kho GitHub

**Nhánh bàn giao.** `feat/app-completion` không còn bản nháp đề án, tệp Word hay công cụ dựng Word (commit `cf06e32`,
[plans/app-completion.md](plans/app-completion.md) mục 4.9).
- `.gitignore` chặn chúng quay lại.
- Hai tệp bị khóa được giữ vì là hồ sơ nghiên cứu: `THESIS_RESULTS_DRAFT.md` của Wave C và
  `SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md`.

**GitHub (kiểm 16/12):**
- Kho đang **công khai**: 0 fork, 0 release. 14 artifact của Actions đều là `playwright-report`; đã mở cả 14, không có
  nội dung đề án.
- Bản nháp vẫn nằm trong lịch sử Git, trong tag `defence-2026-12-02` và các nhánh từ xa `feat/multi-cwe-p2a`,
  `integration/candidate-int2`, `feat/cwe22-triage`, `feat/multi-cwe-core`. Theo yêu cầu, không viết lại lịch sử,
  không sửa tag và không xóa nhánh. Chỉ chuyển kho sang riêng tư mới che được các bản đó với người ngoài.

**Chuyển sang riêng tư** (chỉ chủ kho làm được):
- **Cách làm:** Settings → General → Danger Zone → Change visibility → Make private, xác nhận tên kho.
- **Hệ quả theo tài liệu GitHub:**
  - sao và người theo dõi bị xóa (hiện là 0);
  - không có fork công khai nào để lại;
  - Dependabot alerts và dependency graph vẫn bật;
  - secret scanning và code scanning không có cho kho riêng tư của tài khoản cá nhân. Hiện chúng đều không dùng;
  - quy tắc bảo vệ nhánh cho kho riêng tư cần gói Pro. Hiện kho không đặt quy tắc nào.
- **GitHub Actions:**
  - Kho riêng tư dùng hạn mức của tài khoản: gói Free có 2 000 phút mỗi tháng (tương đương 12 USD) và 500 MB lưu trữ.
  - Một lượt CI tốn khoảng 27–40 phút; 30 ngày qua có 18 lượt, tức khoảng 500–720 phút, nằm trong hạn mức. API không
    trả về gói của tài khoản nên chưa xác nhận được gói đang dùng.
  - Hết hạn mức mà không có phương thức thanh toán thì lượt chạy bị chặn. Khi đó chạy các bộ kiểm thử cục bộ theo
    [validation.md](validation.md); không tắt kiểm thử.
- **Bàn giao cho người ngoài:**
  - Cộng tác viên của kho cá nhân luôn có quyền ghi, không có quyền chỉ đọc. Nếu hội đồng cần quyền chỉ đọc, chuyển
    kho sang một organization (có vai trò Read), hoặc gửi bản sao mã.
  - Bản clone hay bộ nhớ đệm đã có từ trước không bị thu hồi.

## 8. Hạn chế còn tồn tại

- **Lỗi và hồ sơ cũ:** các lỗi ở mục 3 trong hồ sơ nghiên cứu cũ và trong `minimal-v0.2` được giữ nguyên để tái lập.
- **Nhãn bộ đọc:** ba bản bộ đọc mang cùng tên `minimal-v0.3`. Mọi lượt quét trên bản trình diễn dùng `0b244270`.
- **Xác minh còn thiếu:**
  - chưa xác định dòng gây lỗi Bandit ở PraisonAI;
  - các đợt độc lập Python và lọc chưa được phát lại.
- **Script nghiên cứu và lệnh `docker`:**
  - Một số script nghiên cứu mặc định gọi `localhost:8000` hay `:5173`; nay chúng không tới được bản trình diễn.
  - Script vận hành không ngăn được lệnh `docker` gõ tay, như `-p st-defence` hay `docker volume rm`.
  - `docker system prune -a` lúc bản trình diễn đang dừng sẽ xóa image của nó; phục hồi bằng
    `images-frozen-2026-12-15.tar`.
- **Tài liệu và cổng:**
  - Một số dòng có ngày trong `validation.md` và hai tệp bị khóa còn liên kết tới bản nháp đã gỡ.
  - Slide và tài liệu in, nếu ghi địa chỉ `127.0.0.1:5173`, cần đọc là `127.0.0.1:5180`.

## 9. Trước buổi bảo vệ

1. Chỉ để chạy `st-defence`: dừng `st-rehearsal`, `st-test`, `rtime` và mọi stack phát triển.
2. `powershell -File D:\st-audit\defence\defence.ps1 -Action status`. Nếu đang dừng thì dùng `-Action start`. Lệnh in
   số dòng, revision và ID image; đối chiếu với mục 6.
3. Mở <http://127.0.0.1:5180> (API <http://127.0.0.1:8080/api/v1>), làm theo
   [kịch bản trình diễn](demo/kich-ban-trinh-dien.md). Chỉ chạy kiểm tra chỉ đọc:
   `DEMO_SMOKE_URL=http://127.0.0.1:5180 npx playwright test demo-smoke`.
4. Muốn tập dượt thao tác có ghi: `rehearsal.ps1 -Action start`, dùng <http://127.0.0.1:25173>, xong thì
   `-Action reset` (câu xác nhận `RESET st-rehearsal`), rồi `-Action stop`.
5. Không chạy script nghiên cứu, spec ghi dữ liệu hay lệnh `docker compose` gõ tay nhắm vào `st-defence`.
6. Sự cố: [van-hanh.md](van-hanh.md) mục 5 và `D:\st-audit\defence\ROLLBACK.md`. Khôi phục dữ liệu bằng
   `defence.ps1 -Action restore` (câu xác nhận `RESTORE st-defence`).
