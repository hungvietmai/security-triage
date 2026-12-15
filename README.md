# Security Triage

Đề án nghiên cứu cách **giảm cảnh báo sai (FP) của phân tích tĩnh bảo mật**, dùng Semgrep
và CodeQL. Repository gồm hai phần:

- **Nghiên cứu** ([experiments/](experiments/)): hiện tập trung vào **bằng chứng an toàn viết
  trong CodeQL cho CWE-22 trên Python**. Trên benchmark tổng hợp, v0.2 loại 92,5% FP mà không
  mất TP. Trên mã thật, theo nhãn đã được chủ đề án xác minh, v0.2 vẫn không loại nhầm TP nào
  nhưng chỉ loại được khoảng 9% FP (4/43), còn v0.3 không loại thêm FP nào.
  Trạng thái đầy đủ: **[docs/research.md](docs/research.md)**.
- **Ứng dụng web** ([frontend/](frontend/), [backend/](backend/)): quét một package npm hoặc
  một commit GitHub, chọn một trong 42 profile của form (API nhận thêm `multi-cwe-v0.31` và `multi-cwe-v0.32`, tổng cộng 44 mục
  trong `backend/app/core/config.py`).
  - **Mặc định của form tạo lượt quét:** `multi-cwe-v0.26`, chế độ quét thường, từ 26/11 (chế độ rà sâu từ 26/11:
    `multi-cwe-v0.27`). Trước đó là `multi-cwe-v0.21` (từ 25/11),
    `multi-cwe-v0.19` (từ 24/11), `multi-cwe-v0.18` (từ 23/11), `multi-cwe-v0.12` (từ 20/11) và `multi-cwe-v0.9` (từ
    18/11, sau phép đo của quy tắc G6). Chế độ rà sâu là `multi-cwe-v0.22` (từ 24/11 tới 25/11: `multi-cwe-v0.20`;
    trước 24/11: `multi-cwe-v0.13`).
  - **Mặc định từ 15/12/2026:** `minimal-v0.3`, cho cả biểu mẫu và lời gọi API bỏ trống `profile`.
    Trước đó API dùng `command-injection-v0.1`. `minimal-v0.2` giữ lại để tái lập thực nghiệm của đề án;
    so sánh hai bản ở [docs/plans/app-completion-v03.md](docs/plans/app-completion-v03.md).
  - **CI (`scan-parity`):** quét `curling` với `profile=command-injection-v0.1` ghi rõ và so với CLI; quét `pygoat` và
    `visionmedia/send` với `profile=multi-cwe-v0.8` truyền rõ qua API
    ([docs/validation.md](docs/validation.md)).

  Danh sách profile:
  - `command-injection-v0.1`: CWE-78, JavaScript/Python, Semgrep và CodeQL, gộp cảnh báo theo
    sink và xếp hàng đợi P1→P4;
  - `command-injection-v0.2`: như trên, thêm công cụ bổ trợ vào bước phát hiện (Bandit cho
    Python, eslint-plugin-security cho JavaScript/TypeScript); CodeQL thẩm định bằng truy
    vấn bằng chứng an toàn và ứng viên có bằng chứng là cảnh báo sai được gạn sang danh
    sách riêng. Đã đo trên dữ liệu phát triển, trên các đợt mã chưa từng xem và trên tập phát
    triển của `pairs-v1`
    ([docs/thesis/chuong-3-thuc-nghiem.md](docs/thesis/chuong-3-thuc-nghiem.md));
  - `command-injection-v0.3`: như v0.2, thêm bộ định vị lời gọi JavaScript v1, phạm vi tệp của
    Semgrep do worker quyết định, và quy tắc gạn lệnh hằng cho JavaScript/TypeScript. Đã đo trên
    dữ liệu phát triển và, với cấu hình đóng băng trước, trên tập giữ lại của `pairs-v1`: 9/9 vị
    trí lỗi đã biết được báo, không vị trí nào bị gạn; chỉ có nhãn dương tính
    ([pairs-v1](experiments/evaluation/pairs-v1/README.md));
  - `command-injection-v0.4` (**thử nghiệm**): như v0.3, thêm gói bằng chứng CodeQL cho
    JavaScript/TypeScript (quy tắc G5). Trên tập giữ lại H2, G5 không gạn được mục nào, nên không vào
    luồng chính ([Chương 3 §3.3.5](docs/thesis/chuong-3-thuc-nghiem.md)).
  - `command-injection-v0.5`: như v0.3, nhưng Bandit xuất JSON rồi được chuyển sang SARIF
    (`json-to-sarif-v1`). Bandit sập không còn làm mất lượt; tệp Bandit bỏ qua làm lượt `partial` và có tên tệp. Đây là
    hồ sơ của phép đo CWE-78 Python trên 14 kho độc lập
    ([Chương 3 §3.3.13](docs/thesis/chuong-3-thuc-nghiem.md)). Các hồ sơ ghép tới `multi-cwe-v0.18` dùng `command-injection-v0.3`.
  - `command-injection-v0.6` (**thử nghiệm**): như v0.5. Khi lượt Python chạy dở vì công cụ bỏ qua một số tệp, quy tắc
    cục bộ G2 vẫn được xét cho mục nằm ở tệp mà mọi công cụ đã phân tích, nếu mỗi bước chạy dở ghi rõ tệp nó bỏ qua.
    Mục ở tệp bị bỏ qua, hay khi không biết tệp nào bị bỏ qua, được giữ như v0.5
    ([plans/multi-cwe.md §35](docs/plans/multi-cwe.md)).
  - `command-injection-v0.7` (thành viên CWE-78 của `multi-cwe-v0.19`, chế độ quét thường từ 24/11 tới 25/11): như v0.6, thêm sổ lý do cho từng cảnh báo và quy tắc G8 (danh sách đối số
    hằng) ([plans/multi-cwe.md §40](docs/plans/multi-cwe.md)).
  - `command-injection-v0.8` (thành viên CWE-78 của `multi-cwe-v0.20`, chế độ rà sâu từ 24/11 tới 25/11): như v0.7, thêm quy tắc G9 cho Python. Hệ thống chứng minh lệnh của lời
    gọi chỉ gồm hằng (chuỗi viết sẵn, phép ghép và định dạng trên hằng, tên gán đúng một lần cho hằng); Joern đọc lại
    cùng lời gọi trên đồ thị mã của riêng nó. Mục chỉ bị gạn khi cả hai cùng đồng ý và mọi lý do báo đã được trả lời.
    Worker phải được dựng kèm Joern (mục [Scanner trong worker](#scanner-trong-worker)); thiếu Joern thì G9 không gạn
    gì. Trên tập kiểm thứ hai (11 ca), G9 gạn thêm 5 mục so với v0.7 và không gạn nhầm mục nào
    ([plans/pipeline-v2.md](docs/plans/pipeline-v2.md), mục 8).
  - `path-traversal-v0.2`: CWE-22, Python, CodeQL với bằng chứng an toàn v0.2. Cảnh báo có
    bằng chứng an toàn xuống cuối hàng đợi, không bị xóa.
  - `path-traversal-v0.4` (**thử nghiệm**): như v0.2, cùng quyết định, thêm sổ lý do theo từng luồng (sink, nguồn). Từ
    khung chi tiết mục, người rà mở đúng kết quả trong `report.sarif`
    ([plans/multi-cwe.md §41](docs/plans/multi-cwe.md)).
  - `path-traversal-v0.5` (**thử nghiệm**): như v0.4, sửa lỗi D6. Mọi vị trí có cảnh báo gốc hay kết quả bằng chứng
    không nêu nguồn đều được giữ, kể cả khi truy vấn bằng chứng im lặng; lý do nêu mã cảnh báo trong SARIF gốc
    ([plans/multi-cwe.md §42](docs/plans/multi-cwe.md)).
  - `multi-cwe-v0.1`: quét CWE-78 và CWE-22 trong **một lượt**, ghép `command-injection-v0.3`
    với `path-traversal-v0.2` trên cùng một database CodeQL. Mỗi cảnh báo thuộc đúng một nhóm
    CWE và được thẩm định bằng profile của nhóm đó. Mới kiểm chứng kỹ thuật trên dữ liệu phát
    triển ([docs/plans/multi-cwe.md](docs/plans/multi-cwe.md)); cách dùng ở
    [mục dưới](#quét-nhiều-cwe-trong-một-lượt).
  - `multi-cwe-v0.2`: như `multi-cwe-v0.1`, thêm nhóm **SQL injection (CWE-89)** cho Python và
    JavaScript/TypeScript bằng truy vấn chuẩn của CodeQL trên cùng database. Ở phiên bản này CWE-89
    **chỉ được phát hiện và giữ**: chưa có chính sách xếp hạng, chưa có điều kiện gạn, mọi cảnh báo
    ở danh sách rà chính. Mới kiểm chứng kỹ thuật trên dữ liệu phát triển.
  - `multi-cwe-v0.3`: như `multi-cwe-v0.2`, nhưng nhóm CWE-89 chạy thêm **Semgrep** (37 file luật
    thượng nguồn nguyên văn, Python và JavaScript/TypeScript) và **Bandit** (Python). Cảnh báo của
    các công cụ chỉ được gộp khi cùng nằm trong một lời gọi thực thi truy vấn SQL của Python; mọi
    trường hợp khác là mục rà riêng. Vẫn chỉ phát hiện và giữ. Đã đo trên dữ liệu phát triển có nhãn
    ([docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 21).
  - `multi-cwe-v0.4` (**thử nghiệm**): như `multi-cwe-v0.3`, thêm một bước gộp cho Python. Cảnh báo
    Bandit B608 ở câu gán dựng chuỗi SQL được nối với cảnh báo CodeQL hoặc Semgrep tại lời gọi
    thực thi chuỗi đó, khi biến chỉ được gán một lần và chỉ được đọc ở đúng lời gọi ấy. Đo bằng cách
    chạy lại phép gộp trên SARIF đã lưu của tập SVEN
    ([docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 23).
  - `multi-cwe-v0.5` (**thử nghiệm**): ba nhóm của `multi-cwe-v0.4`, thêm nhóm **cross-site
    scripting (CWE-79)** cho JavaScript/TypeScript: bảy truy vấn XSS chuẩn của CodeQL
    (`Security/CWE-079/`) chạy trên cùng database. CWE-79 **chỉ được phát hiện và giữ**. Ba nhóm cũ
    cho đúng kết quả của `v0.4`. Trên tập có nhãn OSSF CVE Benchmark, CWE-79 phát hiện 14 trong 41 ca
    đo được; nhãn của tập này không độc lập với CodeQL
    ([docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 24). Semgrep cho CWE-79 đã được đo trên
    một tập nhãn độc lập: tìm thêm 9 ca đúng nhưng thêm hàng nghìn mục rà, nên không được tích hợp
    (mục 25).
  - `multi-cwe-v0.6` (**thử nghiệm**): bốn nhóm của `multi-cwe-v0.5`, thêm nhóm **server-side
    request forgery (CWE-918)** cho Python và JavaScript/TypeScript: các truy vấn SSRF phía máy chủ
    của CodeQL (`py/full-ssrf`, `py/partial-ssrf`, `js/request-forgery`) chạy trên cùng database.
    CWE-918 **chỉ được phát hiện và giữ**. Bốn nhóm cũ cho đúng kết quả của `v0.5`. Trên 64 advisory
    GHSA có nhãn độc lập, CWE-918 chỉ phát hiện **1/20 ca Python và 2/21 ca JS/TS**; nhiều ca nằm ngoài
    mô hình nguồn hay framework của CodeQL ([docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 26
    và 27).
  - `multi-cwe-v0.7` (**thử nghiệm, phiên bản đã đo**): năm nhóm của `multi-cwe-v0.6`, thêm CWE-22 cho
    JavaScript/TypeScript (`js/path-injection`, `js/zipslip`) thành một **nhóm riêng**
    (`path-traversal-js`), chỉ phát hiện và giữ.
    - Đo một lần trên 25 advisory npm giữ lại: 7/52 vị trí lỗi đã biết, 4/15 ca, 11 mục, 0 bị gạn.
    - Giữ nguyên để tra cứu và tái lập ([Chương 3 §3.3.6](docs/thesis/chuong-3-thuc-nghiem.md),
      [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 28).
  - `multi-cwe-v0.8` (**thử nghiệm**, ngay sau mặc định trong form): năm nhóm, năm mã CWE. CWE-22 là **một** nhóm
    cho Python và JavaScript/TypeScript, mỗi ngôn ngữ một thành viên:
    - Python: `path-traversal-v0.2`, bằng chứng an toàn như trước;
    - JavaScript/TypeScript: hai truy vấn của `v0.7`, mọi cảnh báo ở danh sách rà;
    - lượt quét và báo cáo ghi trạng thái, profile và số liệu theo ngôn ngữ.
    - Trên dữ liệu phát triển và trên đầu ra đã lưu, nó cho cùng cảnh báo và quyết định như `v0.7`.
  - `multi-cwe-v0.12` (**chế độ quét thường từ 20/11 tới 22/11**; từ 23/11 là `multi-cwe-v0.18`): `multi-cwe-v0.9` với
    thành viên CWE-89 `sql-injection-v0.4`: CWE-89 Python chỉ chạy CodeQL và Semgrep trên cùng phạm vi tệp, gộp theo
    lời gọi SQL, không chạy Bandit. Các nhóm khác giống hệt `multi-cwe-v0.9`.
  - `multi-cwe-v0.13` (**chế độ rà sâu tới 24/11**; sau đó `multi-cwe-v0.20`, từ 25/11 `multi-cwe-v0.22`): CWE-89 Python chạy thêm Bandit và nối B608 với
    lời gọi chạy chuỗi SQL.
    - Bandit xuất JSON rồi được chuyển sang SARIF (thành viên `sql-injection-v0.5`), vì bộ định dạng SARIF của Bandit
      1.9.4 có thể lỗi trên chuỗi SQL nhiều dòng và làm mất mọi cảnh báo của lượt.
    - `multi-cwe-v0.9` là bản rà sâu đã đo, Bandit tự viết SARIF. Với cùng commit mà Bandit của nó chạy xong, hai bản cho
      cùng mục.
    - So hai chế độ trên cùng commit: trong giao diện, nhập mã lượt mốc ở trang lượt quét (trang
      `/scans/{id}/compare/{mốc}`; mỗi cảnh báo của mục thay đổi mở được đúng kết quả SARIF gốc), hoặc
      `GET /api/v1/scans/{rà sâu}/compare/{quét thường}`, hoặc
      `python tools/triage_cli.py modes --api … --github OWNER/REPO@COMMIT --output …` (lệnh `modes` và tùy chọn `--mode`
      vẫn gọi cặp `multi-cwe-v0.12`/`multi-cwe-v0.13`; hai chế độ hiện hành chạy bằng `--profile multi-cwe-v0.26` và
      `--profile multi-cwe-v0.27`, rồi `compare`). Kết quả cho biết mục nào chỉ
      có ở rà sâu, mục nào đã gộp thêm cảnh báo, bước nào chạy dở. Cách chọn chế độ và kịch bản CI:
      [docs/demo/README.md](docs/demo/README.md), Flow 3; [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 33.
  - `multi-cwe-v0.14` (**thử nghiệm**, ngay sau `v0.9` trong form): chế độ rà sâu `v0.13` có danh sách rà xếp theo
    bằng chứng (`evidence-order-v1`). Thứ tự xét lần lượt:
    1. mục có đường dữ liệu do công cụ báo;
    2. mục có cảnh báo nằm trên lời gọi thực thi đã định vị;
    3. số công cụ cùng báo.

    Cùng mục, cùng mức và cùng quyết định gạn như `v0.13`; mỗi mục ghi lý do ưu tiên. Muốn xem thứ tự cũ thì dùng
    `GET /api/v1/scans/{id}/units?order=queue`; với lượt quét khác, `order=evidence` cho thứ tự mới.
    - Đã đo một lần trên E7–E10. Với CWE-89, thứ tự này giúp gặp lỗi thật sớm hơn danh sách hiện tại (thêm ca vào 10
      mục đầu ở 3 kho, không kho nào giảm). Nhưng nó ngang thứ tự theo mức nghiêm trọng, và đẩy xuống các ca chỉ
      Bandit thấy, nên không tích hợp.
    - Chi tiết: [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 36, và Chương 3, mục 3.3.15.
  - `multi-cwe-v0.15`, `multi-cwe-v0.16`, `multi-cwe-v0.17` (**thử nghiệm**, sau `v0.14` trong form):
    - hai chế độ quét CWE-89 (thường, rà sâu) có phạm vi tệp khai báo. Semgrep của CWE-89 đọc cùng tệp khi chạy riêng
      hay trong hồ sơ ghép, và mục ở mã kiểm thử có trạng thái **ngoài phạm vi rà**: được lưu, truy được về SARIF và
      liệt kê theo tệp trong báo cáo, nhưng không vào danh sách rà;
    - `v0.17` thêm phép gộp cùng điểm: cảnh báo Bandit B608 ở cùng biểu thức hay cùng lời gọi với một mục CodeQL hay
      Semgrep vào mục đó, không gạn gì;
    - chi tiết: [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 38, và Chương 3, mục 3.3.16.
  - `multi-cwe-v0.19` (**chế độ quét thường từ 24/11 tới 25/11**; từ 25/11 là `multi-cwe-v0.21`): `multi-cwe-v0.18` với
    thành viên CWE-78 `command-injection-v0.7` (sổ lý do cho từng cảnh báo, quy tắc G8, Bandit qua JSON, lượt chạy dở
    xét theo từng mục). Mọi nhóm khác và JavaScript/TypeScript giống hệt `multi-cwe-v0.18`.
  - `multi-cwe-v0.20` (**chế độ rà sâu từ 24/11 tới 25/11**; từ 25/11 là `multi-cwe-v0.22`): `multi-cwe-v0.13` với
    thành viên CWE-78
    `command-injection-v0.8` (như v0.7, thêm quy tắc G9 do Joern xác nhận). Worker không có Joern vẫn quét xong; G9 khi
    đó không gạn gì và CWE-78 cho đúng quyết định của quét thường. Nhóm CWE-22 vẫn là của `multi-cwe-v0.13`.

    Thành viên CWE-78 của hai hồ sơ này đã được đo một lần trên 11 ca độc lập (24/11), ở dạng hồ sơ đơn: `v0.7` gạn 33
    trong 235 mục, `v0.8` thêm 5; không mục bị gạn nào là lỗi đã biết và không ca nào mất. Theo thước đo trước–sau, cả
    hai mục tiêu đạt; phần phát hiện thêm đến từ Bandit; so với CodeQL (K3) thì không đạt. Việc ghép vào hai hồ sơ
    ghép không đổi các số đó; nghiệm thu hồ sơ ghép và hướng mở rộng: [docs/plans/pipeline-v2.md](docs/plans/pipeline-v2.md),
    mục 11 và 12.
  - `multi-cwe-v0.21` (**chế độ quét thường từ 25/11 tới 26/11**; từ 26/11 là `multi-cwe-v0.26`) và `multi-cwe-v0.22`
    (**chế độ rà sâu từ 25/11 tới 26/11**; từ 26/11 là `multi-cwe-v0.27`): `multi-cwe-v0.19` và
    `multi-cwe-v0.20` với thành viên CWE-78 `command-injection-v0.9` và `command-injection-v0.10`. Hai thành viên này là
    `v0.7` và `v0.8` thêm **phạm vi rà** cho Python: sau thẩm định, mục còn ở danh sách rà mà nằm ở mã kiểm thử ra khỏi
    danh sách rà. Mục đó vẫn được lưu, có trong SARIF và được đếm riêng, không tính là đã gạn; mục đã gạn theo bằng
    chứng giữ nguyên. Đo một lần trên tập kiểm thứ ba (7 kho, 1 ca): danh sách rà từ 147 còn 66 mục và từ 121
    còn 64 mục; trong 81 mục bị đưa ra, 14 mục có nhãn (13 sai, 1 chưa xác định, 0 đúng); phần phát hiện chưa đủ
    dữ liệu
    ([docs/plans/pipeline-v2.md](docs/plans/pipeline-v2.md), mục 13 và 14).

    Chủ đề án quyết định đổi ngày 25/11, sau khi quy tắc chốt trước của phép đo đó cho "đủ điều kiện đổi". Đọc
    kèm quyết định: phạm vi rà là quyết định theo tệp, không phải bằng chứng rằng cảnh báo sai; "không mất ca" trên
    tập đó chỉ đạt theo nghĩa rỗng, vì không danh sách nào tìm được ca duy nhất; khi bật phạm vi rà, rà sâu chỉ ít
    hơn quét thường 2 mục trên tập đó; rà sâu vẫn cần worker có Joern. Hai hồ sơ trước còn trong form với nhãn
    "bản trước 25/11" ([docs/plans/pipeline-v2.md](docs/plans/pipeline-v2.md), mục 15).
  - `multi-cwe-v0.23` và `multi-cwe-v0.24` (**thử nghiệm**, không phải chế độ của form): `multi-cwe-v0.21` và
    `multi-cwe-v0.22` với thành viên CWE-89 `sql-injection-v0.6` và `sql-injection-v0.7`, tức phạm vi rà cho mã kiểm
    thử ở cả hai nhóm có công cụ bắt mẫu (CWE-78 và CWE-89 Python). Chỉ ghép lại thành viên đã có, không thêm mã xử
    lý. Căn cứ là phép tính lại trên dữ liệu đã lưu của năm nhóm: mục ở mã kiểm thử gần như chỉ có ở hai nhóm này
    ([docs/plans/pipeline-v2.md](docs/plans/pipeline-v2.md), mục 16).
  - `multi-cwe-v0.25` (**thử nghiệm**, không phải chế độ của form): `multi-cwe-v0.24` với thành viên CWE-89
    `sql-injection-v0.9`, tức thêm **bước gạn theo bằng chứng cho CWE-89 Python** (quy tắc G10). Một mục chỉ có
    cảnh báo Bandit B608 bị gạn khi hệ thống chứng minh mọi giá trị đưa vào văn bản SQL được báo là hằng, số
    hoặc placeholder, và truy vấn bằng chứng của CodeQL xác nhận đúng biểu thức đó. Chỉ có tác dụng ở chế độ rà
    sâu (quét thường không chạy Bandit cho CWE-89). Đã qua cổng trên dữ liệu phát triển; phần gạn được nhỏ: 89/1 671
    mục rà sâu CWE-89 (5,3 %) ở khối phát triển, tối đa 7/293 (2,4 %) ở khối 7 kho đã lưu. Đã đo trên 17 kho mới ngày
    26/11: theo tiêu chí chốt trước, không an toàn như đã xây (5/24 mục bị gạn được đọc mù là chưa xác định) và không làm
    danh sách rà ngắn đi ở kho nào (64 mục bị gạn đều ở mã kiểm thử vốn ngoài phạm vi rà); giữ ở mức thử nghiệm
    ([docs/plans/pipeline-v2.md](docs/plans/pipeline-v2.md), mục 18 và 19).
  - `multi-cwe-v0.31` (**thử nghiệm, chỉ chọn qua API**): `multi-cwe-v0.27` với thành viên CWE-89
    `sql-injection-v0.10`. Python tính bằng chứng giá trị SQL (L1), áp dụng phạm vi rà rồi chia
    `bandit-base-list-v1`: mục đã chứng minh và mục chỉ Semgrep báo vào danh sách tham khảo,
    mục có Bandit hoặc CodeQL còn lại vào danh sách rà. Giữ nguyên trạng thái của mọi mục.
    Danh sách nằm trong cột `unit_assessments.review_list` (migration 0010): số "rà" của nhóm bỏ
    mục tham khảo ra, có số "tham khảo" riêng, bộ lọc "Danh sách rà / Tham khảo" và lý do trong
    giao diện, báo cáo, so sánh và SARIF xuất. Nghiệm thu trên stack (DIRAC, erpnext): 32/32 phép
    kiểm, tập D trùng từng mục với chuỗi nghiên cứu.
    Xem [đặc tả](profiles/sql-injection-v0.10/LIST.md).
  - `multi-cwe-v0.26` (**chế độ quét thường, mặc định của form từ 26/11**, mục đầu của form) và `multi-cwe-v0.27`
    (**chế độ rà sâu từ 26/11**, mục thứ hai của form): `multi-cwe-v0.21` và `multi-cwe-v0.22` với thành viên CWE-78
    `command-injection-v0.11` và `command-injection-v0.12`. Python và các nhóm khác không đổi. Với **CWE-78 của
    JavaScript/TypeScript**:
    - bốn luật Semgrep của dự án cho lệnh shell ghép từ phần không phải hằng, ở các dạng mà luật gốc và ESLint không
      nêu (`promisify(exec)`, `shell` qua biến tùy chọn, `cmd /c`, `execFile` gọi một shell);
    - bộ định vị lời gọi v2;
    - phạm vi rà cho thư mục kiểm thử (`test/`, `tests/`, `testing/`): mục ở đó vẫn được lưu, đếm riêng, không tính
      là đã gạn.
    Phần này thêm mục rà, không bớt cảnh báo sai. Đo một lần trên tập kiểm mới (26/11, 21 ca ở 21 kho, nhãn do trợ lý
    AI gán, chủ đề án chưa duyệt): theo quy tắc chốt trước là đủ điều kiện; tìm 18 ca so với 13 của chế độ trước và
    8–11 của từng công cụ chạy riêng, không mất ca nào; 5 ca chỉ có nhờ luật `promisify(exec)`, ba luật còn lại
    không báo gì; danh sách rà có 28 mục sai có nhãn so với 6–7 của một công cụ, tức yêu cầu giảm cảnh báo sai chưa
    đạt cho JS/TS ([docs/plans/pipeline-v2.md](docs/plans/pipeline-v2.md), mục 22.7 và 22.8).
    Một luồng JS/TS riêng theo bằng chứng (`command-injection-js-v0.1`, hồ sơ ghép thử nghiệm `multi-cwe-v0.28`) đã
    được xây và đo một lần trên dữ liệu mới (27/11): danh sách rà của nó tìm nhiều ca hơn từng công cụ nhưng không
    ít mục sai hơn công cụ nào, nên không đạt và không được đưa vào ứng dụng
    ([docs/plans/pipeline-js.md](docs/plans/pipeline-js.md), mục 10).
    Luồng Python cho CWE-22 và CWE-79 (27/11, giai đoạn 1): hai thành viên thử nghiệm chạy CodeQL, Semgrep và
    Bandit và gộp theo lời gọi (`path-traversal-v0.6`, `cross-site-scripting-py-v0.1`, hồ sơ ghép
    `multi-cwe-v0.29`; giai đoạn 2a thêm bước rào chắn cho CWE-22 trong `multi-cwe-v0.30`). Đo một lần trên tập giữ
    lại (27/11): CWE-22 "đạt một phần", CWE-79 "không đạt"; bước rào chắn không gạn mục nào nên danh sách rà không ít
    mục sai hơn công cụ nào; chưa đưa vào ứng dụng ([docs/plans/pipeline-py.md](docs/plans/pipeline-py.md), mục 13).
  - `multi-cwe-v0.18` (**chế độ quét thường từ 23/11 tới 24/11**; từ 24/11 là `multi-cwe-v0.19`): `multi-cwe-v0.12` với
    hai thành viên CWE-22 có sổ lý do:
    - `path-traversal-v0.5` cho Python;
    - `path-traversal-js-v0.4` cho JavaScript/TypeScript: G6 với sổ lý do cho từng cảnh báo, gồm điều kiện, phạm vi
      bằng chứng, giả định và liên kết SARIF.

    Đo một lần trên 24 ca NVD mới. Pipeline giữ đủ 5/5 ca của CodeQL, không thêm ca nào, và có cùng 19 cảnh báo sai
    đã xác nhận. Lợi ích là truy vết, không phải giảm cảnh báo sai. Chi tiết:
    [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 42, và Chương 3, mục 3.3.20.
    - `multi-cwe-v0.9` là `multi-cwe-v0.8` cộng quy tắc gạn **G6** cho
    CWE-22 JavaScript/TypeScript (thành viên `path-traversal-js-v0.3`, gói
    `rules/codeql/path-traversal-evidence-js-v0.1`): chỉ gạn cảnh báo `js/path-injection` khi CodeQL chứng minh toàn bộ
    đường dẫn do máy chủ chọn (thư mục cố định, vị trí mà cấu hình multer đã chứng minh đặt cho tệp tải lên).
    - Tập dự trữ CWE-22: 26 mục, 0 gạn. Tập bổ sung chọn theo cơ chế: 153 → 69 mục, 84 gạn đúng ở 3 phép kiểm độc
      lập thuộc 6 kho, 0 gạn nhầm ([Chương 3 §3.3.7](docs/thesis/chuong-3-thuc-nghiem.md),
      [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 29).
  - `multi-cwe-v0.10` (**thí điểm CWE-1471**, sau `v0.8` trong form): `multi-cwe-v0.9` cộng nhóm `parser-differential`
    (thành viên `parser-differential-js-v0.1`, gói `rules/codeql/parser-differential-js-v0.1`): một truy vấn của đề án
    ghép bước kiểm tra với các bộ đọc body cùng đọc `Content-Type`, và quy tắc **G7** đối chiếu chúng trên các giá trị
    thử theo ngữ pháp `media-type`.
    - Hono (ca phát triển): CodeQL và Semgrep chạy riêng bỏ sót; G7 cho giá trị chứng minh và phân biệt trước và sau vá
      theo lớp của advisory, nhưng giữ cùng một mục ở cả hai. Fastify và Qwik (hai ca giữ lại):
      không cấu hình nào trúng ([Chương 3 §3.3.8](docs/thesis/chuong-3-thuc-nghiem.md), [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 30).
  - `multi-cwe-v0.11` (**thử nghiệm đã đo, đợt SSRF trên dự án MCP**, ngay sau `multi-cwe-v0.10` trong form): `multi-cwe-v0.9` với thành viên
    CWE-918 `ssrf-v0.2` (gói `rules/codeql/ssrf-mcp-py-v0.1`, `rules/codeql/ssrf-mcp-js-v0.1`): các truy vấn SSRF chuẩn
    cộng một truy vấn của đề án lấy đầu vào lời gọi công cụ MCP làm nguồn.
    - 8 kho MCP giữ lại: 2/8 (CodeQL riêng 0/8, Semgrep riêng 3/8, cả hai ca đều được Semgrep thấy); không tích hợp
      ([docs/plans/multi-cwe.md](docs/plans/multi-cwe.md), mục 31).
  Chi tiết: **[docs/architecture.md](docs/architecture.md)**.

## Tài liệu

| Tài liệu | Nội dung |
|---|---|
| [docs/research.md](docs/research.md) | Câu hỏi nghiên cứu, diễn tiến, kết quả, việc còn mở, quy ước tài liệu |
| [docs/architecture.md](docs/architecture.md) | Kiến trúc ứng dụng, luồng quét, dữ liệu, API, những gì chưa có |
| [docs/van-hanh.md](docs/van-hanh.md) | Hướng dẫn vận hành: khởi động, nâng cấp, sao lưu, giới hạn, sự cố |
| [docs/demo/kich-ban-trinh-dien.md](docs/demo/kich-ban-trinh-dien.md) | Kịch bản trình diễn khi bảo vệ và kiểm tra tự động trên stack thật |
| [docs/plans/app-completion.md](docs/plans/app-completion.md) | Hoàn thiện ứng dụng (14/12/2026): hạng mục, trạng thái, bằng chứng kiểm thử |
| [docs/validation.md](docs/validation.md) | Hook, CI, kết quả kiểm chứng đã ghi nhận, lỗi đã biết |
| [docs/plans/multi-cwe.md](docs/plans/multi-cwe.md) | Kế hoạch (chưa triển khai): kiến trúc đa CWE, đặc tả bất biến, đầu việc P1a/P1b |
| [docs/thesis/](docs/thesis/README.md) | Hồ sơ đề án: bản thảo ba chương và Kết luận, đối chiếu cam kết đề cương, bảng tiêu chí, hướng dẫn trình diễn, tiến độ |
| [docs/performance.md](docs/performance.md) | Số đo hiệu năng backend (2026-10-07) |
| [docs/demo/](docs/demo/README.md) | Demo toàn stack quét `curling@0.2.0` (2026-10-08) |
| [experiments/README.md](experiments/README.md) | Bản đồ thư mục thực nghiệm, cách chạy, danh sách tài liệu bị khóa |
| [AGENTS.md](AGENTS.md), [backend/AGENTS.md](backend/AGENTS.md), [frontend/AGENTS.md](frontend/AGENTS.md), [experiments/AGENTS.md](experiments/AGENTS.md) | Quy ước code, commit, test (tiếng Anh) |

[SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md](SECURITY_TRIAGE_AGENT_HANDOFF_2026-10-20.md) là ảnh
chụp ngày 20/10, đã bị khóa bởi đợt C nên không cập nhật nữa. Trạng thái hiện tại xem ở
[docs/research.md](docs/research.md).

## Chạy toàn bộ bằng Docker

Yêu cầu duy nhất: Docker Desktop hoặc Docker Engine kèm **Compose >= 2.24.4**.
Không cần cài Node.js, Python, PostgreSQL hay Redis trên máy.

```bash
docker compose up --build -d
docker compose ps -a
```

Lần đầu cần tải image và build dependencies; image worker tải thêm bundle CodeQL đã pin. `migrate` và `storage-init` tự chạy;
hai service này kết thúc với `Exited (0)` là bình thường. API chờ migration, bucket
và Redis sẵn sàng; FE/worker chờ API healthy.

- Giao diện: <http://localhost:5173>
- Swagger: <http://localhost:8000/api/docs>
- Readiness: <http://localhost:8000/api/v1/health/ready>

Tạo một dự án trên FE; dữ liệu được lưu thật trong PostgreSQL.

```bash
docker compose logs -f api worker
docker compose stop
docker compose start
docker compose down
```

Các service chạy lâu dài dùng `restart: unless-stopped`, tự khởi động lại khi crash
hoặc khi Docker khởi động lại (trừ khi bạn đã `stop`/`down`).
`down` giữ các named volume. Chỉ dùng `down --volumes` khi chủ động muốn xóa dữ liệu local.

Dự án, bản mã nguồn và lượt quét được lưu trữ, chuyển vào Thùng rác, khôi phục hay xóa vĩnh viễn ngay trên
giao diện (từ 15/12/2026), luôn sau khi xem phạm vi ảnh hưởng; xóa vĩnh viễn chỉ từ Thùng rác và phải gõ
đúng tên. Dữ liệu thực nghiệm của đề án có cờ bảo vệ nên chỉ lưu trữ được. Chi tiết, kiểm tra toàn vẹn
(`python -m scripts.check_integrity`) và cách tách dữ liệu kiểm thử khỏi stack trình diễn:
[docs/van-hanh.md](docs/van-hanh.md) mục 8.

Lượt quét kết thúc ở một trong năm trạng thái: hoàn tất, hoàn tất một phần, thất bại, bị gián
đoạn, đã hủy (từ 2026-12-01). Worker chết hay khởi động lại giữa chừng thì lượt quét thành "bị
gián đoạn" (ngay khi worker sẵn sàng lại, hoặc sau tối đa `SCAN_LEASE_SECONDS`, mặc định 180
giây); trang lượt quét có nút hủy và quét lại. Redis không sẵn sàng lúc gửi thì API trả 503 và
ghi lượt quét là thất bại. Trang Hệ thống báo cả worker quét và công cụ của nó (Joern thiếu thì
ghi "không có"). Dựng stack trình diễn từ một commit xác định: [docs/demo/demo-build.md](docs/demo/demo-build.md).
Chạy lại `docker compose up --build -d` sau khi thay đổi dependencies hoặc migration.

## Quét nhiều CWE trong một lượt

1. Mở một dự án, bấm **Tạo scan**, chọn profile **"CWE-78 + CWE-22 · Đa CWE trong một lượt
   quét"** (`multi-cwe-v0.1`), rồi nhập package npm hoặc commit GitHub như thường lệ.
2. Trang lượt quét tự cập nhật. Khi quét xong, bảng **Nhóm phân tích (CWE)** cho biết với từng
   nhóm: profile nào đã thẩm định, lượt chạy của nhóm kết thúc ra sao, các bước bằng chứng của
   nhóm ở trạng thái nào, và có bao nhiêu đơn vị ở danh sách rà chính, đã gạn, hoặc được giữ lại
   vì chưa xếp hạng được.
3. Bấm tên một nhóm để lọc đơn vị theo CWE; bộ lọc nằm trong URL (`?family=path-traversal`) và kết
   hợp được với mức ưu tiên, công cụ và danh sách "Đã gạn".
4. Trong bảng đơn vị, cột **Thẩm định** là quyết định gạn, cột **Bằng chứng** là trạng thái bằng
   chứng. Hai cột này khác nhau có chủ ý: thiếu bằng chứng, bằng chứng mâu thuẫn hay lượt quét
   chạy dở đều giữ cảnh báo ở danh sách rà chính.
5. Mở một đơn vị để xem nhóm, lý do giữ hoặc gạn, bằng chứng, và với từng cảnh báo gốc: nhãn CWE
   do công cụ báo, CWE theo rule đã ghim và lượt chạy đã sinh ra nó.
6. Cuối trang, **Báo cáo trước–sau** có bảng theo từng nhóm; tải báo cáo JSON hoặc SARIF hợp nhất
   (mỗi cảnh báo mang nhóm và CWE; cảnh báo đã gạn có `suppressions`, không bị xóa).

Profile **"CWE-78 + CWE-22 + CWE-89 · Đa CWE, SQL injection chỉ phát hiện và giữ"**
(`multi-cwe-v0.2`) dùng y như trên và có thêm nhóm `sql-injection`. Đơn vị của nhóm này luôn ở mức
U ("chưa xếp hạng"), luôn ở danh sách rà chính, cột **Bằng chứng** ghi "Chưa đủ bằng chứng" và
SARIF không bao giờ gắn `suppressions` cho chúng. Với JavaScript/TypeScript, một cảnh báo của
`js/sql-injection` mang cả ba CWE mà rule ánh xạ tới (CWE-89, CWE-90, CWE-943).

Profile **"CWE-78 + CWE-22 + CWE-89 · SQL injection bằng Semgrep, Bandit và CodeQL"**
(`multi-cwe-v0.3`) giống `multi-cwe-v0.2`, nhưng nhóm `sql-injection` có ba lượt chạy:
`semgrep-sql-injection`, `bandit-sql-injection` (chỉ Python) và `codeql-sql-injection`. Một đơn vị
chứa cảnh báo của nhiều công cụ chỉ khi mọi vùng được báo nằm trong cùng một lời gọi thực thi truy
vấn (`execute`, `executemany`, `executescript`, `raw`, `extra`, `RawSQL`) của Python; khi không xác
định được lời gọi, mỗi vị trí của mỗi công cụ là một đơn vị riêng. Trong chi tiết đơn vị, mỗi cảnh
báo gốc giữ lượt chạy, rule và nhãn CWE của chính công cụ. Một lượt công cụ lỗi làm lượt quét "chạy
dở", nhưng cảnh báo của các công cụ còn lại vẫn ở danh sách rà.

Profile thử nghiệm **"CWE-78 + CWE-22 + CWE-89 · Thử nghiệm: nối cảnh báo Bandit với lời gọi SQL"**
(`multi-cwe-v0.4`) giống `multi-cwe-v0.3`, cùng công cụ và luật. Thêm một bước: cảnh báo Bandit
B608 ở dòng dựng câu SQL (`sql = "..." % x`) vào cùng đơn vị với cảnh báo CodeQL hoặc Semgrep ở lời
gọi `execute(sql)`, khi biến chỉ được gán một lần và chỉ được đọc ở lời gọi đó. Có phép gán lại,
nhiều lời gọi hay hàm bọc thì vẫn là đơn vị riêng. Cảnh báo được nối giữ vị trí gốc; chi tiết đơn vị
ghi biến và câu gán đã nối nó.

Profile thử nghiệm **"CWE-78 + CWE-22 + CWE-89 + CWE-79 · Thử nghiệm: thêm XSS cho
JavaScript/TypeScript"** (`multi-cwe-v0.5`) giữ nguyên ba nhóm của `multi-cwe-v0.4` (cùng manifest)
và thêm nhóm "CWE-79 · Cross-site scripting (XSS)". Nhóm này chạy bảy truy vấn XSS chuẩn của CodeQL
(phản xạ, lưu trữ, dựa trên DOM, qua văn bản DOM, qua ngoại lệ, plugin jQuery, thư viện dựng HTML)
trong một lượt `codeql-cross-site-scripting` trên database JavaScript dùng chung. Mỗi vị trí CodeQL
báo là một mục ở mức U trong danh sách rà chính; cảnh báo XSS không bao giờ chung mục với cảnh báo
của nhóm khác, kể cả khi trùng dòng. Lượt XSS lỗi hay chạy dở chỉ ảnh hưởng nhóm CWE-79.

Profile thử nghiệm **"CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: thêm SSRF cho Python
và JavaScript/TypeScript"** (`multi-cwe-v0.6`) giữ nguyên bốn nhóm của `multi-cwe-v0.5` (cùng
manifest) và thêm nhóm "CWE-918 · Server-side request forgery (SSRF)". Nhóm này chạy các truy vấn
SSRF phía máy chủ của CodeQL (`py/full-ssrf`, `py/partial-ssrf` cho Python, `js/request-forgery` cho
JavaScript/TypeScript) trong lượt `codeql-ssrf` trên database dùng chung của mỗi ngôn ngữ. Mỗi vị trí
CodeQL báo là một mục ở mức U trong danh sách rà chính. Truy vấn yêu cầu do trình duyệt gửi
(`js/client-side-request-forgery`) cũng mang nhãn CWE-918 nhưng không thuộc nhóm này. Lượt SSRF của
một ngôn ngữ lỗi hay chạy dở chỉ ảnh hưởng nhóm CWE-918 ở ngôn ngữ đó.

Giới hạn: CWE-22 có thẩm định bằng bằng chứng trên Python, còn trên JavaScript/TypeScript (từ
`multi-cwe-v0.7`, một nhóm ở `multi-cwe-v0.8`) chỉ phát hiện và giữ; CWE-79 chỉ có trên JavaScript/TypeScript; CWE-89 chưa gộp cảnh báo giữa công cụ ở JavaScript/TypeScript
(chưa có bộ định vị lời gọi), và trên dữ liệu đã đo Semgrep và Bandit làm tăng đáng kể số mục cần rà
(mục 21.6 của kế hoạch); lượt quét ghép chạy lâu hơn một profile đơn nhưng chỉ tạo database CodeQL
một lần. Profile đơn và `multi-cwe-v0.1` vẫn dùng được như trước.

## Phát triển trong Docker, tự tải lại code

```bash
docker compose -f compose.yaml -f compose.dev.yaml up --build -d
```

FE dùng Vite HMR, API dùng Uvicorn reload. `app/`, `migrations/`, `scripts/` (và `tests/`
cho service test) được mount từ máy nên không cần build lại khi sửa. Sửa task Celery thì restart worker:

```bash
docker compose -f compose.yaml -f compose.dev.yaml restart worker
```

Vẫn truy cập FE tại cổng 5173. Chế độ dev mở thêm PostgreSQL tại localhost:5432
và S3 tại localhost:8333. Dependencies nằm trong image, không mount node_modules
hoặc Python venv từ máy Windows vào Linux container.
Nếu Docker Desktop không nhận thay đổi file, đặt repo trong filesystem WSL2.

## Cấu hình

Mặc định chạy ngay, không cần file `.env`. Muốn đổi cổng hoặc thông tin local,
copy `.env.example` thành `.env` ở thư mục gốc. Đây là cấu hình **local một người dùng**,
chưa có đăng nhập; tất cả cổng public của Compose chỉ bind 127.0.0.1.
Không đưa thông tin S3/DB vào FE.

Chạy backend ngoài Docker (ví dụ `uv run uvicorn app.main:app` trong `backend/`) cũng đọc
`.env` ở thư mục gốc: nếu không đặt `DATABASE_URL`/`S3_ENDPOINT_URL`, URL localhost được
suy ra từ `POSTGRES_PASSWORD`, `POSTGRES_PORT` và `S3_PORT` (khớp cổng mở trong chế độ dev).

Tên host bên trong Docker: `postgres`, `redis`, `seaweedfs`, `api`.
Trình duyệt gọi `/api`; Nginx/Vite chuyển tiếp vào FastAPI.
API gọi SeaweedFS S3 bằng boto3. Dữ liệu filer và volume SeaweedFS cùng được giữ
trong `seaweed_data`. Cấu hình S3 mặc định là thông tin dev, không phải secret production.
Sau khi đã tạo volume PostgreSQL, đổi POSTGRES_PASSWORD trong `.env` không tự đổi
mật khẩu role trong DB; cần đổi role tương ứng rồi cập nhật cấu hình.

## Git hooks (Husky)

Cần Node.js >= 22.22.1 và [uv](https://docs.astral.sh/uv/) trên máy. Cài một lần ở thư mục gốc:

```bash
npm install                          # bật Husky (core.hooksPath = .husky/_)
npm --prefix frontend install
(cd backend && uv sync)
```

- **pre-commit**: lint-staged theo từng package: FE chạy Prettier + oxlint cho file đã stage
  rồi `tsc`; BE chạy `ruff format` + `ruff check --fix` rồi `mypy`.
- **pre-push**: toàn bộ test FE (Vitest) và BE (pytest, ngưỡng coverage 90%).
- **commit-msg**: commitlint theo [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
  (`commitlint.config.mjs`), đồng thời chặn mọi `Co-authored-by` và dòng ghi công AI.
  Quy ước type/scope và ví dụ: [AGENTS.md](AGENTS.md#commits).

Hook kiểm tra đúng phần *đã stage*. CI vẫn chạy lại mọi bước, hook chỉ giúp phát hiện sớm.

## Kiểm tra

```bash
docker compose --profile test run --build --rm test
docker compose --profile test run --rm --no-deps test ruff check .
docker compose --profile test run --rm --no-deps test ruff format --check .
docker compose --profile test run --rm --no-deps test mypy
docker compose --profile test run --rm --no-deps test pip-audit
docker compose exec api alembic check
docker compose exec api python -m scripts.check_integrity   # PostgreSQL, SeaweedFS, Redis nhất quán
docker compose exec worker celery -A app.workers.celery_app:celery_app inspect ping
```

Test API dùng PostgreSQL với schema UUID riêng cho mỗi test; không xóa bảng dự án.
Chạy `uv run pytest` ngoài Docker mà không đặt `TEST_DATABASE_URL` thì test dùng SQLite:
nhanh nhưng không kiểm tra hành vi riêng của PostgreSQL. Muốn kiểm tra đầy đủ, dùng
service `test` ở trên. CI còn chạy `alembic downgrade base` rồi `upgrade head` để kiểm tra migration hai chiều.
GitHub Actions có lint/build FE và kiểm tra toàn bộ stack Docker, readiness, proxy,
worker, schema drift và test API. Job `scan-parity` quét qua API ba nguồn:
- `curling`, ghi rõ `profile=command-injection-v0.1` (cấu hình của CLI; từ 15/12/2026 mặc định của API là
  `minimal-v0.3`); kết quả phải bằng CLI.
- `pygoat` (Python và JS/TS), `profile=multi-cwe-v0.8`: một nhóm CWE-22, hai ngôn ngữ hoàn tất, các
  cảnh báo Python đã chốt có trong báo cáo và SARIF.
- `visionmedia/send`, `profile=multi-cwe-v0.8`: bốn cảnh báo CWE-22 JS/TS đã chốt
  (`experiments/diagnostics/expected/`); job thất bại nếu nhánh JS/TS trả 0 hay mất cảnh báo.

Trạng thái CI chỉ xác nhận được sau khi repo được push.
Danh sách job và các kết quả đã ghi nhận: [docs/validation.md](docs/validation.md).

## Cấu trúc

| Thư mục | Vai trò |
|---|---|
| `frontend/` | React + TypeScript + Vite, shadcn/ui, TanStack Query/Router; Nginx cho bản build |
| `backend/app/` | FastAPI theo domain: `core/` (config, DB, S3, lỗi), `features/<domain>/`, Celery. Xem [backend/AGENTS.md](backend/AGENTS.md) |
| `backend/app/scanners/`, `backend/app/triage/` | Lõi quét và thẩm định, dùng chung giữa worker và CLI thực nghiệm |
| `backend/migrations/` | Alembic, migration 0001–0007 |
| `backend/tests/` | Test theo cấu trúc `app/`, gồm test kiến trúc |
| `infra/` | Cấu hình SeaweedFS |
| `rules/codeql/python-evidence/` | Query chẩn đoán guard số nguyên (giai đoạn CWE-78) |
| `rules/codeql/path-traversal-v0.2/` | Pack CWE-22 v0.2 mà worker chạy, trùng từng byte với bản nghiên cứu. Các phiên bản query CWE-22 khác nằm trong `experiments/` |
| `rules/codeql/command-injection-evidence-v0.2/`, `rules/semgrep/command-injection-evidence-v0.1/` | Hai gói bằng chứng cho bước gạn CWE-78: truy vấn CodeQL chạy lại trên database đã tạo, và luật nhánh chết của Semgrep CE kèm các ca kiểm tra |
| `profiles/` | Scan profile của worker: manifest ghim hash các config, rule, rule-claims và policy |
| `tools/` | Ghim phiên bản Semgrep, CodeQL, Bandit, Node.js và ESLint; script cài dùng chung cho các image scanner; cấu hình đã ghim của Bandit (`bandit/`) và ESLint (`eslint/`) |
| `experiments/` | Toàn bộ nghiên cứu: dữ liệu, query, runner, kết quả, khóa. Xem [experiments/README.md](experiments/README.md) |
| `docs/` | Tài liệu tổng quan (xem [Tài liệu](#tài-liệu)) |

## Frontend

React + TypeScript (strict) + Vite, tổ chức theo [bulletproof-react](https://github.com/alan2207/bulletproof-react):
shadcn/ui + Tailwind CSS v4, TanStack Query/Router, React Hook Form + zod,
Vitest + Testing Library + MSW. Kiểu dữ liệu API sinh từ OpenAPI của backend.

Cấu trúc, quy tắc kiến trúc (được kiểm tra bằng test), mẫu API, cách viết test và
checklist thêm feature: **[frontend/AGENTS.md](frontend/AGENTS.md)**.

```bash
cd frontend
npm run check      # typecheck + lint + format + test
npm run gen:api    # sau khi xuất lại openapi.json từ backend
```

Trang hiện có: Tổng quan, Dự án (`?page=`), Chi tiết dự án (`?tab=`), Lượt quét,
Chi tiết lượt quét (hàng đợi P1→P4, danh sách rà chính và đã gạn, bằng chứng, báo cáo
trước–sau), Cảnh báo, Hệ thống, 404. Tổng quan và Cảnh báo thống kê theo **cấu hình phân tích**
(`?profile=`, mặc định `minimal-v0.3`; "Tất cả cấu hình chuẩn" trình bày từng cấu hình chuẩn riêng, không
cộng thành số vị trí lỗi duy nhất; cấu hình nghiên cứu chỉ hiện ở chế độ nghiên cứu); xem
[docs/van-hanh.md](docs/van-hanh.md). Tính năng mà
backend chưa có được hiển thị rõ là "Chưa triển khai"; giao diện không dùng dữ liệu mẫu
hay kết quả quét giả.

## Scanner trong worker

Image worker ([`backend/Dockerfile.worker`](backend/Dockerfile.worker)) cài Semgrep, CodeQL,
Bandit và ESLint theo [`tools/pins.env`](tools/pins.env), kèm các scan profile:
[`command-injection-v0.1`](profiles/command-injection-v0.1/profile.json),
[`command-injection-v0.2`](profiles/command-injection-v0.2/profile.json),
[`command-injection-v0.3`](profiles/command-injection-v0.3/profile.json),
[`command-injection-v0.4`](profiles/command-injection-v0.4/profile.json),
[`command-injection-v0.5`](profiles/command-injection-v0.5/profile.json),
[`command-injection-v0.6`](profiles/command-injection-v0.6/profile.json),
[`command-injection-v0.7`](profiles/command-injection-v0.7/profile.json),
[`command-injection-v0.8`](profiles/command-injection-v0.8/profile.json),
[`command-injection-v0.9`](profiles/command-injection-v0.9/profile.json),
[`command-injection-v0.10`](profiles/command-injection-v0.10/profile.json) (script Joern của v0.8 và v0.10 ở
[`rules/joern/const-origin-v0.1/`](rules/joern/const-origin-v0.1/README.md)),
[`path-traversal-v0.2`](profiles/path-traversal-v0.2/profile.json) (pack CodeQL ở
[`rules/codeql/path-traversal-v0.2/`](rules/codeql/path-traversal-v0.2/README.md)),
[`path-traversal-v0.4`](profiles/path-traversal-v0.4/profile.json),
[`path-traversal-v0.5`](profiles/path-traversal-v0.5/profile.json) (cùng pack) và các profile ghép
[`multi-cwe-v0.1`](profiles/multi-cwe-v0.1/profile.json),
[`multi-cwe-v0.2`](profiles/multi-cwe-v0.2/profile.json),
[`multi-cwe-v0.3`](profiles/multi-cwe-v0.3/profile.json),
[`multi-cwe-v0.4`](profiles/multi-cwe-v0.4/profile.json),
[`multi-cwe-v0.5`](profiles/multi-cwe-v0.5/profile.json),
[`multi-cwe-v0.6`](profiles/multi-cwe-v0.6/profile.json),
[`multi-cwe-v0.7`](profiles/multi-cwe-v0.7/profile.json),
[`multi-cwe-v0.8`](profiles/multi-cwe-v0.8/profile.json) và các bản sau đến
[`multi-cwe-v0.25`](profiles/multi-cwe-v0.25/profile.json), vốn chỉ ghim manifest của các profile
thành viên. Thành viên [`path-traversal-js-v0.1`](profiles/path-traversal-js-v0.1/profile.json) chỉ chạy
bên trong `multi-cwe-v0.7`, [`path-traversal-js-v0.2`](profiles/path-traversal-js-v0.2/profile.json) chỉ
bên trong `multi-cwe-v0.8`. Thành viên [`sql-injection-v0.1`](profiles/sql-injection-v0.1/profile.json) chỉ chạy
bên trong `multi-cwe-v0.2`, và [`sql-injection-v0.2`](profiles/sql-injection-v0.2/profile.json)
(luật Semgrep ở [`rules/semgrep/sql-injection-v0.1/`](rules/semgrep/sql-injection-v0.1/README.md))
chỉ bên trong `multi-cwe-v0.3`, [`sql-injection-v0.3`](profiles/sql-injection-v0.3/profile.json)
bên trong `multi-cwe-v0.4` đến `multi-cwe-v0.8`,
[`cross-site-scripting-v0.1`](profiles/cross-site-scripting-v0.1/profile.json) chỉ bên trong
`multi-cwe-v0.5` đến `multi-cwe-v0.8`, và [`ssrf-v0.1`](profiles/ssrf-v0.1/profile.json) bên
trong `multi-cwe-v0.6` đến `multi-cwe-v0.8`. Worker từ chối
khởi động nếu hash của bất kỳ profile nào hoặc phiên bản scanner lệch so với bản đã ghim. Image API không
kèm scanner. Không commit mã nguồn người dùng, dữ liệu object store hay CodeQL database vào Git.

**Joern là tùy chọn.** Image worker mặc định không có Joern (2,2 GB). Để dùng quy tắc G9 của chế độ rà sâu
(chế độ rà sâu hiện hành `multi-cwe-v0.27`, thành viên `command-injection-v0.12`; trước 26/11 là `multi-cwe-v0.22` với `command-injection-v0.10`), dựng image Joern theo [`tools/joern/README.md`](tools/joern/README.md) (tải khoảng 1,8 GB,
ghim phiên bản và SHA-256 ở [`tools/joern/pins.env`](tools/joern/pins.env)) rồi dựng stack với biến `JOERN_IMAGE`:

```bash
JOERN_IMAGE=security-triage-joern:v4.0.690 docker compose up --build -d
```

Image worker khi đó nặng 4,7 GB. Lúc khởi động, worker in `joern v4.0.690` và từ chối chạy nếu bản Joern đã cài lệch
ghim; không có Joern thì nó in `joern not installed (rule G9 keeps every candidate)`, bước `joern-confirm` ở trạng thái
`failed` và mọi mục G9 lẽ ra gạn được giữ lại với lý do "Bước chạy bằng chứng không hoàn tất". Dựng lại stack mà không
đặt `JOERN_IMAGE` sẽ cho image không có Joern; đặt biến này trong `.env` (mẫu ở [`.env.example`](.env.example)) để giữ
Joern qua các lần dựng lại. Joern chỉ phân tích cú pháp mã được quét, không chạy mã đó.

Các việc còn mở của cả ứng dụng và nghiên cứu được theo dõi ở
[docs/research.md §5](docs/research.md#5-việc-còn-mở) và
[docs/architecture.md §7](docs/architecture.md#7-chưa-có).

## Tài liệu chính thức

- [FastAPI](https://fastapi.tiangolo.com/)
- [Vite](https://vite.dev/guide/)
- [Compose](https://docs.docker.com/compose/)
- [SeaweedFS S3 credentials](https://github.com/seaweedfs/seaweedfs/wiki/S3-Credentials)
- [Celery](https://docs.celeryq.dev/en/stable/)
