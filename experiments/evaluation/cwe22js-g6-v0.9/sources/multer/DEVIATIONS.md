# Lệch khỏi giao thức của nguồn multer

**M1 (2026-11-18, trước khi dựng ca nào).** `fetch_advisories.py` dừng ở trang 58 vì API GitHub từ chối yêu cầu
không xác thực (giới hạn 60 yêu cầu mỗi giờ; curl trả mã 22). 57 trang đã tải đủ (5 700 advisory, mới nhất trước,
tới khoảng 2022-04-28). Kiểm kê chạy trên 57 trang đó và không tải thêm: tải bổ sung sau khi đã dựng ca sẽ đổi
thứ tự cố định của ứng viên. Phạm vi thực của nguồn là advisory npm đã rà soát xuất bản sau khoảng 2022-04-28.
