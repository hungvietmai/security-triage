| | Python | JavaScript/TypeScript |
|---|---|---|
| Advisory | 24 | 40 |
| Ca đủ điều kiện (`request_sink` có nhãn) | 20 | 23 |
| Cặp đo hoàn tất / dở | 20 / 0 | 21 / 2 |
| Câu 1: phát hiện / bỏ sót (cặp hoàn tất) | 1 / 19 | 2 / 19 |
| Câu 1 trên tổng số advisory | 1/24 | 2/40 |
| Câu 2: vị trí được phát hiện, sau bản vá | {'An toàn | equal | still_reported': 1} | {'An toàn | equal | still_reported': 2} |
| Câu 3: mục rà trước bản vá (ở vị trí có nhãn / chưa phân loại) | 5 (1 / 4) trên 24 commit | 33 (2 / 31) trên 39 commit |
| Mục rà sau bản vá | 5 | 33 |
| Phát hiện theo nguồn URL | {'nội dung bên ngoài': '0/3 (in scope 3)', 'tham số thư viện': '0/2 (in scope 2)', 'tệp cấu hình': '0/1 (in scope 1)', 'yêu cầu web': '1/12 (in scope 12)', 'đầu vào công cụ AI': '0/2 (in scope 2)'} | {'nội dung bên ngoài': '0/4 (in scope 4)', 'socket': '0/0 (in scope 1)', 'tham số thư viện': '0/5 (in scope 5)', 'yêu cầu web': '2/11 (in scope 12)', 'đầu vào công cụ AI': '0/1 (in scope 1)'} |
| Ca ngoài phạm vi chính | {'chưa xác định | cặp hoàn tất': 3, 'other | cặp hoàn tất': 1} | {'chưa xác định | cặp hoàn tất': 4, 'chưa xác định | partial': 1, 'other | cặp hoàn tất': 5, 'other | partial': 1, 'validator | cặp hoàn tất': 5, 'validator | failed': 1} |
| Nguyên nhân bỏ sót (rà sau đo) | {'A | đã xác minh': 4, 'A+C | đã xác minh': 1, 'B | đã xác minh': 3, 'D | đã xác minh': 1, 'E | giả thuyết': 10} | {'A | đã xác minh': 7, 'A+B | đã xác minh': 1, 'A+C | đã xác minh': 1, 'B | đã xác minh': 3, 'B+C | đã xác minh': 1, 'E | giả thuyết': 8} |
| Thời gian mỗi lượt, tạo DB / phân tích (trung vị, theo ngôn ngữ của lượt) | 10.3 s / 13.1 s (56 lượt) | 11.0 s / 14.4 s (114 lượt) |

Hai ngôn ngữ: phát hiện 3/41 cặp đo hoàn tất; 22/40 ca không phát hiện có nguyên nhân đã xác minh; đường dữ liệu {'khớp/khớp': 3}.
