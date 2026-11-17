# Rà thủ công 60 liên kết B608 → lời gọi thực thi (mẫu seed 20261116, bản sau sửa D1)

Tiêu chí: PROTOCOL-MERGE.md mục 4. Người rà đọc câu gán và lời gọi ở `link-sample.txt`.

| # | Cảnh báo | Tệp | Biến | Kết luận |
|---|---|---|---|---|
| 1 | `bandit-sql-injection:0:0` | `01884a02b4ee/solrcheckup.py` | `query` | đúng |
| 2 | `bandit-sql-injection:0:1` | `0351e4f74406/sql_manager.py` | `update_sql` | đúng |
| 3 | `bandit-sql-injection:0:108` | `3b9e07af3ae8/dbase.py` | `sql` | đúng |
| 4 | `bandit-sql-injection:0:116` | `473eb656345f/sql_manager.py` | `select_query` | đúng |
| 5 | `bandit-sql-injection:0:134` | `4fb4372195fe/dbhelper.py` | `query` | đúng |
| 6 | `bandit-sql-injection:0:189` | `6342379dd005/database.py` | `req` | đúng |
| 7 | `bandit-sql-injection:0:194` | `661bcc0b8efa/dbhelper.py` | `query` | đúng |
| 8 | `bandit-sql-injection:0:198` | `699a7245f125/database.py` | `req` | đúng |
| 9 | `bandit-sql-injection:0:206` | `699a7245f125/database.py` | `req` | đúng |
| 10 | `bandit-sql-injection:0:210` | `699a7245f125/database.py` | `req` | đúng |
| 11 | `bandit-sql-injection:0:212` | `699a7245f125/database.py` | `req` | đúng |
| 12 | `bandit-sql-injection:0:213` | `699a7245f125/database.py` | `req` | đúng |
| 13 | `bandit-sql-injection:0:219` | `6c521bd32c7b/tournament.py` | `statement` | đúng |
| 14 | `bandit-sql-injection:0:25` | `134bd64e9e09/database.py` | `req` | đúng |
| 15 | `bandit-sql-injection:0:273` | `7f106b532c74/database.py` | `query` | đúng |
| 16 | `bandit-sql-injection:0:279` | `85de9a6dfb8c/database.py` | `req` | đúng |
| 17 | `bandit-sql-injection:0:287` | `85de9a6dfb8c/database.py` | `req` | đúng |
| 18 | `bandit-sql-injection:0:29` | `134bd64e9e09/database.py` | `req` | đúng |
| 19 | `bandit-sql-injection:0:293` | `85de9a6dfb8c/database.py` | `req` | đúng |
| 20 | `bandit-sql-injection:0:300` | `87cbbc6c1f5d/user.py` | `sql` | đúng |
| 21 | `bandit-sql-injection:0:32` | `134bd64e9e09/database.py` | `req` | đúng |
| 22 | `bandit-sql-injection:0:347` | `9e83235d6bec/database.py` | `req` | đúng |
| 23 | `bandit-sql-injection:0:35` | `134bd64e9e09/database.py` | `req` | đúng |
| 24 | `bandit-sql-injection:0:353` | `9e83235d6bec/database.py` | `req` | đúng |
| 25 | `bandit-sql-injection:0:354` | `9e83235d6bec/database.py` | `req` | đúng |
| 26 | `bandit-sql-injection:0:401` | `b9935125aed8/sql_manager.py` | `update_sql` | đúng |
| 27 | `bandit-sql-injection:0:402` | `b9db74ecc75a/app.py` | `query` | đúng |
| 28 | `bandit-sql-injection:0:411` | `bd33becea0be/follow_suggest.py` | `sql` | đúng |
| 29 | `bandit-sql-injection:0:419` | `c11da4f92de2/database.py` | `query` | đúng |
| 30 | `bandit-sql-injection:0:420` | `c27c44281812/model.py` | `sql_command` | đúng |
| 31 | `bandit-sql-injection:0:422` | `c27c44281812/model.py` | `sql_command` | đúng |
| 32 | `bandit-sql-injection:0:423` | `c27c44281812/model.py` | `sql_command` | đúng |
| 33 | `bandit-sql-injection:0:424` | `c27c44281812/model.py` | `sql_command` | đúng |
| 34 | `bandit-sql-injection:0:425` | `c27c44281812/model.py` | `sql_command` | đúng |
| 35 | `bandit-sql-injection:0:427` | `c27c44281812/model.py` | `sql_command` | đúng |
| 36 | `bandit-sql-injection:0:428` | `c27c44281812/model.py` | `sql_command` | đúng |
| 37 | `bandit-sql-injection:0:430` | `c27c44281812/model.py` | `sql_command` | đúng |
| 38 | `bandit-sql-injection:0:431` | `c27c44281812/model.py` | `sql_command` | đúng |
| 39 | `bandit-sql-injection:0:433` | `c27c44281812/model.py` | `sql_command` | đúng |
| 40 | `bandit-sql-injection:0:440` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 41 | `bandit-sql-injection:0:441` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 42 | `bandit-sql-injection:0:442` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 43 | `bandit-sql-injection:0:445` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 44 | `bandit-sql-injection:0:446` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 45 | `bandit-sql-injection:0:447` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 46 | `bandit-sql-injection:0:449` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 47 | `bandit-sql-injection:0:451` | `c5571a8f02d6/model.py` | `sql_command` | đúng |
| 48 | `bandit-sql-injection:0:481` | `cbabfa41c2b2/database.py` | `req` | đúng |
| 49 | `bandit-sql-injection:0:489` | `cbabfa41c2b2/database.py` | `req` | đúng |
| 50 | `bandit-sql-injection:0:496` | `cbabfa41c2b2/database.py` | `req` | đúng |
| 51 | `bandit-sql-injection:0:499` | `cbabfa41c2b2/database.py` | `req` | đúng |
| 52 | `bandit-sql-injection:0:518` | `d58d73a77fa4/dbhelper.py` | `query` | đúng |
| 53 | `bandit-sql-injection:0:521` | `d6f9ee1d28e0/message.py` | `sql` | đúng |
| 54 | `bandit-sql-injection:0:545` | `de7df9938d53/book_rides.py` | `query` | đúng |
| 55 | `bandit-sql-injection:0:571` | `e835e831e573/message.py` | `sql` | đúng |
| 56 | `bandit-sql-injection:0:584` | `f34df6d6eded/app.py` | `query` | đúng |
| 57 | `bandit-sql-injection:0:594` | `fad4a3bce494/solrcheckup.py` | `sql` | đúng |
| 58 | `bandit-sql-injection:0:595` | `fc4f0fbdcbda/database.py` | `query` | đúng |
| 59 | `bandit-sql-injection:0:612` | `fde39f38e30a/app.py` | `query` | đúng |
| 60 | `bandit-sql-injection:0:63` | `1ce1c123df32/app.py` | `query` | đúng |

Tổng: 60 đúng, 0 sai, 0 chưa xác định.

Ở mọi liên kết, chuỗi được báo là một phần của vế phải của câu gán (nối `+`, `%`, `.format()` hoặc chuỗi nhiều dòng) và biến được đọc đúng một lần, làm đối số đầu của lời gọi được nối (`execute` của con trỏ hay kết nối, có một ca `db.engine.execute`). Chuỗi Python bất biến, nên không có đường nào đổi câu SQL giữa câu gán và lời gọi. Kết luận chỉ nói về liên kết: nhiều câu SQL trong mẫu chỉ ghép hằng hoặc tên bảng từ cấu hình, nên cảnh báo được nối có thể là cảnh báo sai; điều đó không đổi việc hai cảnh báo nói về cùng một câu SQL.
