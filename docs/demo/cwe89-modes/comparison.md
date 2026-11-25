## So sánh: multi-cwe-v0.13 (rà sâu) với multi-cwe-v0.12 (quét thường)

- Cùng snapshot `7e03945ce5a5b59c1d528902fd74fbd3ea926f6ad2b007956e961fcd707b5853`.
- **Mục mới:** chỉ có ở lượt sau, phải rà thêm. **Mục đã gộp:** mục lượt trước đã có, nay thêm cảnh báo mới. Mỗi cảnh báo ghi vị trí của nó trong `report.sarif` của lượt sau.

| Nhóm | Ngôn ngữ | Mục (trước → sau) | Không đổi | Đã gộp | Mới (phải rà thêm) | Cảnh báo mới | Đủ dữ liệu |
|---|---|---|---|---|---|---|---|
| CWE-78 | python | 33 → 33 | 33 | 0 | 0 | 0 | có |
| CWE-79 | javascript | 2 → 2 | 2 | 0 | 0 | 0 | có |
| CWE-22 | python | 5 → 5 | 5 | 0 | 0 | 0 | có |
| CWE-89 | python | 30 → 42 | 11 | 19 | 12 | 31 | có |
| CWE-918 | python | 1 → 1 | 1 | 0 | 0 | 0 | có |

Không có mục ở cả hai lượt, đủ dữ liệu: CWE-78 javascript, CWE-22 javascript, CWE-89 javascript, CWE-918 javascript.

### CWE-89 · python

- 31 cảnh báo mới: 19 vào mục đã có, 12 thành 12 mục mới.

**Mục mới, phải rà thêm:**

- `embedchain/embedchain/vectordb/pinecone.py:251` (`329caec1799b208b24b8a6506589d93e2690dba41f9c566695c222552a7ce157`): bandit-sql-injection `B608` dòng 251 (SARIF run 2, kết quả 0)
- `mem0/vector_stores/azure_mysql.py:214` (`6672b4da05375d8595b8db7d508e7981086d37700f4a785a1474cceb8a7f0bb1`): bandit-sql-injection `B608` dòng 215 (SARIF run 2, kết quả 2)
- `mem0/vector_stores/cassandra.py:198` (`f77ff1e321d0517ed81b6fa09dadf4d6241bfeb5d2f1754475a15e746b11643e`): bandit-sql-injection `B608` dòng 198 (SARIF run 2, kết quả 9)
- `mem0/vector_stores/cassandra.py:290` (`09440851690312c2e9ddfff80d87781624cdf61fdd0e9790725e9ab71f908aac`): bandit-sql-injection `B608` dòng 290 (SARIF run 2, kết quả 11)
- `mem0/vector_stores/cassandra.py:317` (`3dc090bc011b5bcf4fd9df72301ca3cd14773ff2fe7b9a075ed720168a42ab5b`): bandit-sql-injection `B608` dòng 317 (SARIF run 2, kết quả 12)
- `mem0/vector_stores/cassandra.py:326` (`c54f5091098f320bb71f555018a2e932317b2b3fc81dcf79ba907044072f71e5`): bandit-sql-injection `B608` dòng 326 (SARIF run 2, kết quả 13)
- `mem0/vector_stores/cassandra.py:350` (`d17a8a08438e8d5cfa20ca1f134d51fad7bb1933e2548f9b3c7164056ac5d5fd`): bandit-sql-injection `B608` dòng 350 (SARIF run 2, kết quả 14)
- `mem0/vector_stores/databricks.py:407` (`e3ddac0785d518f2e676a11e3aa67f1904f65802825486f8bb3a6d885f51fa59`): bandit-sql-injection `B608` dòng 407 (SARIF run 2, kết quả 18)
- `mem0/vector_stores/databricks.py:497` (`8285b874f8c0021cdace8909bcdde16392b537b4294be0cd81b8fd04b06ebc33`): bandit-sql-injection `B608` dòng 497 (SARIF run 2, kết quả 19)
- `mem0/vector_stores/databricks.py:522` (`2cee0e6ecb720a24ccf527cd14b99417c1f1360e8b4599d335c452a7ece00bd9`): bandit-sql-injection `B608` dòng 522 (SARIF run 2, kết quả 20)
- `mem0/vector_stores/pgvector.py:190` (`c87282a248061cb90ad8543e90cb72c0e93bb3e4b700a56a97c6126753d03cd7`): bandit-sql-injection `B608` dòng 191 (SARIF run 2, kết quả 21)
- `mem0/vector_stores/pgvector.py:198` (`2f1be4793bc68558ad778c134b598ae3b122bd97099e530aa64e62e5ca782505`): bandit-sql-injection `B608` dòng 198 (SARIF run 2, kết quả 22)

**Mục đã gộp thêm cảnh báo:**

- `mem0/memory/storage.py:85` (`58ab9aff6c4014885827fae2b6bf9e79a6e03308a34574bfab6702029c75bfd0`): thêm bandit-sql-injection `B608` dòng 85 (SARIF run 2, kết quả 1)
- `mem0/vector_stores/azure_mysql.py:279` (`4c65cd4d1f9f4daf12249d6f47b15de36e0c76f965eeb30002a33758ed747130`): thêm bandit-sql-injection `B608` dòng 274 (SARIF run 2, kết quả 3)
- `mem0/vector_stores/azure_mysql.py:311` (`4d6d6ff4bbce2b3a7faff76c69f6a2ef7069f840e4bc44003c8ee5f1a7cd0f62`): thêm bandit-sql-injection `B608` dòng 311 (SARIF run 2, kết quả 4)
- `mem0/vector_stores/azure_mysql.py:329` (`3f11d3f537ef94eef9e3e5b7a5886fa42315748af37f898ff9e8087d0c71b316`): thêm bandit-sql-injection `B608` dòng 330 (SARIF run 2, kết quả 5)
- `mem0/vector_stores/azure_mysql.py:334` (`b298b27202cacf95c0a94e0ad5f31e97208ff66c7be998ade1f8ba5da42d82a1`): thêm bandit-sql-injection `B608` dòng 335 (SARIF run 2, kết quả 6)
- `mem0/vector_stores/azure_mysql.py:350` (`2928cd9318efe4be0a4f5aa6d3603dfaf4ec96472c224d3a51f9bc88ed98b578`): thêm bandit-sql-injection `B608` dòng 351 (SARIF run 2, kết quả 7)
- `mem0/vector_stores/azure_mysql.py:432` (`3df774956e9b115d78862542f8f1f5c2a53a521d35947919679a734b1ed4875d`): thêm bandit-sql-injection `B608` dòng 433 (SARIF run 2, kết quả 8)
- `mem0/vector_stores/cassandra.py:238` (`1b66794a869116544ed51012ab79baf0f259e33a446ea5c3da7baa8b1d8dfd4d`): thêm bandit-sql-injection `B608` dòng 234 (SARIF run 2, kết quả 10)
- `mem0/vector_stores/cassandra.py:383` (`24ae5d8690c4f43ae7da0275f87a46f38e10a15a4b5b31e3a1dca31a9541681f`): thêm bandit-sql-injection `B608` dòng 378 (SARIF run 2, kết quả 15)
- `mem0/vector_stores/cassandra.py:414` (`47c1e86296bce3c86b94dab8ebbf6900c59547fe6843328402912fbc9ab491ff`): thêm bandit-sql-injection `B608` dòng 410 (SARIF run 2, kết quả 16)
- `mem0/vector_stores/cassandra.py:448` (`1b7e51cbd3c14cf6271ec332b41afa904ccf11e4ed09784e37535287860a0da0`): thêm bandit-sql-injection `B608` dòng 443 (SARIF run 2, kết quả 17)
- `mem0/vector_stores/pgvector.py:232` (`0cb9960cf569731100ab97152da9e05789eae4be8c85a055fbb962950c0e1b6a`): thêm bandit-sql-injection `B608` dòng 233 (SARIF run 2, kết quả 23)
- `mem0/vector_stores/pgvector.py:254` (`eb8f1d0c1558e1428236c487da13589b9722a4d421014f9309d69097385fb369`): thêm bandit-sql-injection `B608` dòng 254 (SARIF run 2, kết quả 24)
- `mem0/vector_stores/pgvector.py:272` (`2e8da91751f045f28bc3159cbfe3d4da5ce6938092f0e6de66f5a20edcfb151f`): thêm bandit-sql-injection `B608` dòng 273 (SARIF run 2, kết quả 25)
- `mem0/vector_stores/pgvector.py:280` (`5035c0b9984c8241b63f585149fe84a744fc180c2b5cbe5a0fe14c0392b30eb7`): thêm bandit-sql-injection `B608` dòng 281 (SARIF run 2, kết quả 26)
- `mem0/vector_stores/pgvector.py:286` (`a4df96d6a32289ce69f8580e6e415ec6a85384e9c1ba8aad746ff598eaca2ff4`): thêm bandit-sql-injection `B608` dòng 287 (SARIF run 2, kết quả 27)
- `mem0/vector_stores/pgvector.py:303` (`5ca422d514eaddc684a8ba97ef72daeb908712d54b509de827b45c200cc39ba7`): thêm bandit-sql-injection `B608` dòng 304 (SARIF run 2, kết quả 28)
- `mem0/vector_stores/pgvector.py:336` (`0d71363848db72b88a9959e199d82250e56d665021e853ced0009824dc5e7289`): thêm bandit-sql-injection `B608` dòng 337 (SARIF run 2, kết quả 29)
- `mem0/vector_stores/pgvector.py:383` (`5154ec4f8d08d9c1f13d37e059e2b0518a6c758be0bd36f3f73546347654a3a3`): thêm bandit-sql-injection `B608` dòng 375 (SARIF run 2, kết quả 30)
