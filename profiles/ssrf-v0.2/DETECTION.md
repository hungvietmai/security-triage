# Đặc tả profile ssrf-v0.2

- **Ngày:** 2026-11-19.
- **Trạng thái:** **thử nghiệm**. Chỉ phát hiện và giữ: không xếp hạng, không gạn. Là thành viên của profile ghép
  `multi-cwe-v0.11`, đợt SSRF trên dự án MCP (`artifacts/cwe918-mcp-eval/`, giao thức
  `PROTOCOL-MCP-SSRF.md`).
- **Kiểu profile:** `detection`, schema 1. Chạy như thành viên, trên database CodeQL Python và JavaScript dùng chung.
- **Nhóm phân tích:** `ssrf` (CWE-918), Python và JavaScript/TypeScript, như `ssrf-v0.1`.
- **Khác `ssrf-v0.1`:**
  - mỗi ngôn ngữ chạy thêm một truy vấn của dự án;
  - các truy vấn lấy từ gói của dự án (`codeql_query_pack`), không từ gói chuẩn.

  Các truy vấn chuẩn của `ssrf-v0.1` được chép nguyên byte vào gói, cùng SHA-256 đã ghim ở `ssrf-v0.1`, và
  biên dịch với cùng phiên bản thư viện (`codeql/python-all` 7.2.6, `codeql/javascript-all` 2.10.2).

## 1. Truy vấn

| Ngôn ngữ | Gói | Truy vấn | ID |
|---|---|---|---|
| Python | `rules/codeql/ssrf-mcp-py-v0.1` | `queries/FullServerSideRequestForgery.ql` (bản sao chuẩn) | `py/full-ssrf` |
| Python | như trên | `queries/PartialServerSideRequestForgery.ql` (bản sao chuẩn) | `py/partial-ssrf` |
| Python | như trên | `queries/McpRequestForgery.ql` | `st/cwe-918-py/mcp-request-forgery` |
| JavaScript/TypeScript | `rules/codeql/ssrf-mcp-js-v0.1` | `queries/RequestForgery.ql` (bản sao chuẩn) | `js/request-forgery` |
| JavaScript/TypeScript | như trên | `queries/McpRequestForgery.ql` | `st/cwe-918-js/mcp-request-forgery` |

## 2. Truy vấn của dự án: đầu vào lời gọi công cụ MCP

- **Nguồn:** đầu vào một máy chủ MCP nhận khi máy khách gọi công cụ (`McpTool.qll` của mỗi gói):
  - Python: tham số của hàm gắn `@<FastMCP>.tool()` / `@<FastMCP>.tool` (`mcp.server.fastmcp.FastMCP`,
    `fastmcp.FastMCP`), hoặc `@<Server>.call_tool()` (`mcp.server.lowlevel.Server`);
  - JavaScript/TypeScript: tham số đầu của hàm xử lý trong `setRequestHandler(CallToolRequestSchema, …)`, và của
    hàm xử lý cuối trong `McpServer.tool(…)` / `McpServer.registerTool(…)`.
- **Đích và bộ lọc:** đúng như truy vấn chuẩn của cùng ngôn ngữ:
  - Python: `ServerSideRequestForgery::Sink` và `Sanitizer`, cả URL bị điều khiển một phần;
  - JS/TS: `RequestForgery::Sink`, `Sanitizer` và các bước bổ sung của `RequestForgeryQuery`.
- **Vị trí báo:** lời gọi gửi yêu cầu, như truy vấn chuẩn.
- **Dẫn chứng cho từng mẫu:** API công khai của SDK, hoặc một kho thuộc tập phát triển của đợt đo (chú thích đầu
  `McpTool.qll`). Không mẫu nào dùng tên tệp hay tên hàm riêng của một dự án.

## 3. Đơn vị và quyết định

- Một mục cho mỗi vị trí được báo (`detection.keep_detected`), mọi mục ở tầng U, luôn trong danh sách rà.
- Truy vấn chuẩn và truy vấn MCP báo cùng lời gọi thì chung một mục.
- Lượt `codeql-ssrf`: 600 giây, một luồng, như `ssrf-v0.1`.
