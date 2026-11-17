"""Record the post-hoc review of the inconsistent cases (protocol section 8, amendment 1 section 4).

    python -X utf8 -I artifacts/cwe918-eval/ghsa/posthoc_review.py

Written after reading score.json, posthoc-material.txt, the stored SARIF and logs, the code of the
two commits and the pinned query packs inside the worker image. Each missed eligible case gets one
cause: "đã xác minh" only with a check on stored artifacts or the pinned packs for that case,
otherwise "giả thuyết". Writes posthoc-review.json. Changes no label and no result.
"""

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
V, H = "đã xác minh", "giả thuyết"
PACK = ("gói đã ghim: truy vấn chỉ nhận ActiveThreatModelSource, mô hình đe dọa mặc định là remote (request, "
        "response); database, file, environment, commandargs thuộc local (threat-model-grouping.model.yml)")
LIB = ("A. Nguồn là tham số hàm của thư viện, không phải nguồn của truy vấn", V)
REVIEW = {
    "silverbucket__webfinger.js": (LIB, "lookup(address) nhận địa chỉ từ mã dùng thư viện; " + PACK),
    "agentfront__frontmcp": (LIB, "url là tùy chọn adapter do nhà phát triển truyền; " + PACK),
    "i18next__i18next-http-backend": (LIB, "lng và ns là đầu vào của thư viện, nội suy vào loadPath; " + PACK),
    "cjvnjde__google-translate-api-browser": (LIB, "options.tld do ứng dụng truyền vào translate(); " + PACK),
    "nodejs__undici": (LIB, "opts.path của undici.request do ứng dụng truyền; " + PACK),
    "udecode__plate": (LIB, "chuỗi HTML do ứng dụng truyền vào bộ chuyển DOCX; " + PACK),
    "IncludeSecurity__safeurl-python": (LIB, "url truyền vào SafeURL.execute; " + PACK),
    "recurly__recurly-client-python": (LIB, "uuid truyền vào Resource.get; " + PACK),
    "jpadilla__pyjwt": (("A. Nguồn là tham số thư viện; phần bị điều khiển là phản hồi chuyển hướng do urllib xử lý", V),
                        "URI JWKS do ứng dụng cấu hình; chuyển hướng do urllib.request của thư viện chuẩn (ngoài mã được quét) theo; " + PACK),
    "nicolargo__glances": (("A. Nguồn là tệp cấu hình (mô hình đe dọa file, thuộc local)", V), "public_api đọc từ glances.conf; " + PACK),
    "novuhq__novu": (("A. URL đọc lại từ cơ sở dữ liệu (mô hình đe dọa database, thuộc local)", V),
                     "child.webhookUrl lấy từ cấu hình điều kiện workflow đã lưu, gửi ở lượt thực thi sau; " + PACK),
    "Netflix__lemur": (("A+C. URL đọc lại từ cơ sở dữ liệu; lời gọi là acme.ClientV2, không có mô hình", V),
                       "acme_url lưu qua PUT authority, đọc lại khi cấp chứng chỉ; gói Python không nhắc acme; " + PACK),
    "papra-hq__papra": (("A+C. URL webhook đọc lại từ cơ sở dữ liệu; lời gọi là ofetch, không có mô hình", V),
                        "URL đăng ký qua API, triggerWebhook đọc từ webhookRepository; gói JS không nhắc ofetch; " + PACK),
    "HemmeligOrg__Hemmelig.app": (("A+B. URL webhook lưu qua Prisma; máy chủ dùng Hono, không có mô hình", V),
                                  "secret-requests.ts import Hono và prisma; gói JS không nhắc hono; " + PACK),
    "opennextjs__opennextjs-cloudflare": (("B. Framework nhận yêu cầu (Cloudflare Workers) không có mô hình nguồn", V),
                                          "worker.ts: export default { async fetch(request, env, ctx) }; gói JS chỉ nhắc cloudflare trong một mô hình kiểm toàn vẹn; cảnh báo duy nhất của commit nằm ở một route Next.js mẫu (examples/playground15), không ở worker"),
    "openstack__swift": (("B. Framework nhận yêu cầu (swob của Swift) không có mô hình nguồn", V),
                         "proxy/server.py dùng swob.Request; gói Python không nhắc swob"),
    "johannschopplich__nuxt-api-party": (("B+C. h3 (Nuxt) không có mô hình nguồn; $fetch (ofetch) không có mô hình lời gọi", V),
                                         "handler.ts: defineEventHandler, readBody của h3; gói JS không nhắc h3 hay ofetch"),
    "nuxt-modules__og-image": (("B. h3 (Nuxt) không có mô hình nguồn", V),
                               "điểm cuối /_og/d/** là defineEventHandler của h3; gói JS không nhắc h3"),
    "pipeboard-co__meta-ads-mcp": (("B. Đối số công cụ MCP (mcp.server.fastmcp) không có mô hình nguồn", V),
                                   "upload_ad_image là @mcp_server.tool(); gói Python không nhắc mcp hay fastmcp"),
    "ondata__ckan-mcp-server": (("B. Đối số công cụ MCP (@modelcontextprotocol/sdk) không có mô hình nguồn", V),
                                "các công cụ đăng ký trên McpServer của @modelcontextprotocol/sdk; gói JS không nhắc modelcontextprotocol"),
    "PrefectHQ__fastmcp": (("B. Đối số công cụ MCP do chính FastMCP nhận, không có mô hình nguồn", V),
                           "giá trị tham số đường dẫn đến từ lời gọi công cụ MCP; gói Python không nhắc mcp hay fastmcp"),
    "GeoNode__geonode": (("D. Lời gọi qua getattr động không được nhận là lời gọi gửi yêu cầu", V),
                         "dòng 1230 action(url=url, ...) với action = getattr(session, method.lower()); cùng hàm, nhánh "
                         "session.get(url) ở dòng 1242 có cảnh báo py/partial-ssrf, nên luồng tới url được theo dõi"),
    "ManoManoTech__firefighter-incident": (("E. Lời gọi qua getattr động", H),
                                           "getattr(self._client, method)(url) với tên phương thức là biến; không có cảnh báo đối chứng"),
    "vllm-project__vllm": (("E. Luồng qua mô hình pydantic, dispatch bất đồng bộ, client lưu trong thuộc tính", H),
                           "FastAPI và requests có mô hình; URL đi qua đối tượng yêu cầu và MediaConnector, client là self.get_sync_client()"),
    "InternLM__lmdeploy": (("E. Như vLLM: luồng qua mô hình yêu cầu, client lưu trong thuộc tính", H),
                           "FastAPI và requests có mô hình; client = self.get_sync_client() dạng tương tự"),
    "MISP__misp-modules": (("E. Mô-đun được nạp và gọi động", H),
                           "handler(q) của mô-đun nhận chuỗi JSON từ máy chủ misp-modules; mô-đun được nạp động"),
    "LearningCircuit__local-deep-research": (("E. Dispatch đa hình qua danh sách downloader", H),
                                             "Flask có mô hình; downloader được chọn trong vòng lặp qua self.downloaders"),
    "inventree__InvenTree": (("E. Validator của trường DRF do framework gọi ngầm", H),
                             "DRF có mô hình; URL vào qua validate_remote_image của serializer"),
    "janeczku__calibre-web": (("E. Chưa rõ", H),
                              "Flask và requests có mô hình; cùng commit có cảnh báo py/partial-ssrf ở cps/kobo.py:94, nên nguồn Flask được theo ở chỗ khác; URL của advisory đi request.form.to_dict() rồi to_save['cover_url'] rồi save_cover_from_url; không có hiện vật chỉ ra chỗ đứt"),
    "Chainlit__chainlit": (("E. Luồng qua đối tượng Element và tác vụ nền asyncio", H),
                           "FastAPI và aiohttp có mô hình; url đi Element.from_dict rồi tác vụ của data layer"),
    "ethereum__web3.py": (("E. URL lấy từ dữ liệu hợp đồng qua JSON-RPC", H),
                          "phản hồi thuộc mô hình đe dọa response, nhưng URL đi qua giải mã ABI của thư viện"),
    "mvantellingen__python-zeep": (("E. URL lấy từ tham chiếu trong WSDL/XSD đã phân tích bằng lxml", H), "luồng qua phân tích XML"),
    "acacode__swagger-typescript-api": (("E. URL lấy từ $ref trong đặc tả đã tải", H), "luồng qua duyệt cây JSON của đặc tả"),
    "directus__directus": (("E. Instance axios tạo ở mô-đun khác (getAxios())", H),
                           "Express và axios có mô hình; lời gọi trên instance trả về từ một hàm bất đồng bộ"),
    "steipete__summarize": (("E. Hàm gửi yêu cầu được tiêm (fetchImpl)", H), "fetchImpl(url) là tham số, không xác định được là fetch"),
    "isomorphic-git__cors-proxy": (("E. Middleware xuất ra không được nhận là trình xử lý yêu cầu", H),
                                   "middleware(req, res) được xuất và gắn ở bin.js"),
    "decolua__9router": (("E. Chưa rõ", H),
                         "Next.js App Router có mô hình (NextAppRouteHandler); cùng commit có 12 cảnh báo js/request-forgery ở các route App Router khác, nên nguồn và fetch được nhận trong kho này; đường của advisory đi region từ request.json() qua kiroService (mô-đun dịch vụ) rồi fetch"),
    "cypress-io__request": (("E. Đích lấy từ header Location của phản hồi, xử lý trong chính thư viện", H),
                            "nguồn ban đầu là tham số thư viện; redirect.js đọc response.headers.location"),
    "MagicMirrorOrg__MagicMirror": (("E. Lượt partial (lỗi cú pháp ở tệp cấu hình kiểm thử); dispatch qua NodeHelper, fetchFn chọn lúc chạy", H),
                                    "socket.io có mô hình; payload đi qua socketNotificationReceived của lớp con; fetchFn là undici.fetch hay globalThis.fetch"),
    "czlonkowski__n8n-mcp": (("E. Lượt partial (lỗi cú pháp ở scripts/); URL là baseURL của instance axios.create", H),
                             "Express có mô hình; header x-n8n-url thành baseURL, các lời gọi dùng đường dẫn tương đối"),
}
OTHER = [
    {"case": "TerriaJS__terriajs-server@3aaa5d971716", "kind": "vị trí An toàn vẫn bị báo", "status": V,
     "cause": "bản vá sửa phép so khớp miền (proxyAllowedHost); hàm kiểm tự viết không thuộc các barrier của "
              "js/request-forgery (UriEncodingSanitizer, SanitizerFromModel, tiền tố có ? hay #)"},
    {"case": "man-group__dtale@954f6be1a06f", "kind": "vị trí An toàn vẫn bị báo", "status": V,
     "cause": "bản vá thêm phép kiểm cờ enable_web_uploads; nhánh theo cấu hình không phải barrier của py/full-ssrf "
              "(ConstCompare, StringRestriction, FullUrlControl, mô hình)"},
    {"case": "FlowiseAI__Flowise@0fc769208395", "kind": "vị trí An toàn vẫn bị báo; vị trí 147 không bị báo", "status": V,
     "cause": "bản vá đổi bên trong isDeniedIP; secureFetch vẫn gửi URL của người dùng, hàm kiểm không phải barrier. "
              "Vị trí 147 (secureAxiosRequest, đường HTTP Node của PoC) không có cảnh báo; lý do là giả thuyết: URL của "
              "nút HTTP đến từ cấu hình chatflow đã lưu"},
    {"case": "angular__angular-cli@5271547c8066", "kind": "lượt failed (validator, ngoài mẫu số)", "status": V,
     "cause": "codeql-create.stderr.log: CodeQL is out of memory, Dataset import failed with code 99 (2048 MB), cả hai "
              "commit; lỗi công cụ, không chạy lại theo giao thức"},
    {"case": "capricorn86__happy-dom@0a99c7525a1d", "kind": "lượt partial (other, ngoài mẫu số)", "status": V,
     "cause": "SARIF: một lỗi cú pháp ở tệp kiểm thử modules-with-compilation-error/utilities/stringUtility.js"},
    {"case": "sveltejs__kit@ba436c6685e7", "kind": "lượt partial (chưa xác định, ngoài mẫu số)", "status": V,
     "cause": "SARIF: một lỗi cú pháp ở packages/kit/src/runtime/client/client.js"},
    {"case": "inventree__InvenTree@5759b60a48e7", "kind": "lượt JavaScript partial (ngôn ngữ phụ)", "status": V,
     "cause": "SARIF: 32 lỗi cú pháp ở templates/js/dynamic/*.js; lượt Python của ca hoàn tất"},
]


def main():
    score = json.loads((HERE / "score.json").read_text(encoding="utf-8"))
    missed = {r["case"].split("@")[0]: r for r in score["cases"]
              if r["case_label"] == "labeled" and r["weakness_kind"] == "request_sink"
              and r["stratum"] in ("complete", "partial") and not r["detected"]}
    if set(missed) != set(REVIEW):
        raise SystemExit(f"review does not cover the missed cases: {set(missed) ^ set(REVIEW)}")
    out = [{"case": missed[k]["case"], "language": missed[k]["language"], "stratum": missed[k]["stratum"],
            "cause": cause, "status": status, "evidence": evidence}
           for k, ((cause, status), evidence) in REVIEW.items()]
    (HERE / "posthoc-review.json").write_text(json.dumps({"missed": out, "other_inconsistent": OTHER}, indent=1,
                                                         ensure_ascii=False), encoding="utf-8")
    for language in ("python", "javascript"):
        mine = [o for o in out if o["language"] == language]
        print(language, len(mine), dict(Counter((o["cause"].split(".")[0], o["status"]) for o in mine)))


if __name__ == "__main__":
    main()
