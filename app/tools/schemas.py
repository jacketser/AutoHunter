"""工具的 function calling schema 定义。

submit_finding 的参数 schema 直接对应 Finding 结构，强制 LLM 结构化输出
（用户决策：工具参数 schema 为主 + Pydantic 兜底校验）。
"""
from __future__ import annotations

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "发一个 HTTP 请求并返回完整的请求包，以及状态码、响应头和响应体。挖洞取证的首选工具。默认带 Chrome UA。会按域携带并吸收 Cookie（含重定向链每一跳），登录后深挖无需每次手拼凭证。headers 里的 Cookie 只覆盖同名，不会清空其它会话 cookie。【登录/CAS/SSO】follow_redirects=true。【上传】用 files 发 multipart，不要手拼 boundary。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "完整 URL"},
                    "method": {"type": "string", "description": "HTTP 方法", "default": "GET"},
                    "headers": {"type": "object", "description": "请求头键值对", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string", "description": "请求体原始字符串（如表单 a=1&b=2）"},
                    "json_body": {"type": "object", "description": "JSON 请求体（与 data 二选一）"},
                    "files": {
                        "type": "object",
                        "description": "multipart 上传。如 {\"file\":{\"filename\":\"t.txt\",\"content\":\"hello\",\"content_type\":\"text/plain\"}}，或 {\"file\":\"@相对工作目录的文件\"}。与 json_body 互斥，可与 data 表单字段并存。",
                    },
                    "follow_redirects": {"type": "boolean", "default": False, "description": "是否自动跟随 302/301 跳转。登录/CAS/SSO 走通登录链必须设 true（自动带齐每跳 Cookie）。仅想看单跳 302 目标时才用 false。"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似删库/清缓存/覆盖文件时会先暂停让你反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害（SRC_TEST_/ROLLBACK/只证明接口存在）。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "在工作目录执行 shell 命令并返回输出。可用 curl/nuclei/sqlmap/nmap/httpx/whatweb 或自写脚本。扫描器仅在已有明确入口/参数/模板时辅助，禁止泛扫。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "要执行的完整命令"},
                    "timeout": {"type": "integer", "description": "超时秒数，默认 120"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似删库/清缓存/覆盖文件时会先暂停让你反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害（SRC_TEST_/ROLLBACK/只证明接口存在）。"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "decode_transform",
            "description": "纯本地解析编码/凭证：解码 base64/hex/url、解析 JWT(看 alg/payload 给攻击建议)、识别哈希、计算 md5/sha1/sha256。遇到看不懂的 token/参数/响应值先用它看清结构。零副作用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "要解析的字符串（token/编码串/凭证/响应字段值）"},
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "base64", "hex", "url", "jwt", "hash"],
                        "description": "auto=自动尝试所有；指定则只做该种；hash=计算哈希并识别输入像哪种哈希。默认 auto。",
                        "default": "auto",
                    },
                },
                "required": ["value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "eval_javascript",
            "description": "在容器 node 里执行 JS，用于登录页 AES/RSA/SM2 加密、签名计算。把加密函数和密钥拼进 code，console.log 输出密文。没有 DOM。算出后用 http_request POST。",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "完整 JS，结果必须 console.log 出来"},
                    "timeout": {"type": "integer", "description": "超时秒数，默认 8，最大 20"},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "suggest_waf_bypass",
            "description": "纯本地 WAF 辅助：具体验证请求被 403/406/429/拦截页阻断时，据状态码/响应头/体和 payload 判断 WAF 指纹并给少量候选变形。不代表已绕过，必须再用 http_request 做 baseline vs variant 实证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "payload": {"type": "string", "description": "被拦截的最小 payload 或可控参数值"},
                    "status_code": {"type": "integer", "description": "被拦截响应的 HTTP 状态码，如 403/406/429"},
                    "response_headers": {"type": "object", "description": "被拦截响应头", "additionalProperties": {"type": "string"}},
                    "response_body": {"type": "string", "description": "被拦截响应体片段"},
                    "context": {
                        "type": "string",
                        "enum": ["generic", "sqli", "xss", "path", "json", "api", "header"],
                        "description": "当前验证场景，用于排序候选变形",
                        "default": "generic",
                    },
                },
                "required": ["payload"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fofa_lookup",
            "description": "只读资产测绘（走任务所选引擎 FOFA/Quake/Hunter/…，统一用 FOFA 语法书写、自动翻译）：①确认目标归属(org/备案/证书)把 owner 填准；②查同 IP/同域开放的端口服务找隐藏攻击面。只测绘不碰目标。拿裸 IP/确认不了归属时尤其有用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": 'FOFA 语法（非 FOFA 引擎自动翻译），如 ip="1.2.3.4" / host="example.com" / domain="x.com"'},
                    "size": {"type": "integer", "description": "返回样本数，默认 10，最大 30", "default": 10},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_duplicate_finding",
            "description": "提交漏洞前查重：用类型/标题/URL 对比全局同系统历史漏洞。只拦同系统同洞；duplicate=true 时不要再 submit，同系统其它 endpoint/类型/证据链可继续挖。",
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_type": {"type": "string", "description": "漏洞类型，如 idor/unauthorized_access/sql_injection"},
                    "title": {"type": "string", "description": "准备提交的漏洞标题"},
                    "target_url": {"type": "string", "description": "漏洞所在URL"},
                    "description": {"type": "string", "description": "简要描述，用于辅助模糊查重"},
                },
                "required": ["vuln_type", "title", "target_url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_finding",
            "description": (
                "提交一个确认的漏洞。提交前必须先用 http_request/run_shell 取得真实证据"
                "（原始请求/响应包）。提交前必须如实填写 self_check 自检。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_type": {"type": "string", "description": "漏洞类型，如 sql_injection/rce/captcha_bypass/idor/unauthorized_access/file_upload"},
                    "title": {"type": "string", "description": "[目标]-[模块]-[简述]"},
                    "severity_claimed": {"type": "string", "enum": ["严重", "高危", "中危", "低危"]},
                    "target_url": {"type": "string"},
                    "owner": {"type": "string", "description": "归属单位/业务系统 + 确认依据。EduSRC 写学校/教育机构；企业模式写企业/集团/系统，如「XX集团 CRM（依据：证书CN+页面版权）」；核实不了填「待确认（原因…）」"},
                    "description": {"type": "string", "description": "漏洞类型、触发条件、影响范围"},
                    "steps": {"type": "array", "items": {"type": "string"}, "description": "逐条复现步骤"},
                    "poc": {"type": "string", "description": "可执行 PoC，curl 命令或 payload"},
                    "raw_request": {"type": "string", "description": "原始请求包"},
                    "raw_response": {"type": "string", "description": "原始响应包，含证明漏洞的关键差异"},
                    "evidence": {
                        "type": "object",
                        "properties": {
                            "extracted_data_sample": {"type": "string"},
                            "tool_output": {"type": "string"},
                            "notes": {"type": "string"},
                        },
                    },
                    "affected_scope": {"type": "string", "description": "影响面"},
                    "kill_chain": {
                        "type": "array",
                        "description": "攻击链路：按时间顺序记录你怎么一步步打下来的（侦察→定位→利用→取证），让人一眼看懂这洞的拿下方法",
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string", "description": "这一步的方法/动作，如『审计前端JS』『提取API端点』『构造越权请求』『取出数据取证』"},
                                "detail": {"type": "string", "description": "这步具体做了什么、发现或得到了什么"},
                            },
                            "required": ["method"],
                        },
                    },
                    "self_check": {
                        "type": "object",
                        "description": "对照当前 SRC 模式忽略清单的自检",
                        "properties": {
                            "is_reflected_xss": {"type": "boolean"},
                            "needs_admin_login": {"type": "boolean"},
                            "needs_mitm": {"type": "boolean"},
                            "is_pure_info_leak": {"type": "boolean"},
                            "scanner_only_no_poc": {"type": "boolean"},
                            "is_public_interface": {"type": "boolean", "description": "该接口是否本就是面向公众的公开接口"},
                            "info_leak_hits_strict_list": {"type": "boolean", "description": "若信息泄露类：是否命中身份证照片/大头照/身份证号/密码哈希死规矩"},
                        },
                        "required": ["is_reflected_xss", "needs_admin_login", "needs_mitm", "is_pure_info_leak", "scanner_only_no_poc"],
                    },
                },
                "required": ["vuln_type", "title", "severity_claimed", "target_url", "description", "steps", "poc", "kill_chain", "self_check"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_intel",
            "description": "把可复用情报沉淀到全局情报库供后续 worker 复用。只报真验证有效的高价值情报：①cred=验证过能登录的账密；②endpoint=验证有效的未授权/敏感端点；③profile=技术栈/WAF/突破口画像。出洞或撞库成功后顺手报一条。维护器会拦截垃圾(未验证凭证/公开静态浅路径/占位画像/含失败结论)，别报这些。",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": ["cred", "endpoint", "profile"], "description": "情报类型"},
                    "payload": {
                        "type": "object",
                        "description": "按 kind 填：cred={username,password}；endpoint={path,vuln_type}；profile={key,value}",
                        "additionalProperties": {"type": "string"},
                    },
                    "summary": {"type": "string", "description": "一句话说明（可选），如『后台弱口令可登』"},
                    "verified": {"type": "boolean", "description": "是否亲自验证有效（true 会标记为高可信）", "default": False},
                },
                "required": ["kind", "payload"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "report_coverage",
            "description": "单站协作覆盖记录：把本路线已经盘点/验证过的 API、参数、测试类型和结论记下来，供后续 worker 避免重复并补盲区。没出洞也要在收尾前报告覆盖面。",
            "parameters": {
                "type": "object",
                "properties": {
                    "route": {"type": "string", "description": "当前路线名，如 site_map/site_js/site_auth，可留空由系统补"},
                    "summary": {"type": "string", "description": "一句话总结本轮覆盖面和主要结论"},
                    "endpoints": {
                        "type": "array",
                        "description": "已测试的接口/入口样例，控制在 20 条内，按价值排序",
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string", "description": "GET/POST/PUT/DELETE 等"},
                                "path": {"type": "string", "description": "路径或完整 URL"},
                                "status": {"type": "string", "description": "状态码或结果状态，如 200/403/需登录/timeout"},
                                "checks": {"type": "string", "description": "测过的点：未授权/越权/注入/上传/配置泄露等"},
                                "result": {"type": "string", "description": "结论：公开正常/需登录/无差异/存在强线索/已提交漏洞等"},
                            },
                        },
                    },
                    "remaining": {"type": "string", "description": "尚未覆盖但值得后续路线继续的入口/参数/假设"},
                },
                "required": ["summary"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "结束对当前目标的挖掘。所有该挖的都挖完了，或确认无漏洞时调用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": ["found", "no_vuln"], "description": "found=至少提交过一个漏洞；no_vuln=确认无漏洞"},
                    "summary": {"type": "string", "description": "本次挖掘总结：测了哪些面、为什么是这个结论"},
                    "deepen_lead": {
                        "type": "string",
                        "description": (
                            "可选。仅在你已经突破了某个入口（拿到凭证/token/登录态/可控参数/敏感接口）"
                            "但本轮没把它打穿成完整漏洞时填写：用一句话给出下一轮该如何顺着这个据点深挖的"
                            "具体方向（如：用拿到的 token 调 /api/admin/users 验证越权；用泄露的 ak/sk 调 OSS 列桶）。"
                            "没有可深挖的明确线索就留空。这会触发系统自动再派一轮定向深挖。"
                        ),
                    },
                },
                "required": ["verdict", "summary"],
            },
        },
    },
]


JS_ANALYZER_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "analyze_javascript",
            "description": "审计前端 JS/接口/硬编码密钥/路由。SPA、登录页、接口藏前端、常规入口不足时优先用。传入口 URL 自动抓 HTML 和关联 JS 提取接口清单和攻击链，或传 JS 文本离线分析。只是线索地图，必须继续用 http_request/run_shell 实证。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "入口 URL 或 JS URL。传 URL 时会递归抓取关联 JS。"},
                    "text": {"type": "string", "description": "已拿到的 JS/HTML 文本；与 url 二选一。"},
                    "max_depth": {"type": "integer", "description": "递归抓取 JS 深度，默认 2，最大 4。"},
                    "max_assets": {"type": "integer", "description": "最多抓取资产数，默认 80，最大 150。"},
                },
            },
        },
    }
]


IDENTITY_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "register_account",
            "description": "注册一个测试账号并把拿到的会话自动登记成身份。注册全程用干净会话（不带主账号 cookie），成功后可直接 compare_as 做越权对比。适用：注册接口无验证码、验证码可读、邮箱/手机可收、或站点允许自助注册；账号名建议带 SRC_TEST_ 便于识别与清理。遇到短信/图形验证码过不去就不要硬凑，改用用户提供的第二个账号。",
            "parameters": {
                "type": "object",
                "properties": {
                    "identity": {"type": "string", "description": "给新账号起个身份名，如 b"},
                    "url": {"type": "string", "description": "注册接口完整地址（不是登录页）"},
                    "method": {"type": "string", "default": "POST"},
                    "data": {"type": "string", "description": "表单字符串，如 username=SRC_TEST_x&password=..."},
                    "json_body": {"type": "object", "description": "JSON 请求体（与 data 二选一）"},
                    "headers": {"type": "object", "description": "额外请求头", "additionalProperties": {"type": "string"}},
                    "follow_redirects": {"type": "boolean", "default": True, "description": "注册后通常 302 到登录页，建议 true 以吸收整条链的 Set-Cookie"},
                    "account_name": {"type": "string", "description": "账号名，建议 SRC_TEST_ 前缀便于识别与清理；不填则从请求体推断"},
                    "contact": {"type": "string", "description": "注册用的邮箱/手机来源，如 一次性邮箱 / 临时决定，用于报告归属说明"},
                    "usage": {"type": "string", "description": "这个账号打算用来测什么，如 测 /api/user 水平越权"},
                    "privilege": {
                        "type": "string",
                        "enum": ["user", "admin", "superadmin", "unknown"],
                        "default": "user",
                        "description": "这个账号在目标站的权限：自助注册的一般是 user；若注册即后台账号或能进管理菜单填 admin/superadmin",
                    },
                },
                "required": ["identity", "url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "identity_set",
            "description": "登记一个命名身份（如 a / b / admin），保存它的 cookie 和鉴权头。验证越权/IDOR 必须有至少两个真实账号：先用不同账号登录或拿到不同 token，分别登记成 a、b，再对比同一接口的返回。只用一个账号说自己越权了，不算洞。",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "身份名，用 a / b / admin / user1 这类短名"},
                    "cookies": {"type": "object", "description": "该身份的 cookie 键值对", "additionalProperties": {"type": "string"}},
                    "headers": {"type": "object", "description": "该身份的鉴权头，如 Authorization: Bearer xxx", "additionalProperties": {"type": "string"}},
                    "activate": {"type": "boolean", "description": "登记后是否立即切换为该身份，默认 true", "default": True},
                },
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "record_account",
            "description": "把不是自己注册的账号记进台账：泄露凭证、用户提供的账号、手工登记的都算。重点填 privilege——这个账号在目标站是什么权限（普通用户/管理员/超管）。越权结论要靠「谁是什么权限」说清楚，否则提交报告时讲不清是水平还是垂直越权。",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "站点域名；不填则用当前目标"},
                    "account_name": {"type": "string", "description": "账号名，如 admin / zhangsan"},
                    "username": {"type": "string", "description": "账号名（与 account_name 二选一）"},
                    "password": {"type": "string", "description": "密码（明文入台账，报告复现需要）"},
                    "token": {"type": "string", "description": "token / Authorization 头"},
                    "cookie": {"type": "string", "description": "会话 cookie 串"},
                    "privilege": {
                        "type": "string",
                        "enum": ["user", "admin", "superadmin", "unknown"],
                        "default": "unknown",
                        "description": "该账号在目标站的权限级别",
                    },
                    "source": {
                        "type": "string",
                        "enum": ["leaked", "provided", "manual", "registered"],
                        "default": "leaked",
                        "description": "账号来源：泄露凭证 / 用户提供 / 手工登记",
                    },
                    "contact": {"type": "string", "description": "邮箱或手机来源"},
                    "identity_slot": {"type": "string", "description": "已在 identity_set 里登记的身份名，如 a"},
                    "usage": {"type": "string", "description": "这个账号用来测什么"},
                    "note": {"type": "string", "description": "备注"},
                },
                "required": ["privilege"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "identity_use",
            "description": "切换当前默认身份。之后不带 identity 参数的 http_request 都用这个身份发请求。测越权时在 A、B 之间来回切会很频繁，也可以用 compare_as 一次比完。",
            "parameters": {
                "type": "object",
                "properties": {"name": {"type": "string", "description": "要切换到的身份名"}},
                "required": ["name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "compare_as",
            "description": "用多个身份依次请求同一个 URL，返回状态码/长度/内容哈希/响应片段和差异结论。这是证明越权/IDOR 的首选工具：一次调用完成 A、B 两个身份的请求与比对，不用自己切身份再肉眼对齐两坨响应。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "要对比的完整 URL（同接口，参数尽量带别人的对象 id）"},
                    "identities": {"type": "array", "items": {"type": "string"}, "description": "参与对比的身份名，2-3 个，例如 a 和 b"},
                    "method": {"type": "string", "description": "HTTP 方法，默认 GET", "default": "GET"},
                    "headers": {"type": "object", "description": "额外请求头，可选", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string", "description": "请求体（表单或原始字符串），可选"},
                    "json_body": {"type": "object", "description": "JSON 请求体，可选"},
                    "follow_redirects": {"type": "boolean", "default": False},
                },
                "required": ["url", "identities"],
            },
        },
    },
]


OOB_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "oob_new",
            "description": "申请一个唯一带外域名（dnslog），用于证明盲打类漏洞：SSRF、盲命令执行/盲 RCE、XXE、盲注、反序列化。拿到域名后把它塞进可疑参数或请求头里触发，再用 oob_poll 看是否回连。有回连才算实锤，不要只靠响应猜测。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "oob_poll",
            "description": "查询带外回连记录。返回的 hits 里每条是一个真实到达的 DNS/HTTP 请求，可直接作为盲打漏洞的证据链提交。首次触发后等 2-5 秒再查。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]


SESSION_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "session_set",
            "description": "登记已拿到的登录态(cookie 或鉴权头如 Authorization: Bearer xxx)，登记后所有 http_request 自动携带、且自动吸收响应 Set-Cookie。用泄露/用户凭证登录成功后，务必先用它固化登录态，再带着登录态深挖受限接口、后台功能、枚举越权对象——只登录成功不算洞。",
            "parameters": {
                "type": "object",
                "properties": {
                    "cookies": {
                        "type": "object",
                        "description": "要维持的 cookie 键值对，如 {\"JSESSIONID\":\"xxx\"}",
                        "additionalProperties": {"type": "string"},
                    },
                    "headers": {
                        "type": "object",
                        "description": "要维持的鉴权头，如 {\"Authorization\":\"Bearer xxx\"}",
                        "additionalProperties": {"type": "string"},
                    },
                    "clear": {"type": "boolean", "description": "true=清空当前会话态后再设置（换账号时用）", "default": False},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_notes",
            "description": "更新你的工作笔记（跨轮持久，不会被历史压缩丢掉，每轮自动注入给你）。发现关键信息就立刻记：已确认的端点/凭据/token/cookie、已试过但失败的方向、当前突破口、下一步计划。这是你跨轮'记得自己干了什么'的关键——不记就会重复扫同一条路。",
            "parameters": {
                "type": "object",
                "properties": {
                    "notes": {"type": "string", "description": "工作笔记内容。建议分块写：【已发现】端点/凭据/token/cookie；【已试失败】方向+原因；【当前突破口】；【下一步】计划。控制在 1500 字内。"},
                },
                "required": ["notes"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "rotate_proxy",
            "description": "切换出口 IP（代理池）。仅当判定被 WAF 封当前出口时调用：整站持续 403/429、换路径换 payload 都无效、且页面有明确 WAF 指纹（先用 suggest_waf_bypass 看过）。调用后出口立即更换、会话 cookie 保留，再用 http_request 重发。普通 403（路径不对、缺权限、英文 Forbidden）不要调。",
            "parameters": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string", "description": "为什么要换 IP，例如「整站 403 且响应体是 Cloudflare 拦截页」"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "temp_email_new",
            "description": "申请一个一次性邮箱地址，给需要邮箱验证的注册/找回流程用。拿到地址后填进注册表单，注册完用 temp_email_poll 取验证码或激活链接。",
            "parameters": {
                "type": "object",
                "properties": {
                    "prefix": {"type": "string", "description": "地址前缀，默认 SRC_TEST，便于识别和清理", "default": "SRC_TEST"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "temp_email_poll",
            "description": "查看临时邮箱收到的邮件，自动提取验证码（codes）和链接（links）以及正文片段。注册/找回后等 3-5 秒再查，没有就再等一会儿重试。",
            "parameters": {
                "type": "object",
                "properties": {
                    "address": {"type": "string", "description": "temp_email_new 返回的地址；不填则用最近创建的那个"},
                    "limit": {"type": "integer", "description": "最多看几封，默认 5", "default": 5},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "register_two_accounts",
            "description": "自动注册两个测试账号（默认身份 b/c），邮箱用临时邮箱，完成后自动登记身份与测试账号台账。data/json_body 里用 {email} 和 {username} 占位符，会被替换成实际值。用于越权/IDOR 双账号差分：先注册，再 compare_as 同一接口。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "注册接口完整地址"},
                    "method": {"type": "string", "default": "POST"},
                    "data": {"type": "string", "description": "表单字符串，可用占位符，如 username={username}&password=Passw0rd!A&email={email}"},
                    "json_body": {"type": "object", "description": "JSON 注册体，字符串值里可用占位符"},
                    "headers": {"type": "object", "description": "额外请求头", "additionalProperties": {"type": "string"}},
                    "identities": {"type": "array", "items": {"type": "string"}, "description": "两个身份名，默认 [\"b\",\"c\"]"},
                    "account_prefix": {"type": "string", "description": "账号名前缀，默认 SRC_TEST", "default": "SRC_TEST"},
                    "privilege": {"type": "string", "description": "注册出来的账号权限，通常 user", "default": "user"},
                    "usage": {"type": "string", "description": "用途说明，如「越权差分第二账号」"},
                },
                "required": ["url"],
            },
        },
    },
]


REVIEWER_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "submit_review",
            "description": "提交对当前 Finding 的审核结论。",
            "parameters": {
                "type": "object",
                "properties": {
                    "verdict": {"type": "string", "enum": ["accepted", "ignored", "deepen"], "description": "accepted=进最终列表 / ignored=丢弃 / deepen=线索有价值但利用没打穿，打回让 worker 定向深挖"},
                    "confidence": {"type": "string", "enum": ["confirmed", "likely", "uncertain"], "description": "信度分档"},
                    "severity_final": {"type": "string", "enum": ["严重", "高危", "中危", "低危"], "description": "最终等级，accepted 时必填"},
                    "score": {"type": "number", "description": "0-10 评分，必须落在等级对应区间"},
                    "in_scope": {"type": "boolean", "description": "是否在当前任务 SRC 范围内"},
                    "is_duplicate": {"type": "boolean", "default": False},
                    "ignore_reasons": {"type": "array", "items": {"type": "string"}, "description": "忽略理由，ignored 时必填"},
                    "downgrade_reasons": {"type": "array", "items": {"type": "string"}, "description": "降级理由"},
                    "deepen_directive": {"type": "string", "description": "深挖指令，verdict=deepen 时必填：具体告诉 worker 这一轮要把什么利用链打穿（如：用泄露的 secret 伪造签名调通 /api/order 取出他人订单数据）"},
                    "reviewer_notes": {"type": "string", "description": "判断依据"},
                },
                "required": ["verdict", "confidence", "score", "in_scope", "reviewer_notes"],
            },
        },
    },
]


KILLSWEEP_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "fofa_search",
            "description": "用 FOFA 语法圈定同款系统并统计规模（走任务所选测绘引擎，非 FOFA 自动翻译）。返回命中总量(size)和样本资产列表（host/title/org）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "FOFA 查询语法，如 title=\"XX系统\" || body=\"特征字符串\""},
                    "edu_only": {"type": "boolean", "description": "是否只统计教育行业(自动叠加 .edu.cn/教育 org 限定)，默认 false 即全网", "default": False},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "对某个同款站点发请求，验证它是否同样存在该漏洞（实证通杀）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "default": "GET"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string"},
                    "json_body": {"type": "object"},
                    "files": {"type": "object", "description": "multipart 上传字段"},
                    "follow_redirects": {"type": "boolean", "default": False, "description": "登录/CAS/SSO 走登录链必须设 true（自动带齐每跳 Cookie）。"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "执行 shell 命令（curl 等）辅助验证同款站点。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "integer"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_killsweep",
            "description": "提交通杀分析结论。无论是否可通杀都要调用一次。",
            "parameters": {
                "type": "object",
                "properties": {
                    "is_generic_product": {"type": "boolean", "description": "该系统是否为有指纹特征的通用产品/框架（而非单位自研一次性系统）"},
                    "product_name": {"type": "string", "description": "通用产品/框架名称，如『XX教务系统』『RuoYi框架』；自研系统填『自研/无通用指纹』"},
                    "is_killsweep": {"type": "boolean", "description": "该漏洞是否为这套系统的通用缺陷、可一打一片（代码层缺陷=可通杀；单位个例配置=不可）"},
                    "confidence": {"type": "string", "enum": ["confirmed", "likely", "uncertain"], "description": "通杀判定信度：打了同款站点实证成功=confirmed"},
                    "fofa_query": {"type": "string", "description": "圈定同款系统的最优 FOFA 语法"},
                    "fingerprint": {"type": "string", "description": "指纹依据：用了哪些 title/body/server/favicon 特征"},
                    "asset_count": {"type": "integer", "description": "全网同款资产规模(FOFA size)"},
                    "edu_count": {"type": "integer", "description": "教育行业同款规模"},
                    "verified_url": {"type": "string", "description": "代表性的一个已验证同款站点 URL；实打成功的每个站点都要列进 affected_table 并标 status=verified，这里填其中一个即可"},
                    "verified": {"type": "boolean", "description": "是否至少打通 1 个同款站点并实证同样中招（打通多个时也为 true）"},
                    "affected_table": {
                        "type": "array",
                        "description": "通杀影响明细表：每行是一个学校/单位与对应通杀洞，后端会写入查重库，避免后续重复报同一通杀洞。",
                        "items": {
                            "type": "object",
                            "properties": {
                                "school": {"type": "string", "description": "学校/单位名称；从 org/title/域名推断，未知填待确认"},
                                "url": {"type": "string", "description": "同款系统 URL/host"},
                                "host": {"type": "string", "description": "归一化 host，可不填，后端会补"},
                                "title": {"type": "string", "description": "站点标题"},
                                "vuln_title": {"type": "string", "description": "该学校对应的通杀漏洞标题"},
                                "status": {"type": "string", "enum": ["verified", "candidate"], "description": "verified=已实打复现成功的同款站点（可有多个）；candidate=FOFA圈定同款候选"},
                                "evidence": {"type": "string", "description": "证据/依据，如 FOFA命中、标题特征、验证响应摘要"},
                            },
                            "required": ["school", "url", "vuln_title", "status"],
                        },
                    },
                    "notes": {"type": "string", "description": "结论与批量利用建议；不可通杀时说明原因"},
                },
                "required": ["is_generic_product", "is_killsweep", "confidence", "notes"],
            },
        },
    },
]


ESCALATE_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "顺着已确认的入口继续发包，尝试把危害做大（越权写、遍历、改密、接管、命令执行等）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "default": "GET"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {"type": "string"},
                    "json_body": {"type": "object"},
                    "files": {"type": "object", "description": "multipart 上传字段"},
                    "follow_redirects": {"type": "boolean", "default": False, "description": "登录/CAS/SSO 走登录链必须设 true（自动带齐每跳 Cookie）。"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "执行 shell 命令（curl 等）辅助升级利用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "integer"},
                    "confirm_destructive": {"type": "boolean", "default": False, "description": "疑似破坏性操作会先暂停反思。确认无害后再设 true。"},
                    "confirm_reason": {"type": "string", "description": "确认时必填：为何无害。"},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_escalation",
            "description": (
                "仅当你已把原漏洞【实锤升级】——危害等级实际提升，或影响面出现数量级变化（如单点→批量接管/遍历）"
                "——时调用一次，交出升级后的完整证据链。没打穿、原地打转、危害没变，请改调 abandon_escalation。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "vuln_type": {"type": "string", "description": "升级后的漏洞类型，如『任意用户密码重置+账号接管』"},
                    "title": {"type": "string", "description": "升级后的漏洞标题（含归属单位/系统 + 升级后的危害）"},
                    "severity": {"type": "string", "enum": ["严重", "高危", "中危", "低危"], "description": "升级后的最终等级"},
                    "description": {"type": "string", "description": "升级利用链描述：从原入口如何一步步做大危害"},
                    "kill_chain": {
                        "type": "array",
                        "description": "升级攻击链路，逐步：[{method, detail}]",
                        "items": {
                            "type": "object",
                            "properties": {
                                "method": {"type": "string"},
                                "detail": {"type": "string"},
                            },
                        },
                    },
                    "poc": {"type": "string", "description": "完整可复现 PoC（含关键 curl/请求）"},
                    "raw_request": {"type": "string", "description": "关键升级步骤的原始请求"},
                    "raw_response": {"type": "string", "description": "证明升级成功的原始响应（真实成功证据）"},
                    "affected_scope": {"type": "string", "description": "量化影响面，如『2230 名教师+全部学生可被接管』"},
                    "impact_count": {"type": "integer", "description": "可量化的受影响对象数量（遍历/接管规模），无则填 0"},
                },
                "required": ["vuln_type", "title", "severity", "description", "poc", "raw_response"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "abandon_escalation",
            "description": "本次深挖没能显著升级危害（等级没提升、影响面没质变），放弃并说明原因。",
            "parameters": {
                "type": "object",
                "properties": {
                    "reason": {"type": "string", "description": "为什么放弃：试了哪些方向、卡在哪、为何危害没变大"},
                },
                "required": ["reason"],
            },
        },
    },
]


COLLECTOR_QUERY_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "gen_query",
            "description": "产出一条 FOFA 搜索语法，用于本轮目标搜集。",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "可直接调用的 FOFA 查询语法字符串"},
                    "reason": {"type": "string", "description": "一句话说明本轮覆盖的角度"},
                },
                "required": ["query"],
            },
        },
    },
]


COLLECTOR_EDU_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "judge_edu",
            "description": "批量判定资产是否属于中国教育行业（EduSRC 范围）。",
            "parameters": {
                "type": "object",
                "properties": {
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
	                                "index": {"type": "integer", "description": "对应输入资产的序号"},
	                                "is_edu": {"type": "boolean"},
	                                "school": {"type": "string", "description": "归属学校/教育机构全称，推断不出可空"},
	                            },
                            "required": ["index", "is_edu"],
                        },
                    },
                },
                "required": ["results"],
            },
        },
    },
]


def _compact_descriptions(value, limit: int = 72, _depth: int = 0):
    """压缩 function schema 里的自然语言描述，保留字段/required/enum 不变。

    OpenAI 兼容 function schema 会随每轮请求一起发送；长 description 是稳定但昂贵的
    prompt。系统提示已覆盖规则细节，这里只保留最短可辨识说明。
    """
    if isinstance(value, list):
        return [_compact_descriptions(item, limit, _depth + 1) for item in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, item in value.items():
        if key == "description" and isinstance(item, str):
            if _depth > 2:
                continue
            text = " ".join(item.split())
            out[key] = text[:limit]
        else:
            out[key] = _compact_descriptions(item, limit, _depth + 1)
    return out


TOOL_SCHEMAS = _compact_descriptions(TOOL_SCHEMAS)
JS_ANALYZER_TOOL_SCHEMAS = _compact_descriptions(JS_ANALYZER_TOOL_SCHEMAS)
SESSION_TOOL_SCHEMAS = _compact_descriptions(SESSION_TOOL_SCHEMAS)
# 向后兼容别名（历史命名，全模式已可用）。
REVIEWER_TOOL_SCHEMAS = _compact_descriptions(REVIEWER_TOOL_SCHEMAS)
KILLSWEEP_TOOL_SCHEMAS = _compact_descriptions(KILLSWEEP_TOOL_SCHEMAS)
ESCALATE_TOOL_SCHEMAS = _compact_descriptions(ESCALATE_TOOL_SCHEMAS)
COLLECTOR_QUERY_SCHEMAS = _compact_descriptions(COLLECTOR_QUERY_SCHEMAS)
COLLECTOR_EDU_SCHEMAS = _compact_descriptions(COLLECTOR_EDU_SCHEMAS)


# 无头浏览器：SPA / JS 跳转链 / 前端签名 / 接口只在 XHR 里的场景。
# 与 analyze_javascript（静态读 JS）互补：这里是真跑页面看实际请求。
BROWSER_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "browser_open",
            "description": "用无头浏览器打开页面，返回状态码/标题/可见正文，并自动抓取加载过程中的 XHR/fetch 接口。SPA、JS 渲染、CAS/SSO 跳转链、接口只在 XHR 里出现时用；普通 HTTP 能拿到的页面不要用。只读观察，不做批量爬取。",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "完整 URL（http/https）"},
                    "wait_ms": {"type": "integer", "description": "加载后等待毫秒数，默认 1200；SPA 慢加载可设 3000", "default": 1200},
                    "timeout_ms": {"type": "integer", "description": "导航超时毫秒，默认 30000", "default": 30000},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_click",
            "description": "在当前页面点击元素（CSS 选择器），返回新 URL/标题/正文和新增 XHR。用于登录按钮、菜单、下一步等真实交互链路。",
            "parameters": {
                "type": "object",
                "properties": {
                    "selector": {"type": "string", "description": "CSS 选择器，如 #login、button[type=submit]、a:has-text(\"登录\")"},
                    "wait_ms": {"type": "integer", "description": "点击后等待毫秒，默认 1200", "default": 1200},
                },
                "required": ["selector"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_fill",
            "description": "在当前页面填写输入框（CSS 选择器）；submit=true 时按回车提交。用于登录表单/CAS 账号密码页。",
            "parameters": {
                "type": "object",
                "properties": {
                    "selector": {"type": "string", "description": "CSS 选择器，如 #username、input[name=password]"},
                    "value": {"type": "string", "description": "要填入的值"},
                    "submit": {"type": "boolean", "default": False, "description": "填完是否按回车提交"},
                },
                "required": ["selector", "value"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_eval",
            "description": "在当前页面上下文执行 JS 并返回结果。用于读取 localStorage/cookie、调用页面已有的签名/加密函数生成参数、或探测前端路由。不要用它发攻击请求。",
            "parameters": {
                "type": "object",
                "properties": {
                    "script": {"type": "string", "description": "可求值的 JS 表达式或函数体，如 Object.keys(localStorage) 或 (() => window.__sign('abc'))()"},
                },
                "required": ["script"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_network",
            "description": "列出浏览器会话已捕获的 XHR/fetch 接口（方法/路径/状态/类型）。抓到的接口会自动登记到本目标的覆盖记录，供后续 worker 复用。",
            "parameters": {
                "type": "object",
                "properties": {
                    "clear": {"type": "boolean", "default": False, "description": "是否清空已捕获记录（会同时清空去重表）"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "browser_close",
            "description": "关闭浏览器会话，释放内存。目标挖完或不再需要浏览器时调用。",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]

