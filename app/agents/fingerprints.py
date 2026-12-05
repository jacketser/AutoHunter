"""系统指纹的单一来源：关键词 → 指纹标识 → （可选）nuclei 模板。

以前有两份表：`intel.py` 用来查全局情报，`fp_pocs.py` 用来挑 nuclei 模板。
两份表各写各的，关键词重合 14 个、还各有对方没有的系统（jeecg 只在情报侧、
CAS 家族只在模板侧），会出现「情报认为命中、模板不认」的分叉。

现在统一在这里维护：
- ``id``：归一化指纹标识，落库后是 intel 的 match_key，**不要随意改**；
- ``keywords``：纯字符串匹配（小写后 in）；
- ``templates``：相对 ``AH_NUCLEI_TEMPLATES`` 的模板路径（没有就留空，只做情报匹配）；
- ``note``：给人看的说明（如「只有暴露面检测」）。

新增系统时只改这一张表，情报与 POC 两侧同时生效。
"""
from __future__ import annotations

from typing import Any, Iterable

# 顺序即匹配顺序；前 23 条沿用原 intel 表，保证既有情报 match_key 不变。
FINGERPRINTS: list[dict[str, Any]] = [
    # ===== 统一身份认证 / SSO =====
    {
        "id": "sso_cas",
        "name": "统一身份认证 / CAS",
        "keywords": ("统一身份认证", "统一认证", "cas/login", "/cas/", "single sign"),
        "templates": ("http/exposed-panels/cas-login.yaml",),
        "note": "没有对应漏洞模板，只做 CAS 暴露面/登录页检测",
    },
    # ===== 邮件系统 =====
    {"id": "mail_coremail", "name": "Coremail", "keywords": ("coremail", "/coremail/")},
    {"id": "mail_exchange", "name": "Exchange / OWA", "keywords": ("exchange", "owa/auth", "/owa/")},
    # ===== 常见国产框架 / CMS =====
    {"id": "framework_ruoyi", "name": "若依", "keywords": ("若依", "ruoyi", "ry-", "若依管理")},
    {
        "id": "framework_thinkphp",
        "name": "ThinkPHP",
        "keywords": ("thinkphp", "think_template", "x-powered-by: thinkphp"),
        "templates": ("http/vulnerabilities/thinkphp",),
    },
    {"id": "framework_fastadmin", "name": "FastAdmin", "keywords": ("fastadmin",)},
    {
        "id": "framework_springboot",
        "name": "Spring Boot",
        "keywords": ("springboot", "whitelabel error page", "/actuator"),
        "templates": ("http/vulnerabilities/springboot",),
    },
    {"id": "framework_jeecg", "name": "JeecgBoot", "keywords": ("jeecg", "jeecg-boot", "jeecgboot")},
    {
        "id": "oa_seeyon",
        "name": "致远 OA",
        "keywords": ("seeyon", "致远", "/seeyon/"),
        "templates": ("http/vulnerabilities/seeyon", "http/default-logins/seeyon"),
    },
    {
        "id": "oa_weaver",
        "name": "泛微 OA",
        "keywords": ("泛微", "weaver", "/weaver/", "ecology"),
        "templates": ("http/vulnerabilities/weaver",),
    },
    {
        "id": "oa_tongda",
        "name": "通达 OA",
        "keywords": ("通达", "tongda", "/ispirit/"),
        "templates": ("http/vulnerabilities/tongda",),
    },
    # ===== 教务 / 校园业务系统 =====
    {"id": "edu_jwgl", "name": "强智教务", "keywords": ("强智", "jwgl", "教务系统", "academic")},
    {
        "id": "edu_zhengfang",
        "name": "正方教务",
        "keywords": ("正方", "zfsoft", "/jwglxt/"),
        "templates": ("http/exposed-panels/cas-login.yaml",),
        "note": "没有对应漏洞模板，只做登录页暴露面检测",
    },
    {"id": "edu_freshman", "name": "迎新系统", "keywords": ("迎新", "yxxt", "新生报到")},
    # ===== VPN / 网关 =====
    {"id": "vpn_cisco", "name": "Cisco SSL VPN", "keywords": ("sslvpn", "/+cscoe+/", "anyconnect")},
    {"id": "vpn_sangfor", "name": "深信服 VPN", "keywords": ("sangfor", "深信服", "/por/login")},
    {"id": "vpn_webvpn", "name": "WebVPN", "keywords": ("webvpn",)},
    # ===== 数据库 / 中间件管理 =====
    {"id": "db_phpmyadmin", "name": "phpMyAdmin", "keywords": ("phpmyadmin",)},
    {
        "id": "mw_druid",
        "name": "Druid 监控",
        "keywords": ("druid", "/druid/index"),
        "templates": ("http/default-logins/druid",),
    },
    {"id": "api_swagger", "name": "Swagger", "keywords": ("swagger-ui", "swagger-ui.html", "/v2/api-docs")},
    {
        "id": "mw_nacos",
        "name": "Nacos",
        "keywords": ("nacos", "/nacos/"),
        "templates": ("http/default-logins/nacos",),
    },
    {"id": "mw_grafana", "name": "Grafana", "keywords": ("grafana",)},
    {"id": "mw_kibana", "name": "Kibana", "keywords": ("kibana",)},
    # ===== 以下为模板侧补充，情报侧同时启用 =====
    {
        "id": "mw_shiro",
        "name": "Apache Shiro",
        "keywords": ("shiro", "rememberme"),
        "templates": ("http/vulnerabilities/apache/shiro",),
    },
    {
        "id": "mw_fastjson",
        "name": "Fastjson",
        "keywords": ("fastjson",),
        "templates": ("http/vulnerabilities/fastjson",),
    },
    {
        "id": "mw_log4j",
        "name": "Log4j",
        "keywords": ("log4j",),
        "templates": ("http/vulnerabilities/apache/log4j",),
    },
    {
        "id": "nw_ruijie",
        "name": "锐捷",
        "keywords": ("ruijie", "锐捷"),
        "templates": ("http/vulnerabilities/ruijie", "http/exposed-panels/ruijie"),
    },
    {
        "id": "ci_jenkins",
        "name": "Jenkins",
        "keywords": ("jenkins",),
        "templates": ("http/vulnerabilities/jenkins", "http/default-logins/jenkins"),
    },
    {
        "id": "scm_gitlab",
        "name": "GitLab",
        "keywords": ("gitlab",),
        "templates": ("http/vulnerabilities/gitlab", "http/default-logins/gitlab"),
    },
    {
        "id": "mon_zabbix",
        "name": "Zabbix",
        "keywords": ("zabbix",),
        "templates": ("http/default-logins/zabbix",),
    },
    {
        "id": "itsm_jira",
        "name": "Jira",
        "keywords": ("jira", "atlassian"),
        "templates": ("http/vulnerabilities/jira",),
    },
    {
        "id": "sso_wisedu",
        "name": "金智 / 统一认证 CAS",
        "keywords": ("wisedu", "金智", "authserver"),
        "templates": ("http/exposed-panels/cas-login.yaml",),
        "note": "没有对应的漏洞模板，只做 CAS 暴露面/登录页检测",
    },
    {
        "id": "edu_urp",
        "name": "URP 教务",
        "keywords": ("urp", "xtgl/login_slogin"),
        "templates": ("http/exposed-panels/cas-login.yaml",),
        "note": "没有对应的漏洞模板，只做登录页暴露面检测",
    },
    {
        "id": "sso_maxkey",
        "name": "MaxKey",
        "keywords": ("maxkey",),
        "templates": ("http/exposed-panels/cas-login.yaml",),
        "note": "没有对应的漏洞模板，只做登录页暴露面检测",
    },
]


def detect(blob: str, *, limit: int | None = None) -> list[dict[str, Any]]:
    """按关键词匹配指纹，返回命中的规则（命中顺序即表顺序）。"""
    text = (blob or "").lower()
    if not text:
        return []
    matched: list[dict[str, Any]] = []
    for rule in FINGERPRINTS:
        if any(keyword.lower() in text for keyword in rule["keywords"]):
            matched.append(rule)
            if limit is not None and len(matched) >= limit:
                break
    return matched


def detect_ids(blob: str) -> list[str]:
    """只返回指纹标识（intel 用；保持原有去重保序语义）。"""
    seen: set[str] = set()
    out: list[str] = []
    for rule in detect(blob):
        if rule["id"] not in seen:
            seen.add(rule["id"])
            out.append(rule["id"])
    return out


def template_rules() -> list[dict[str, Any]]:
    """只保留有模板的规则（fp_pocs 用）。"""
    return [rule for rule in FINGERPRINTS if rule.get("templates")]


def keywords_for(fingerprint_id: str) -> Iterable[str]:
    for rule in FINGERPRINTS:
        if rule["id"] == fingerprint_id:
            return rule["keywords"]
    return ()
