// 供应商预设：给 LLM 端点池一键填好 base_url / protocol / 常用模型。
//
// 为什么要有：端点池里每条都要手填 base_url 与协议，各家写法并不一致，手填很容易踩。
// 典型的两处坑：
//   - OpenCode 分两档套餐、端点不同：按量/免费是 /zen/v1，Go 订阅是 /zen/go/v1；
//     填错会拿到不属于自己套餐的型号。
//   - 各家网关对版本号前缀的取舍不一（有的要带 /v1，有的不能带）。
//
// 协议范围：本仓库的预设只用 OpenAI Chat 协议（openai_chat）。
// Anthropic Messages 入口不再提供——实际用的几个网关（OpenCode / CommandCode /
// 各家中转）全都走 OpenAI 兼容协议，多一条 Anthropic 预设只是噪音。
// 需要时在界面上手动选 anthropic_messages 即可，协议下拉本身仍然保留该选项。
//
// 数据来源说明：
// - opencode / commandcode 的模型名是从它们公开的 /models 接口实际拉取后挑的常用项；
// - 官方直连的几家不写死模型（各家型号名变动快，写死一个过期名比留空更容易误事），
//   只填 base_url 与协议，模型交给界面上的「查询模型」按钮拉实时列表。

/** AutoHunter 支持的协议取值 */
export const PROTOCOLS = ["auto", "openai_chat", "anthropic_messages"];

export const LLM_PRESETS = [
  {
    id: "opencode-zen",
    label: "OpenCode Zen（按量 / 免费）",
    baseUrl: "https://opencode.ai/zen/v1",
    protocol: "openai_chat",
    models: ["claude-opus-5-5", "claude-sonnet-5-5", "gpt-5.4", "deepseek-v4-pro", "glm-5.3", "deepseek-v4.1-flash-free"],
    note: "OpenAI 兼容网关。带 -free 后缀的是免费模型；Key 在 opencode.ai/auth 取。",
  },
  {
    id: "opencode-go",
    label: "OpenCode Go（订阅套餐）",
    baseUrl: "https://opencode.ai/zen/go/v1",
    protocol: "openai_chat",
    models: ["deepseek-v4.1-flash", "deepseek-v4-pro", "glm-5.3", "kimi-k3", "claude-haiku-5-5", "qwen3.8-max"],
    note: "Go 订阅套餐专用端点，只列订阅内 37 个型号；和按量那档不是同一个 base_url。",
  },
  {
    id: "commandcode-openai",
    label: "Command Code（OpenAI 协议）",
    baseUrl: "https://api.commandcode.ai/provider/v1",
    protocol: "openai_chat",
    models: ["claude-opus-5-5", "gpt-6.2-astra", "deepseek/deepseek-v4-pro", "moonshotai/Kimi-K3"],
    note: "模型名多带厂商前缀（如 deepseek/deepseek-v4-pro），照抄即可。",
  },
  {
    id: "openai",
    label: "OpenAI 官方",
    baseUrl: "https://api.openai.com/v1",
    protocol: "openai_chat",
    models: [],
    note: "点模型名旁的「查询模型」拉当前账号可用列表。",
  },
  {
    id: "deepseek",
    label: "DeepSeek 官方",
    baseUrl: "https://api.deepseek.com/v1",
    protocol: "openai_chat",
    models: [],
  },
  {
    id: "moonshot",
    label: "Moonshot / Kimi",
    baseUrl: "https://api.moonshot.cn/v1",
    protocol: "openai_chat",
    models: [],
  },
  {
    id: "zhipu",
    label: "智谱 GLM",
    baseUrl: "https://open.bigmodel.cn/api/paas/v4",
    protocol: "openai_chat",
    models: [],
  },
  {
    id: "dashscope",
    label: "阿里云百炼 / Qwen",
    baseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    protocol: "openai_chat",
    models: [],
  },
  {
    id: "volcengine",
    label: "火山方舟 / 豆包",
    baseUrl: "https://ark.cn-beijing.volces.com/api/v3",
    protocol: "openai_chat",
    models: [],
    note: "模型填推理接入点 ID（ep-xxxx）或模型 ID。",
  },
  {
    id: "siliconflow",
    label: "硅基流动 SiliconFlow",
    baseUrl: "https://api.siliconflow.cn/v1",
    protocol: "openai_chat",
    models: [],
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    baseUrl: "https://openrouter.ai/api/v1",
    protocol: "openai_chat",
    models: [],
    note: "模型名带厂商前缀，如 anthropic/claude-sonnet-5-5。",
  },
];

export function findPreset(id) {
  return LLM_PRESETS.find((p) => p.id === id);
}

/** 归一化 URL 以便比较（去尾斜杠、小写） */
function normUrl(u) {
  return String(u || "").trim().replace(/\/+$/, "").toLowerCase();
}

/**
 * 根据当前 base_url + protocol 反推命中的预设 id；命中不了返回空串（自定义）。
 * 这样用户手改了地址，下拉框会自动回到「自定义」，不会显示成已经不符的预设。
 */
export function matchPresetId(baseUrl, protocol) {
  const target = normUrl(baseUrl);
  if (!target) return "";
  const proto = PROTOCOLS.includes(protocol) ? protocol : "auto";
  const hit = LLM_PRESETS.find((p) => normUrl(p.baseUrl) === target && p.protocol === proto);
  return hit ? hit.id : "";
}
