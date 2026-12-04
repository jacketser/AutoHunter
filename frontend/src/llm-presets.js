// 供应商预设：给 LLM 端点池一键填好 base_url / protocol / 常用模型。
//
// 为什么要有：端点池里每条都要手填 base_url 与协议，而各家网关的「同一条链路」
// 写法并不一致——同一个 CommandCode，走 OpenAI 协议的 base_url 要带 /v1，
// 走 Anthropic 协议的反而不能带（客户端会自己拼 /v1/messages）。手填很容易踩。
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
    id: "commandcode-anthropic",
    label: "Command Code（Anthropic 协议）",
    baseUrl: "https://api.commandcode.ai/provider",
    protocol: "anthropic_messages",
    models: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-4-5"],
    note: "同一网关的 Messages 入口。base_url 比 OpenAI 那条少一截 /v1，多了会 404。",
  },
  {
    id: "anthropic",
    label: "Anthropic 官方",
    baseUrl: "https://api.anthropic.com",
    protocol: "anthropic_messages",
    models: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-4-5"],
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
