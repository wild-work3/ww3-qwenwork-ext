// Package qw 实现 qwenwork 渠道的上游协议：COSY 签名、嵌套 SSE、模型表与错误分类。
package qw

const (
	// GatewayBase 是 COSY 签名网关（/algo 前缀路径）。
	GatewayBase = "https://gateway.qwenwork.cn"
	// WebBase 是 Web Bearer 接口（刷新、额度、用户信息）。
	WebBase = "https://qwenwork.cn"

	EpChat      = "/algo/api/v2/service/pro/sse/agent_chat_generation?FetchKeys=llm_model_result&AgentId=agent_common"
	EpModels    = "/api/v2/model/list"
	EpDTRefresh = "/api/v1/deviceToken/refresh"
	EpBalance   = "/user/balance"
	EpUserInfo  = "/user/info"
	EpWallets   = "/user/wallets"
	EpChatModes = "/api/chat-modes"

	// ChannelName 是渠道名（也用作 stat.Channel 与凭据前缀）。
	ChannelName = "qwenwork"

	BusinessProduct = "qoder_work"
	BusinessType    = "agent"
)

// Model 是本地模型描述，避免 qw 包依赖 meta。
type Model struct {
	ID                string
	Name              string
	ContextWindow     int
	SupportsImages    bool
	SupportsTools     bool
	SupportsReasoning bool
	// PriceFactor 计费倍率（相对倍率，pro=1.0 基准，与旧版 wild-work 一致）；
	// 仅在上游显式给出 price_factor 时才有意义，见 RateExplicit。
	PriceFactor float64
	// RateExplicit 上游目录是否显式给出 price_factor：false = 缺字段（PriceFactor
	// 落 0，不可当「免费」，消费方必须显 unknown），绝不允许臆造。
	RateExplicit bool
	// RateNote 上游标签文案（如「新档位」），随倍率一并上报；无则空。
	RateNote string
}

// staticModelKeys 把客户端可见名映射到上游 key。
var staticModelKeys = map[string]string{
	"auto":                "pro",
	"qwork-advanced":      "pro",
	"pro":                 "pro",
	"qwork-auto":          "pro",
	"flash":               "flash",
	"qwork-lite":          "flash",
	"qwen4-max":           "qwen4-max",
	"qwen-4-max":          "qwen4-max",
	"qwen3.8-max":         "qwen3.8-max-preview",
	"qwen3.8-max-preview": "qwen3.8-max-preview",
	"qmodel_latest":       "qwen3.8-max-preview",
	"qwen3.8-flash":       "qwen3.8-flash",
	"ling-3.1-flash":      "ling-3.1-flash",
	"deepseek-flash":      "deepseek-flash",
	"deepseek-v4.1-flash": "deepseek-flash",
	"deepseek-v4-flash":   "deepseek-flash",
	"deepseek-chat":       "deepseek-flash",
	"deepseek-v4-pro":     "deepseek-v4-pro",
	"deepseek-reasoner":   "deepseek-v4-pro",
	"glm-5.3":             "glm-5.3",
	"glm-5.3-flash":       "glm-5.3-flash",
	"kimi-k3.1-pro":       "kimi-k3.1-pro",
	"kimi-k3.1":           "kimi-k3.1-pro",
	"kimi":                "kimi-k3.1-pro",
	"minimax-m3.1-flash":  "minimax-m3.1-flash",
	"minimax":             "minimax-m3.1-flash",
	"step-5-preview":      "step-5-preview",
	"step-5":              "step-5-preview",
}

// staticModels 静态兜底模型表（动态模型接口不可用时的 fallback）。
// priceFactor 为相对基准倍率（pro=1.0）；SupportsTools 实测支持（tool_calls 流式），
// SupportsImages / SupportsReasoning 按 /api/chat-modes 官方声明。
var staticModels = []Model{
	{ID: "pro", Name: "高级", ContextWindow: 180_000, SupportsReasoning: true, SupportsTools: true},
	{ID: "flash", Name: "标准", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "qwen4-max", Name: "Qwen4-Max", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "qwen3.8-max-preview", Name: "Qwen3.8-Max", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "qwen3.8-flash", Name: "Qwen3.8-Flash", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "ling-3.1-flash", Name: "Ling-3.1-Flash", ContextWindow: 180_000, SupportsReasoning: true, SupportsTools: true},
	{ID: "deepseek-flash", Name: "DeepSeek-V4.1-Flash", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "deepseek-v4-pro", Name: "Deepseek-V4-Pro", ContextWindow: 180_000, SupportsReasoning: true, SupportsTools: true},
	{ID: "glm-5.3", Name: "GLM-5.3", ContextWindow: 180_000, SupportsReasoning: true, SupportsTools: true},
	{ID: "glm-5.3-flash", Name: "GLM-5.3-Flash", ContextWindow: 180_000, SupportsReasoning: true, SupportsTools: true},
	{ID: "kimi-k3.1-pro", Name: "Kimi-K3.1-Pro", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "minimax-m3.1-flash", Name: "MiniMax-M3.1-Flash", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
	{ID: "step-5-preview", Name: "Step-5-Preview", ContextWindow: 180_000, SupportsImages: true, SupportsReasoning: true, SupportsTools: true},
}

// StaticModels 返回静态兜底模型表副本。
func StaticModels() []Model {
	out := make([]Model, len(staticModels))
	copy(out, staticModels)
	for i := range out {
		out[i].PriceFactor = priceFactorOf(out[i].ID)
		out[i].RateExplicit = true
	}
	return out
}

// ModelKey 把客户端模型名映射为上游 key；未命中则原样返回。
func ModelKey(clientName string) string {
	if k, ok := staticModelKeys[clientName]; ok {
		return k
	}
	return clientName
}

// priceFactorOf 返回模型的计费倍率。
func priceFactorOf(key string) float64 {
	switch key {
	case "flash", "qwen3.8-flash", "ling-3.1-flash", "deepseek-flash":
		return 0.1
	case "deepseek-v4-pro", "glm-5.3-flash", "minimax-m3.1-flash":
		return 0.2
	case "step-5-preview":
		return 0.7
	case "pro":
		return 1.0
	case "glm-5.3":
		return 1.2
	case "qwen4-max":
		return 1.6
	case "qwen3.8-max-preview":
		return 1.8
	case "kimi-k3.1-pro":
		return 2.4
	}
	return 0
}

// knownModel 判断 key 是否在静态表内。
func knownModel(key string) bool {
	for _, m := range staticModels {
		if m.ID == key {
			return true
		}
	}
	return false
}
