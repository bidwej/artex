package server

import (
	"time"

	"github.com/Autumn-27/artex/sidequestion"
)

type apiErrorResponse struct {
	Error string `json:"error"`
}

type deleteCountResponse struct {
	Deleted int64 `json:"deleted"`
}

type deletedResponse struct {
	Deleted bool `json:"deleted"`
}

type statusResponse struct {
	Status string `json:"status"`
}

type okResponse struct {
	OK bool `json:"ok"`
}

type readyResponse struct {
	Ready bool `json:"ready"`
}

type chatStatusResponse struct {
	Running bool `json:"running"`
}

type clearedResponse struct {
	Cleared bool `json:"cleared"`
}

type cancelledResponse struct {
	Cancelled bool `json:"cancelled"`
}

type companyCreateResponse struct {
	ID           int64    `json:"id"`
	Created      bool     `json:"created"`
	ScopeAdded   int      `json:"scope_added"`
	ScopeSkipped int      `json:"scope_skipped"`
	ScopeInvalid int      `json:"scope_invalid"`
	ScopeErrors  []string `json:"scope_errors,omitempty"`
}

type companyScopeMutationResponse struct {
	Added    int      `json:"added"`
	Skipped  int      `json:"skipped"`
	Invalid  int      `json:"invalid"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type activeTaskStatsResponse struct {
	ID           string `json:"id"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	Running      bool   `json:"running"`
	Paused       bool   `json:"paused"`
	EngineMode   string `json:"engine_mode"`
	InFlight     int    `json:"in_flight"`
	LLMInFlight  int64  `json:"llm_in_flight"`
	LastActivity int64  `json:"last_activity"`
	Stalled      bool   `json:"stalled"`
	GoalsTotal   int    `json:"goals_total"`
	GoalsMet     int    `json:"goals_met"`
}

type statsResponse struct {
	EngineMode     string                   `json:"engine_mode"`
	LLMConfigured  bool                     `json:"llm_configured"`
	Traffic        *int                     `json:"traffic,omitempty"`
	TrafficEnabled *bool                    `json:"traffic_enabled,omitempty"`
	Assets         *int                     `json:"assets,omitempty"`
	AssetCounts    map[string]int           `json:"asset_counts,omitempty"`
	Exploration    map[string]int           `json:"exploration,omitempty"`
	ActiveTask     *activeTaskStatsResponse `json:"active_task,omitempty"`
}

type healthResponse struct {
	OK            bool             `json:"ok"`
	Service       string           `json:"service"`
	Version       string           `json:"version"`
	Build         buildInfo        `json:"build"`
	Isolation     *IsolationStatus `json:"isolation,omitempty"`
	LatestVersion string           `json:"latest_version,omitempty"`
}

type taskLLMProfileUpdateResponse struct {
	ID                 string       `json:"id"`
	LLMProfileIDs      []int64      `json:"llm_profile_ids"`
	LLMRotate          bool         `json:"llm_rotate"`
	ActiveLLMProfileID *int64       `json:"active_llm_profile_id"`
	LLMFailoverState   string       `json:"llm_failover_state"`
	ReopenedIntents    int64        `json:"reopened_intents"`
	SwitchEvent        *ActivityDTO `json:"switch_event,omitempty"`
}

type taskLineageResponse struct {
	Nodes []TaskNodeDTO `json:"nodes"`
	Edges []EdgeDTO     `json:"edges"`
}

type trafficExchangeResponse struct {
	Request     string `json:"req"`
	Response    string `json:"resp"`
	StreamCount int    `json:"stream_count"`
	StreamKind  string `json:"stream_kind"`
	ID          string `json:"id,omitempty"`
	Timestamp   int64  `json:"ts,omitempty"`
}

type agentUpdateResponse struct {
	OK         bool `json:"ok"`
	MaxTurns   *int `json:"max_turns,omitempty"`
	RunSeconds *int `json:"run_seconds,omitempty"`
}

type scopeSentryStatusResponse struct {
	Exists     bool     `json:"exists"`
	Configured bool     `json:"configured"`
	Enabled    bool     `json:"enabled"`
	Reachable  bool     `json:"reachable"`
	Tools      []string `json:"tools"`
	URL        string   `json:"url,omitempty"`
}

type interceptDecisionResponse struct {
	OK                bool   `json:"ok"`
	SandboxEgressNote string `json:"sandbox_egress_note,omitempty"`
}

type interceptBatchDecisionResponse struct {
	Decided           int                 `json:"decided"`
	Failed            int                 `json:"failed"`
	Results           []batchDecideResult `json:"results"`
	SandboxEgressNote string              `json:"sandbox_egress_note,omitempty"`
}

type settingsResponse struct {
	TrafficCapture           bool    `json:"traffic_capture"`
	AgentTrafficBinding      bool    `json:"agent_traffic_binding"`
	TriageProfileID          int64   `json:"triage_profile_id"`
	TriageMinConfidence      float64 `json:"triage_min_confidence"`
	LLMRecord                bool    `json:"llm_record"`
	WebSearchEnabled         bool    `json:"web_search_enabled"`
	WebSearchBackend         string  `json:"web_search_backend"`
	BraveKeySet              bool    `json:"brave_key_set"`
	TavilyKeySet             bool    `json:"tavily_key_set"`
	KeenableKeySet           bool    `json:"keenable_key_set"`
	WebSearchProxy           string  `json:"web_search_proxy"`
	WebSearchProxySet        bool    `json:"web_search_proxy_set"`
	GlobalProxy              string  `json:"global_proxy"`
	GlobalProxySet           bool    `json:"global_proxy_set"`
	PythonInterpreter        string  `json:"python_interpreter"`
	Workers                  int     `json:"workers"`
	TaskConcurrencyEnabled   bool    `json:"task_concurrency_enabled"`
	TaskConcurrencyLimit     int     `json:"task_concurrency_limit"`
	LLMPoolEnabled           bool    `json:"llm_pool_enabled"`
	LLMPoolBindFallback      bool    `json:"llm_pool_bind_fallback"`
	ConstraintsInjectPlanner bool    `json:"constraints_inject_planner"`
	ConstraintsInjectWorker  bool    `json:"constraints_inject_worker"`
	NoaCompaction            bool    `json:"noa_compaction"`
	NotifyEnabled            bool    `json:"notify_enabled"`
	NotifyPublicBaseURL      string  `json:"notify_public_base_url"`
	NotifyDigestIntervalMin  int     `json:"notify_digest_interval_min"`
	NotifySummaryMaxRunes    int     `json:"notify_summary_max_runes"`
	NotifyAssetsMaxShown     int     `json:"notify_assets_max_shown"`
	NoiseProfile             string  `json:"noise_profile"`
}

type llmPoolStatusResponse struct {
	Enabled      bool                  `json:"enabled"`
	BindFallback bool                  `json:"bind_fallback"`
	Chain        []LLMPoolMemberStatus `json:"chain"`
}

type llmProfileSummaryDTO struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	IsDefault bool   `json:"is_default"`
}

type chatBridgeConfigResponse struct {
	BotToken string `json:"bot_token,omitempty"`
	BaseURL  string `json:"base_url,omitempty"`
}

type chatBridgeConfigRequest struct {
	BotToken *string `json:"bot_token"`
	BaseURL  *string `json:"base_url"`
}

func (config chatBridgeConfigRequest) values() map[string]any {
	values := make(map[string]any, 2)
	if config.BotToken != nil {
		values["bot_token"] = *config.BotToken
	}
	if config.BaseURL != nil {
		values["base_url"] = *config.BaseURL
	}
	return values
}

func chatBridgeConfigFromMap(config map[string]any) chatBridgeConfigResponse {
	var result chatBridgeConfigResponse
	result.BotToken, _ = config["bot_token"].(string)
	result.BaseURL, _ = config["base_url"].(string)
	return result
}

type sideQuestionSnapshotDTO struct {
	CapturedAt time.Time          `json:"captured_at"`
	Model      sidequestion.Model `json:"model"`
	Available  bool               `json:"available"`
	Reason     string             `json:"reason"`
}

type notifyKindDTO struct {
	Kind              string   `json:"kind"`
	DefaultRatePerMin int      `json:"default_rate_per_min"`
	SecretKeys        []string `json:"secret_keys"`
}

type scopeSentryProjectDTO struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Logo       *string `json:"logo,omitempty"`
	AssetCount *int    `json:"AssetCount,omitempty"`
	Tag        *string `json:"tag,omitempty"`
}

type scopeSentryTaskDTO struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Status   *int     `json:"status,omitempty"`
	Progress *float64 `json:"progress,omitempty"`
	Created  *string  `json:"creatTime,omitempty"`
	Ended    *string  `json:"endTime,omitempty"`
}
