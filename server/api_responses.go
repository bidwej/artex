package server

import (
	"net/http"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

type responseactivityDetail struct {
	Detail string `json:"detail"`
}

type responseactivityHistory struct {
	Items          []ActivityDTO `json:"items"`
	SnapshotCursor int64         `json:"snapshot_cursor"`
	EarliestCursor int64         `json:"earliest_cursor"`
	HasMore        bool          `json:"has_more"`
}

type responseactivity1 struct {
	Items  []ActivityDTO `json:"items"`
	Cursor int           `json:"cursor"`
}

type responseactivity2 struct {
	Items  []ActivityDTO `json:"items"`
	Cursor int64         `json:"cursor"`
}

type responsetaskInterceptListRules struct {
	Rules []db.AssetInterceptRule `json:"rules"`
}

type responserewriteToggleRule struct {
	Ok      bool `json:"ok"`
	Enabled bool `json:"enabled"`
}

type responselogin struct {
	Token string `json:"token"`
}

type responseauthStatus struct {
	Initialized bool `json:"initialized"`
}

type responsebulkPatchFindingReportState struct {
	Updated int                                `json:"updated"`
	Missing int                                `json:"missing"`
	Results []db.FindingReportStateBatchResult `json:"results"`
}

type responsebulkPatchFindingStatus struct {
	Updated int                           `json:"updated"`
	Missing int                           `json:"missing"`
	Results []db.FindingStatusBatchResult `json:"results"`
}

type responsechatBridgeTest struct {
	Ok        bool                `json:"ok"`
	Bot       chatbridge.Identity `json:"bot"`
	LatencyMs int64               `json:"latency_ms"`
}

type responsechat1 struct {
	Status string `json:"status"`
	Mode   string `json:"mode"`
}

type responsechat2 struct {
	Reply string `json:"reply"`
	Mode  string `json:"mode"`
}

type responsechatUpload struct {
	Attachments []chatAttachment `json:"attachments"`
}

type responsecontrolTasksBatch struct {
	Items []batchControlItem `json:"items"`
}

type responsedeepenFinding struct {
	TaskId   string `json:"task_id"`
	IntentId string `json:"intent_id"`
	State    string `json:"state"`
	Queued   bool   `json:"queued"`
}

type responsedeleteAllTraffic struct {
	Deleted   int64 `json:"deleted"`
	Reclaimed int64 `json:"reclaimed"`
}

type responsedeleteCompany struct {
	Deleted       int   `json:"deleted"`
	AssetsDeleted int64 `json:"assets_deleted"`
}

type responsedeleteFinding struct {
	Deleted bool  `json:"deleted"`
	Id      int64 `json:"id"`
}

type responsedetachTaskAsset struct {
	Detached int64 `json:"detached"`
}

type responsefindingLineage struct {
	Nodes []TaskNodeDTO `json:"nodes"`
	Edges []EdgeDTO     `json:"edges"`
}

type responseexplorationNodes1 struct {
	Items []TaskNodeDTO          `json:"items"`
	Total int                    `json:"total"`
	Page  int                    `json:"page"`
	Size  int                    `json:"size"`
	Edges []EdgeDTO              `json:"edges"`
	Refs  map[string]TaskNodeDTO `json:"refs"`
}

type responseexplorationNodes2 struct {
	Items  []TaskNodeDTO                `json:"items"`
	Total  int                          `json:"total"`
	Page   int                          `json:"page"`
	Size   int                          `json:"size"`
	Edges  []EdgeDTO                    `json:"edges"`
	Refs   map[string]TaskNodeDTO       `json:"refs"`
	Assets map[string][]FindingAssetDTO `json:"assets"`
}

type responseextendTaskHandler struct {
	Id               string `json:"id"`
	AddedSeconds     int    `json:"added_seconds"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	DeadlineAt       int64  `json:"deadline_at"`
	RemainingSeconds int64  `json:"remaining_seconds"`
}

type responseextractTaskLessons struct {
	Extracted int `json:"extracted"`
}

type responsefindingGroups struct {
	Items        []db.FindingGroup `json:"items"`
	Total        int               `json:"total"`
	FindingTotal int               `json:"finding_total"`
	Page         int               `json:"page"`
	PageSize     int               `json:"page_size"`
}

type responsefindings struct {
	Items    []FindingDTO `json:"items"`
	Total    int          `json:"total"`
	Page     int          `json:"page"`
	PageSize int          `json:"page_size"`
}

type responsefsCreateDir struct {
	Dir string `json:"dir"`
}

type responsefsCreateSkill struct {
	Name string `json:"name"`
}

type responsefsDeletePath struct {
	Deleted string `json:"deleted"`
}

type responsefsListFiles struct {
	Files []string `json:"files"`
}

type responsefsListSkills struct {
	Skills []skillFileNode `json:"skills"`
}

type responsefsMissingSkills struct {
	Missing []db.SkillStat `json:"missing"`
}

type responsefsReadFile struct {
	Content string `json:"content"`
	File    string `json:"file"`
}

type responsefsSkillUsage struct {
	Calls []db.SkillCall `json:"calls"`
}

type responsefsUploadSkill struct {
	Name  string `json:"name"`
	Files int    `json:"files"`
}

type responsegc struct {
	Removed int `json:"removed"`
}

type responsegetAudit struct {
	Entries      []guard.AuditEntry `json:"entries"`
	Attributions map[string]int     `json:"attributions"`
}

type responsegetFindingTrafficDetail struct {
	Binding  db.FindingTrafficBinding `json:"binding"`
	Request  evidencePreview          `json:"request"`
	Response evidencePreview          `json:"response"`
}

type responsegetCompany struct {
	Company *db.Company    `json:"company"`
	Scope   []db.ScopeRule `json:"scope"`
}

type responsegetLLM struct {
	Configured      bool    `json:"configured"`
	Provider        string  `json:"provider"`
	Model           string  `json:"model"`
	BaseUrl         string  `json:"base_url"`
	Proxy           string  `json:"proxy"`
	ProxySet        bool    `json:"proxy_set"`
	KeySet          bool    `json:"key_set"`
	RatePerSecond   float64 `json:"rate_per_second"`
	RatePerMinute   float64 `json:"rate_per_minute"`
	ContextWindowK  int     `json:"context_window_k"`
	ThinkingType    string  `json:"thinking_type"`
	ReasoningEffort string  `json:"reasoning_effort"`
}

type responsegetLogsHistory1 struct {
	Items   []LogLine `json:"items"`
	HasMore bool      `json:"has_more"`
}

type responsegetLogs struct {
	Items  []LogLine `json:"items"`
	Cursor int64     `json:"cursor"`
}

type responsegetTrafficHosts1 struct {
	Hosts []traffic.HostCount `json:"hosts"`
}

type responsegetTraffic1 struct {
	Enabled   bool                 `json:"enabled"`
	Exchanges []TrafficExchangeDTO `json:"exchanges"`
	Rewrite   traffic.RewriteStats `json:"rewrite"`
}

type responsegetTraffic2 struct {
	Enabled   bool                 `json:"enabled"`
	Proxy     string               `json:"proxy"`
	Count     int                  `json:"count"`
	Total     int                  `json:"total"`
	Page      int                  `json:"page"`
	Size      int                  `json:"size"`
	Exchanges []TrafficExchangeDTO `json:"exchanges"`
	Rewrite   traffic.RewriteStats `json:"rewrite"`
}

type responsehandleSideQuestions struct {
	Items      []sidequestion.Exchange  `json:"items"`
	Current    *sidequestion.Exchange   `json:"current"`
	NextCursor int64                    `json:"next_cursor"`
	Snapshot   *sideQuestionSnapshotDTO `json:"snapshot"`
}

type responseingestTraffic struct {
	Ingested int `json:"ingested"`
	Failed   int `json:"failed"`
}

type responseintents struct {
	Items   []TaskNodeDTO `json:"items"`
	HasMore bool          `json:"has_more"`
}

type responseinterceptAlwaysAllow1 struct {
	Rule    db.InterceptRule `json:"rule"`
	Created bool             `json:"created"`
}

type responseinterceptExecution struct {
	ConversationId *int64        `json:"conversation_id"`
	TaskId         *string       `json:"task_id"`
	Session        string        `json:"session"`
	Seq            int64         `json:"seq"`
	Items          []ActivityDTO `json:"items"`
}

type responseinterceptGetToolConfig struct {
	EnabledTools []string `json:"enabled_tools"`
}

type responseinterceptHistory1 struct {
	Items []db.InterceptApprovalRow `json:"items"`
	Total int                       `json:"total"`
}

type responseinterceptHistory2 struct {
	Items    []db.InterceptApprovalRow `json:"items"`
	Total    int                       `json:"total"`
	Page     int                       `json:"page"`
	PageSize int                       `json:"page_size"`
}

type responseinterceptListPending struct {
	Pending []interceptPendingDTO `json:"pending"`
}

type responseinterceptListRules struct {
	Rules []db.InterceptRule `json:"rules"`
}

type responselistActiveFindingRetests struct {
	Retests []db.ActiveFindingRetest `json:"retests"`
}

type responselistAssets struct {
	Count  int         `json:"count"`
	Total  int         `json:"total"`
	Assets []*db.Asset `json:"assets"`
}

type responselistConstraints struct {
	Constraints []ConstraintDTO `json:"constraints"`
}

type responselistFindingRetests struct {
	Retests []*db.FindingRetest `json:"retests"`
}

type responselistGoals struct {
	Goals []GoalDTO `json:"goals"`
}

type responselistTargetPins struct {
	Pins []*db.TargetPin `json:"pins"`
}

type responselistTasks struct {
	Tasks  []TaskDTO `json:"tasks"`
	Active string    `json:"active"`
}

type responsemainSessions struct {
	Sessions []db.MainSession `json:"sessions"`
	Current  int              `json:"current"`
}

type responsenewMainSession struct {
	Seq       int    `json:"seq"`
	CreatedAt string `json:"created_at"`
	Current   int    `json:"current"`
}

type responsenoiseStatus struct {
	Profile string             `json:"profile"`
	Hosts   []egress.HostNoise `json:"hosts"`
}

type responsepgSaveMCP struct {
	Id int64 `json:"id"`
}

type responsenotifyListChannels struct {
	Channels []notifyChannelDTO `json:"channels"`
}

type responsenotifyListDeliveries struct {
	Deliveries []notifyDeliveryDTO `json:"deliveries"`
	Total      int                 `json:"total"`
	Page       int                 `json:"page"`
	PageSize   int                 `json:"page_size"`
}

type responsenotifyMeta struct {
	Kinds             []notifyKindDTO          `json:"kinds"`
	Enabled           bool                     `json:"enabled"`
	PublicBaseUrl     string                   `json:"public_base_url"`
	DigestIntervalMin string                   `json:"digest_interval_min"`
	Defaults          responsenotifyMetaField5 `json:"defaults"`
	Stats             *db.NotificationStats    `json:"stats"`
}

type responsenotifyMetaField5 struct {
	DigestIntervalMin int `json:"digest_interval_min"`
}

type responsenotifyTestChannel struct {
	Ok        bool  `json:"ok"`
	LatencyMs int64 `json:"latency_ms"`
}

type responsepgConversationMessages1 struct {
	Items   []ActivityDTO `json:"items"`
	Cursor  int64         `json:"cursor"`
	Running bool          `json:"running"`
	HasMore bool          `json:"hasMore"`
}

type responsepgCreateCustomTool struct {
	Key string `json:"key"`
}

type responsepgDeleteConversationsBatch struct {
	Items []conversationDeleteItem `json:"items"`
}

type responsepgDetectPython struct {
	PythonInterpreter string `json:"python_interpreter"`
}

type responsepgGetAgent struct {
	Agent                            AgentDTO                     `json:"agent"`
	Prompt                           string                       `json:"prompt"`
	Variables                        []db.PromptVar               `json:"variables"`
	Versions                         []db.PromptVersion           `json:"versions"`
	Visibility                       responsepgGetAgentVisibility `json:"visibility"`
	LlmProfiles                      []llmProfileSummaryDTO       `json:"llm_profiles"`
	WrapupPrompt                     string                       `json:"wrapup_prompt"`
	WrapupDefault                    string                       `json:"wrapup_default"`
	WrapupMaxTurns                   int                          `json:"wrapup_max_turns"`
	WrapupMaxTurnsDefault            int                          `json:"wrapup_max_turns_default"`
	TaskTimeoutWrapupSupported       bool                         `json:"task_timeout_wrapup_supported"`
	TaskTimeoutWrapupPrompt          string                       `json:"task_timeout_wrapup_prompt"`
	TaskTimeoutWrapupDefault         string                       `json:"task_timeout_wrapup_default"`
	TaskTimeoutWrapupMaxTurns        int                          `json:"task_timeout_wrapup_max_turns"`
	TaskTimeoutWrapupMaxTurnsDefault int                          `json:"task_timeout_wrapup_max_turns_default"`
}

type responsepgGetAgentVisibility struct {
	Mcp   []int64  `json:"mcp"`
	Skill []string `json:"skill"`
}

type responsepgLLMContextSummary1 struct {
	Enabled       bool                     `json:"enabled"`
	ByWorkerModel []db.LLMContextGroupStat `json:"by_worker_model"`
	TopTasks      []db.LLMContextTaskStat  `json:"top_tasks"`
}

type responsepgLLMTasks struct {
	Tasks []db.LLMTask `json:"tasks"`
}

type responsepgListAgents struct {
	Agents []AgentDTO `json:"agents"`
}

type responsepgListCommands struct {
	Commands []db.CommandRecord `json:"commands"`
	Total    int                `json:"total"`
}

type responsepgListConversations struct {
	Conversations []conversationListItem `json:"conversations"`
}

type responsepgListLLMRecords struct {
	Records []db.LLMRecord `json:"records"`
	Total   int            `json:"total"`
}

type responsepgListMCP struct {
	Servers []*db.MCPServer `json:"servers"`
}

type responsetestLLM1 struct {
	Ok    bool   `json:"ok"`
	Error string `json:"error"`
}

type responsepgListModels7 struct {
	Ok     bool     `json:"ok"`
	Models []string `json:"models"`
}

type responsepgListProfiles struct {
	Profiles []LLMProfileDTO `json:"profiles"`
}

type responsepgListPromptVersions struct {
	Versions []db.PromptVersion `json:"versions"`
}

type responsepgListTaskCategories struct {
	Categories []*db.TaskCategory `json:"categories"`
}

type responsepgListTaskTemplates struct {
	Templates []*db.TaskTemplate `json:"templates"`
}

type responsepgListTools struct {
	Tools []*db.Tool `json:"tools"`
}

type responsepgListTriggers struct {
	Triggers []*db.AgentTrigger `json:"triggers"`
}

type responsepgMCPTools struct {
	Tools []db.MCPTool `json:"tools"`
}

type responsepgPreviewPrompt1 struct {
	Rendered string `json:"rendered"`
	Error    string `json:"error"`
}

type responsepgPreviewPrompt2 struct {
	Rendered string `json:"rendered"`
}

type responsepgPromptVars struct {
	Variables []db.PromptVar `json:"variables"`
}

type responsepgSavePrompt struct {
	Version int `json:"version"`
}

type responsepgResetTaskTimeoutWrapup struct {
	Ok                               bool   `json:"ok"`
	TaskTimeoutWrapupDefault         string `json:"task_timeout_wrapup_default"`
	TaskTimeoutWrapupMaxTurnsDefault int    `json:"task_timeout_wrapup_max_turns_default"`
}

type responsepgResetWrapup struct {
	Ok                    bool   `json:"ok"`
	WrapupDefault         string `json:"wrapup_default"`
	WrapupMaxTurnsDefault int    `json:"wrapup_max_turns_default"`
}

type responsepgSkillVisibility struct {
	Agents []string `json:"agents"`
}

type responsepgTestCustomTool1 struct {
	Output  string `json:"output"`
	IsError bool   `json:"is_error"`
}

type responsepgTokenByModel1 struct {
	Models []db.ModelTokenStat `json:"models"`
}

type responsepgToolStats1 struct {
	Stats []db.ToolStat `json:"stats"`
}

type responsepgUsageStats1 struct {
	ByProfile []db.ProfileUsage    `json:"by_profile"`
	Daily     []db.ProfileDayUsage `json:"daily"`
}

type responsequeueTaskArchivesBatch struct {
	Items []archiveBatchItem `json:"items"`
}

type responsereplayTraffic struct {
	Status     int                    `json:"status"`
	Headers    []traffic.ReplayHeader `json:"headers"`
	Raw        string                 `json:"raw"`
	DurationMs int64                  `json:"duration_ms"`
	Truncated  bool                   `json:"truncated"`
	Recorded   bool                   `json:"recorded"`
}

type responsererunIntent struct {
	Id       string `json:"id"`
	Reopened int64  `json:"reopened"`
	Queued   bool   `json:"queued"`
}

type responseretargetTaskHandler struct {
	TaskId       string             `json:"task_id"`
	OldHost      string             `json:"old_host"`
	NewHost      string             `json:"new_host"`
	UpdatedGoal  string             `json:"updated_goal"`
	StaleIntents int                `json:"stale_intents"`
	Retargeted   *db.RetargetResult `json:"retargeted"`
}

type responserewriteListRules struct {
	Rules []rewriteRuleDTO `json:"rules"`
}

type responsesendWorkerMessage struct {
	Id        int64  `json:"id"`
	State     string `json:"state"`
	Accepted  bool   `json:"accepted"`
	RequestId string `json:"request_id"`
}

type responsesetActive struct {
	Active string `json:"active"`
}

type responseskillGaps struct {
	Gaps  []db.SkillGap `json:"gaps"`
	Count int           `json:"count"`
}

type responsestartFindingRetest struct {
	Retest  *db.FindingRetest `json:"retest"`
	Created bool              `json:"created"`
}

type responsesyncSSDatasource struct {
	Id      int64 `json:"id"`
	Enabled bool  `json:"enabled"`
}

type responsesyncSSProjects struct {
	Projects []scopeSentryProjectDTO `json:"projects"`
	Tag      map[string]int          `json:"tag"`
}

type responsesyncSSRun struct {
	Synced    map[string]int `json:"synced"`
	Companies []string       `json:"companies"`
	Warnings  []string       `json:"warnings"`
	Errors    []string       `json:"errors"`
}

type responsesyncSSTasks struct {
	Tasks []scopeSentryTaskDTO `json:"tasks"`
}

type responsetamperDryRunHook struct {
	Changed  bool                           `json:"changed"`
	Request  responsetamperDryRunHookField2 `json:"request"`
	Response responsetamperDryRunHookField3 `json:"response"`
	Lines    []rewrite.TraceLine            `json:"lines"`
}

type responsetamperDryRunHookField2 struct {
	Method  string      `json:"method"`
	Url     string      `json:"url"`
	Headers http.Header `json:"headers"`
	Body    string      `json:"body"`
}

type responsetamperDryRunHookField3 struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"headers"`
	Body    string      `json:"body"`
}

type responsetamperListHookVersions struct {
	Versions []tamperHookVersionDTO `json:"versions"`
}

type responsetamperListHooks struct {
	Hooks        []tamperHookDTO `json:"hooks"`
	EnabledByEnv bool            `json:"enabled_by_env"`
}

type responsetargetGateExemptionHistory struct {
	Changes []db.TargetExemptionChange `json:"changes"`
}

type responsetargetGateGetExemptions struct {
	Exemptions []db.TargetExemption `json:"exemptions"`
	Digest     string               `json:"digest"`
	Derived    []db.TargetExemption `json:"derived"`
}

type responsetargetGateSetExemptions struct {
	Exemptions []db.TargetExemption `json:"exemptions"`
	Digest     string               `json:"digest"`
}

type responsetaskAssetRefs struct {
	Intents  []CoverageAssetRefDTO `json:"intents"`
	Facts    []CoverageAssetRefDTO `json:"facts"`
	Findings []CoverageAssetRefDTO `json:"findings"`
}

type responsetaskIntentAssets struct {
	Assets []db.IntentAsset `json:"assets"`
}

type responsetaskLessons struct {
	Mode    string      `json:"mode"`
	Lessons []db.Lesson `json:"lessons"`
	Block   string      `json:"block"`
	Count   int         `json:"count"`
}

type responsetaskScopeList struct {
	Scope []db.TaskScope `json:"scope"`
}

type responsetestLLM5 struct {
	Ok        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Model     string `json:"model"`
	Reply     string `json:"reply"`
}

type responsetestWebSearch1 struct {
	Ok      bool   `json:"ok"`
	Error   string `json:"error"`
	Backend string `json:"backend"`
}

type responsetestWebSearch3 struct {
	Ok      bool   `json:"ok"`
	Count   int    `json:"count"`
	Backend string `json:"backend"`
}

type responsetokenStats1 struct {
	Workers  []db.TokenUsage        `json:"workers"`
	Sessions []db.SessionTokenUsage `json:"sessions"`
	Total    TokenTotalDTO          `json:"total"`
}

type responseupdateTasksCategoryBatch struct {
	Items    []batchCategoryItem `json:"items"`
	Category *db.TaskCategory    `json:"category"`
}

type responsewsList struct {
	Path    string    `json:"path"`
	Entries []wsEntry `json:"entries"`
}

type responsewsMkdir struct {
	Ok   bool   `json:"ok"`
	Path string `json:"path"`
}

type responsewsRead1 struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	TooLarge bool   `json:"too_large"`
	Binary   bool   `json:"binary"`
}

type responsewsRead3 struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Binary bool   `json:"binary"`
}

type responsewsRead4 struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Binary  bool   `json:"binary"`
	Content string `json:"content"`
}

type responsewsUpload struct {
	Uploaded int `json:"uploaded"`
}
