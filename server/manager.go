package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type Task struct {
	ID                   string                 `json:"id"`
	ExpID                int64                  `json:"exploration_id"`
	Remark               string                 `json:"remark"`
	Name                 string                 `json:"name"`
	CategoryID           *int64                 `json:"category_id,omitempty"`
	CategoryName         string                 `json:"category_name,omitempty"`
	PinnedAt             int64                  `json:"pinned_at,omitempty"`
	Description          string                 `json:"description"`
	Goal                 string                 `json:"goal"`
	CreatedAt            int64                  `json:"created_at"`
	CompletedAt          int64                  `json:"completed_at,omitempty"`
	Paused               bool                   `json:"paused"`
	PauseReason          string                 `json:"pause_reason,omitempty"`
	ReconnectAttempt     int                    `json:"-"`
	ReconnectMax         int                    `json:"-"`
	ReconnectNextAt      int64                  `json:"-"`
	ReconnectExhausted   bool                   `json:"-"`
	ReconnectLastError   string                 `json:"-"`
	ReconnectGeneration  uint64                 `json:"-"`
	Queued               bool                   `json:"queued"`
	QueuedAt             int64                  `json:"queued_at,omitempty"`
	QueueMode            string                 `json:"queue_mode,omitempty"`
	ParentRef            string                 `json:"parent_ref,omitempty"`
	LLMProfileID         *int64                 `json:"llm_profile_id,omitempty"`
	LLMProfileIDs        []int64                `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID   *int64                 `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision     int64                  `json:"-"`
	LLMFailoverState     string                 `json:"llm_failover_state,omitempty"`
	LLMFailoverReason    string                 `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs        []int64                `json:"source_task_ids,omitempty"`
	CompanyIDs           []int64                `json:"company_ids,omitempty"`
	Status               string                 `json:"status"`
	NoResultSeconds      int                    `json:"no_result_seconds"`
	NoResultMinFindings  int                    `json:"no_result_min_findings"`
	NoResultMinSeverity  string                 `json:"no_result_min_severity"`
	NoResultBaseSeconds  int64                  `json:"no_result_base_seconds"`
	NoResultCheckedAt    int64                  `json:"no_result_checked_at,omitempty"`
	StopReason           string                 `json:"stop_reason"`
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"`
	CoverageEnabled      bool                   `json:"coverage_enabled"`
	ShareGlobalAssets    bool                   `json:"share_global_assets"`
	WorkerCount          int                    `json:"worker_count"`
	FirstRunAt           int64                  `json:"first_run_at,omitempty"`
	DeadlineAt           int64                  `json:"deadline_at,omitempty"`
	ActiveRunSeconds     int64                  `json:"active_run_seconds"`
	RunSegmentStartedAt  int64                  `json:"run_segment_started_at,omitempty"`
	Store                *pgdb.ExplorationStore `json:"-"`
	Guard                *guard.Guard           `json:"-"`
	notify               chan struct{}
	lifecycleMu          sync.RWMutex
	llmMu                sync.RWMutex

	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

type taskLifecycleState struct {
	ShareGlobalAssets   bool
	WorkerCount         int
	Name                string
	Remark              string
	PinnedAt            int64
	Status              string
	Paused              bool
	PauseReason         string
	ReconnectAttempt    int
	ReconnectMax        int
	ReconnectNextAt     int64
	ReconnectExhausted  bool
	ReconnectLastError  string
	ReconnectGeneration uint64
	Queued              bool
	QueuedAt            int64
	QueueMode           string
	CompletedAt         int64
	FirstRunAt          int64
	DeadlineAt          int64
	NoResultBaseSeconds int64
	NoResultCheckedAt   int64
	StopReason          string
	ActiveRunSeconds    int64
	RunSegmentStartedAt int64
	SourceTaskIDs       []int64
	CompanyIDs          []int64
	CategoryID          *int64
	CategoryName        string
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		ShareGlobalAssets: t.ShareGlobalAssets,
		WorkerCount:       t.WorkerCount,
		Name:              t.Name,
		Remark:            t.Remark,
		PinnedAt:          t.PinnedAt,
		Status:            t.Status,
		Paused:            t.Paused,
		PauseReason:       t.PauseReason,
		ReconnectAttempt:  t.ReconnectAttempt, ReconnectMax: t.ReconnectMax, ReconnectNextAt: t.ReconnectNextAt, ReconnectExhausted: t.ReconnectExhausted, ReconnectLastError: t.ReconnectLastError, ReconnectGeneration: t.ReconnectGeneration,
		Queued:              t.Queued,
		QueuedAt:            t.QueuedAt,
		QueueMode:           t.QueueMode,
		CompletedAt:         t.CompletedAt,
		FirstRunAt:          t.FirstRunAt,
		DeadlineAt:          t.DeadlineAt,
		NoResultBaseSeconds: t.NoResultBaseSeconds, NoResultCheckedAt: t.NoResultCheckedAt, StopReason: t.StopReason,
		ActiveRunSeconds:    t.ActiveRunSeconds,
		RunSegmentStartedAt: t.RunSegmentStartedAt,
		SourceTaskIDs:       append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:          append([]int64(nil), t.CompanyIDs...),
		CategoryID:          cloneInt64Ptr(t.CategoryID),
		CategoryName:        t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.ShareGlobalAssets = state.ShareGlobalAssets
	t.WorkerCount = state.WorkerCount
	t.Name = state.Name
	t.Remark = state.Remark
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.PauseReason = state.PauseReason
	t.ReconnectAttempt = state.ReconnectAttempt
	t.ReconnectMax = state.ReconnectMax
	t.ReconnectNextAt = state.ReconnectNextAt
	t.ReconnectExhausted = state.ReconnectExhausted
	t.ReconnectLastError = state.ReconnectLastError
	t.ReconnectGeneration = state.ReconnectGeneration
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.NoResultBaseSeconds = state.NoResultBaseSeconds
	t.NoResultCheckedAt = state.NoResultCheckedAt
	t.StopReason = state.StopReason
	t.ActiveRunSeconds = state.ActiveRunSeconds
	t.RunSegmentStartedAt = state.RunSegmentStartedAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic
	enrich      *enrich.Engine
	interceptor *intercept.Interceptor

	companyMu           sync.Mutex
	taskStateMu         sync.Mutex
	controlMu           *sync.Mutex
	mu                  sync.RWMutex
	tasks               map[string]*Task
	workerConfigChanged func()
	active              string
	trafficOn           bool
	llmRecOn            bool
	webSearchOn         bool
	webSearchBackend    string
	braveKey            string
	tavilyKey           string
	webSearchProxy      string
	globalProxy         string
	proxyPool           *proxyPoolState
	forwardProxy        *dynamicForwardProxy
	proxyPoolConfigured atomic.Bool
}

func (m *Manager) SetTaskControlMutex(mu *sync.Mutex) { m.controlMu = mu }

func (m *Manager) SetWorkerConfigChangedCallback(callback func()) {
	m.mu.Lock()
	m.workerConfigChanged = callback
	m.mu.Unlock()
}

func (m *Manager) notifyWorkerConfigChanged() {
	m.mu.RLock()
	callback := m.workerConfigChanged
	m.mu.RUnlock()
	if callback != nil {
		callback()
	}
}

const (
	settingTrafficCapture      = "traffic_capture"
	settingBrowserScreenshot   = "browser_screenshot_enabled"
	settingScreenshotTimestamp = "browser_screenshot_timestamp_enabled"
	settingOpsecEnabled        = "opsec_enabled"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingDeepSeekSearchKey   = "deepseek_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	settingGlobalProxy         = "global_proxy"
	settingShowEgressIP        = "show_egress_ip"
	settingWorkers             = "workers"
	settingWorkerPools         = "worker_pools"
	settingLLMRecord           = "llm_record"
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	settingConcurrencyOn       = "task_concurrency_enabled"
	settingConcurrencyLimit    = "task_concurrency_limit"
	settingNoaCompaction       = "noa_compaction"
	defaultWebSearchBackend    = "ddgs"
	deepSeekWebSearchBackend   = "deepseek"
	defaultWorkers             = 3
	defaultConcurrencyLimit    = 5
	defaultBrowserScreenshot   = true
	defaultScreenshotTimestamp = true
	defaultAgentTrafficBinding = true
)

type WorkerPool struct {
	ProfileID int64 `json:"profile_id,string"`
	Workers   int   `json:"workers"`
}

func (p *WorkerPool) UnmarshalJSON(data []byte) error {
	var raw struct {
		ProfileID json.RawMessage `json:"profile_id"`
		Workers   int             `json:"workers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var id int64
	if err := json.Unmarshal(raw.ProfileID, &id); err != nil {
		var text string
		if err := json.Unmarshal(raw.ProfileID, &text); err != nil {
			return fmt.Errorf("profile_id must be an integer or numeric string")
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return fmt.Errorf("profile_id must be an integer or numeric string")
		}
		id = parsed
	}
	p.ProfileID, p.Workers = id, raw.Workers
	return nil
}

type WorkerSlot struct {
	Name      string
	ProfileID int64
}

func ValidateWorkerPools(pools []WorkerPool) error {
	if len(pools) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(pools))
	total := 0
	for _, pool := range pools {
		if pool.ProfileID <= 0 {
			return fmt.Errorf("profile_id in worker_pools must be greater than 0")
		}
		if pool.Workers <= 0 {
			return fmt.Errorf("workers in worker_pools must be greater than 0")
		}
		if seen[pool.ProfileID] {
			return fmt.Errorf("Duplicate profile_id %d in worker_pools", pool.ProfileID)
		}
		seen[pool.ProfileID] = true
		if total > 50-pool.Workers {
			return fmt.Errorf("Total Workers in worker_pools must be between 1 and 50")
		}
		total += pool.Workers
	}
	if total < 1 || total > 50 {
		return fmt.Errorf("Total Workers in worker_pools must be between 1 and 50")
	}
	return nil
}

func ExpandWorkerSlots(pools []WorkerPool, legacy int) ([]WorkerSlot, error) {
	if err := ValidateWorkerPools(pools); err != nil {
		return nil, err
	}
	if len(pools) == 0 {
		if legacy <= 0 {
			legacy = defaultWorkers
		}
		if legacy > pgdb.MaxTaskWorkerCount {
			legacy = pgdb.MaxTaskWorkerCount
		}
		slots := make([]WorkerSlot, legacy)
		for i := range slots {
			slots[i] = WorkerSlot{Name: fmt.Sprintf("work#%d", i+1)}
		}
		return slots, nil
	}
	slots := make([]WorkerSlot, 0)
	for _, pool := range pools {
		for i := 0; i < pool.Workers; i++ {
			slots = append(slots, WorkerSlot{ProfileID: pool.ProfileID})
		}
	}
	for i := range slots {
		slots[i].Name = fmt.Sprintf("work#%d", i+1)
	}
	return slots, nil
}

func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	if n > pgdb.MaxTaskWorkerCount {
		return pgdb.MaxTaskWorkerCount
	}
	return n
}

func (m *Manager) WorkerPools() []WorkerPool {
	v, ok, err := m.pg.GetSetting(settingWorkerPools)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return []WorkerPool{}
	}
	var pools []WorkerPool
	if json.Unmarshal([]byte(v), &pools) != nil || ValidateWorkerPools(pools) != nil {
		return []WorkerPool{}
	}
	if pools == nil {
		return []WorkerPool{}
	}
	return pools
}

func (m *Manager) SetWorkerPools(pools []WorkerPool, legacyWorkers ...int) error {
	if pools == nil {
		pools = []WorkerPool{}
	}
	if err := ValidateWorkerPools(pools); err != nil {
		return err
	}
	if len(pools) > 0 {
		for _, pool := range pools {
			profile, err := m.pg.ProfileByID(pool.ProfileID)
			if err != nil {
				return err
			}
			if profile == nil {
				return fmt.Errorf("profile_id %d in worker_pools does not exist", pool.ProfileID)
			}
			if profile.Format == "jev" {
				return pgdb.ErrJevProfileJudgeOnly
			}
		}
	}
	b, err := json.Marshal(pools)
	if err != nil {
		return err
	}
	workerCount := m.Workers()
	if len(pools) > 0 {
		workerCount = 0
		for _, pool := range pools {
			workerCount += pool.Workers
		}
	} else if len(legacyWorkers) > 0 {
		if legacyWorkers[0] <= 0 || legacyWorkers[0] > pgdb.MaxTaskWorkerCount {
			return fmt.Errorf("workers must be between 1 and %d", pgdb.MaxTaskWorkerCount)
		}
		workerCount = legacyWorkers[0]
	}
	if err := m.pg.SetSettingsAtomic(context.Background(), map[string]string{
		settingWorkerPools: string(b),
		settingWorkers:     strconv.Itoa(workerCount),
	}); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}

func (m *Manager) SetWorkers(n int) error {
	if n <= 0 || n > pgdb.MaxTaskWorkerCount {
		return fmt.Errorf("workers must be between 1 and %d", pgdb.MaxTaskWorkerCount)
	}
	if err := m.pg.SetSetting(settingWorkers, strconv.Itoa(n)); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}

func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

func NewManager(dir, proxyAddr string) (*Manager, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] Database config source: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	if _, err := pg.ClearOpenTaskRunSegments(); err != nil {
		_ = pg.Close()
		return nil, fmt.Errorf("clear stale task run segments: %w", err)
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
	if fp, ferr := newDynamicForwardProxy(func() string { return m.GlobalProxy() }); ferr == nil {
		m.forwardProxy = fp
		fp.direct = func() bool { return strings.TrimSpace(m.GlobalProxy()) == "" }
	} else {
		log.Printf("[proxy] local forwarder disabled: %v", ferr)
	}
	if proxyAddr != "" {
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("Archived traffic staging log is missing task ID")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	m.trafficOn = pg.GetBool(settingTrafficCapture, false)
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	if v, ok, _ := pg.GetSetting(settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
	m.initProxyPool()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] Global proxy %q is invalid, ignored: %v", m.globalProxy, err)
		}
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	m.syncBrowserMCPProxy()
	return m, nil
}

func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	if on && backend == deepSeekWebSearchBackend && m.deepSeekSearchKey() == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekAPIKey = m.deepSeekSearchKey()
	}
	return o
}

func (m *Manager) deepSeekSearchKey() string {
	key, _, _ := m.pg.GetSetting(settingDeepSeekSearchKey)
	return strings.TrimSpace(key)
}

func (m *Manager) setDeepSeekSearchKey(key string) error {
	return m.pg.SetSetting(settingDeepSeekSearchKey, strings.TrimSpace(key))
}

func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

const browserMCPName = "browser"

func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to list MCP servers: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return
	}

	proxy := m.ProxyAddr()
	cert := m.ProxyCACert()

	screenshotOn := m.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot)
	args := ensureBrowserMCPArgs(stripProxyArgs(decodeStrSlice(srv.Args)), screenshotOn)
	env := decodeStrMap(srv.Env)
	if screenshotOn {
		srv.Enabled = true
	}
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP attached capture proxy %s (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP removed capture proxy config")
	}
}

func ensureBrowserMCPArgs(args []string, screenshotEnabled bool) []string {
	out := append([]string(nil), args...)
	has := func(want string) bool {
		for _, arg := range out {
			if arg == want || strings.HasPrefix(arg, want+"=") {
				return true
			}
		}
		return false
	}
	if !has("--browser") {
		out = append(out, "--browser", "chromium")
	}
	if !has("--headless") {
		out = append(out, "--headless")
	}
	if !has("--no-sandbox") {
		out = append(out, "--no-sandbox")
	}
	if screenshotEnabled && !has("--ignore-https-errors") {
		out = append(out, "--ignore-https-errors")
	}
	if screenshotEnabled && !has("--isolated") {
		filtered := make([]string, 0, len(out)+1)
		for i := 0; i < len(out); i++ {
			arg := out[i]
			if arg == "--user-data-dir" {
				if i+1 < len(out) {
					i++
				}
				continue
			}
			if strings.HasPrefix(arg, "--user-data-dir=") {
				continue
			}
			filtered = append(filtered, arg)
		}
		out = filtered
		out = append(out, "--isolated")
	}
	return out
}

func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	global := m.globalProxy
	m.mu.RUnlock()
	if (global != "" || m.proxyPoolConfigured.Load()) && m.forwardProxy != nil {
		return m.forwardProxy.Addr()
	}
	return maskSecrets(global)
}

func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return fmt.Errorf("%s", maskSecrets(err.Error()))
		}
	}
	if m.proxyPool != nil {
		m.proxyPool.mu.Lock()
		managed := len(m.proxyPool.entries) > 0
		if !managed && raw != "" {
			m.proxyPool.entries = []proxyPoolEntry{{ProxyPoolEntry: ProxyPoolEntry{ID: "proxy-legacy", URL: maskSecrets(raw), Enabled: true, Health: "healthy"}, RawURL: raw}}
			m.proxyPool.active = "proxy-legacy"
			m.proxyPoolConfigured.Store(true)
			if err := m.applyActiveProxyLocked("proxy-legacy", "manual"); err != nil {
				m.proxyPool.entries = nil
				m.proxyPool.active = ""
				m.proxyPool.mu.Unlock()
				return err
			}
			m.proxyPool.mu.Unlock()
			return nil
		}
		m.proxyPool.mu.Unlock()
		if managed {
			return nil
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) Close() error {
	if m.forwardProxy != nil {
		_ = m.forwardProxy.Close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		m.traffic.Close()
	}
	return m.pg.Close()
}

func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	return &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		Remark:     pt.Remark,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, PauseReason: pt.PauseReason, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:   append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:      append([]int64(nil), pt.CompanyIDs...),
		NoResultSeconds: pt.NoResultSeconds, NoResultMinFindings: pt.NoResultMinFindings, NoResultMinSeverity: pt.NoResultMinSeverity,
		NoResultBaseSeconds: pt.NoResultBaseSeconds, NoResultCheckedAt: unixOrZero(pt.NoResultCheckedAt), StopReason: pt.StopReason,
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		CoverageEnabled: pt.CoverageEnabled, ShareGlobalAssets: pt.ShareGlobalAssets, WorkerCount: pt.WorkerCount,
		FirstRunAt: unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		ActiveRunSeconds: pt.ActiveRunSeconds, RunSegmentStartedAt: unixOrZero(pt.RunSegmentStartedAt),
		Store: store, Guard: guard.NewWithInterceptor(ic), notify: make(chan struct{}, 1),
	}
}

func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.ShareGlobalAssets = updated.ShareGlobalAssets
		state.WorkerCount = updated.WorkerCount
		state.Name = updated.Name
		state.Remark = updated.Remark
		state.PinnedAt = unixOrZero(updated.PinnedAt)
	})
	return task, nil
}

func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	active, started, err := m.pg.SetPausedRuntime(n, paused)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
		})
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	return m.applyTaskAdmissionWithSchedule(id, expectedStatus, status, queued, mode, preservePosition, nil, false)
}

func (m *Manager) applyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool, manualUntil *time.Time) error {
	return m.applyTaskAdmissionWithSchedule(id, expectedStatus, status, queued, mode, preservePosition, manualUntil, false)
}

func (m *Manager) applyTaskAdmissionWithSchedule(id, expectedStatus, status string, queued bool, mode string, preservePosition bool, manualUntil *time.Time, preserveSchedule bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt, segmentStartedAt, noResultCheckedAt sql.NullTime
	var noResultBaseSeconds int64
	var stopReason string
	var activeRunSeconds int64
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false, pause_reason='',
	    schedule_paused=CASE WHEN $8 THEN schedule_paused ELSE false END,
	    schedule_manual_until=CASE WHEN $8 THEN schedule_manual_until ELSE COALESCE($7::timestamptz, schedule_manual_until) END,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    no_result_base_seconds=CASE
	        WHEN $6='timeout' AND stop_reason='no_result' AND $2 NOT IN ('done','failed','timeout') THEN active_run_seconds
	        ELSE no_result_base_seconds
	    END,
	    no_result_checked_at=CASE
	        WHEN $6='timeout' AND stop_reason='no_result' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE no_result_checked_at
	    END,
	    stop_reason=CASE WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN '' ELSE stop_reason END,
	    first_run_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE deadline_at
	    END
	    ,active_run_seconds=active_run_seconds + CASE WHEN ($3 OR $2 IN ('done','failed','timeout')) AND run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END
	    ,run_segment_started_at=CASE WHEN $3 OR $2 IN ('done','failed','timeout') THEN NULL ELSE run_segment_started_at END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at, active_run_seconds, run_segment_started_at, no_result_base_seconds, no_result_checked_at, stop_reason`, n, status, queued, mode, preservePosition, expectedStatus, manualUntil, preserveSchedule).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt, &activeRunSeconds, &segmentStartedAt, &noResultBaseSeconds, &noResultCheckedAt, &stopReason)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.PauseReason = ""
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
			state.NoResultBaseSeconds = noResultBaseSeconds
			state.NoResultCheckedAt = 0
			if noResultCheckedAt.Valid {
				state.NoResultCheckedAt = noResultCheckedAt.Time.Unix()
			}
			state.StopReason = stopReason
			state.ActiveRunSeconds = activeRunSeconds
			state.RunSegmentStartedAt = 0
			if segmentStartedAt.Valid {
				state.RunSegmentStartedAt = segmentStartedAt.Time.Unix()
			}
			state.ReconnectAttempt = 0
			state.ReconnectMax = 0
			state.ReconnectNextAt = 0
			state.ReconnectExhausted = false
			state.ReconnectLastError = ""
		})
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) ApplyTaskPause(id string) error { return m.ApplyTaskPauseOrigin(id, false) }

func (m *Manager) ApplyTaskPauseOrigin(id string, scheduled bool) error {
	return m.ApplyTaskPauseOriginReason(id, map[bool]string{true: "paused_by_schedule", false: "paused_by_user"}[scheduled], scheduled)
}

func (m *Manager) ApplyTaskPauseOriginReason(id, reason string, scheduled bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	var activeRunSeconds int64
	var segmentStartedAt sql.NullTime
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, pause_reason=$3, queued=false, queued_at=NULL, schedule_paused=$2, schedule_manual_until=NULL,
		    active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
		    run_segment_started_at=NULL
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,''), active_run_seconds, run_segment_started_at`, n, scheduled, reason).Scan(&mode, &activeRunSeconds, &segmentStartedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.PauseReason = reason
			state.ReconnectAttempt = 0
			state.ReconnectMax = 0
			state.ReconnectNextAt = 0
			state.ReconnectExhausted = false
			state.ReconnectLastError = ""
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
			state.ActiveRunSeconds = activeRunSeconds
			state.RunSegmentStartedAt = 0
			if segmentStartedAt.Valid {
				state.RunSegmentStartedAt = segmentStartedAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) ApplyProxyPause(id string) error {
	_, err := m.ApplyProxyPauseWithCallback(id, nil)
	return err
}

func (m *Manager) ApplyProxyPauseWithCallback(id string, callback func()) (transitioned bool, err error) {
	if m.controlMu != nil {
		m.controlMu.Lock()
		defer m.controlMu.Unlock()
	}
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	var mode string
	var active int64
	var started sql.NullTime
	err = m.pg.QueryRow(`UPDATE tasks SET paused=true, pause_reason='paused_by_proxy', queued=false, queued_at=NULL,
 active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
 run_segment_started_at=NULL WHERE id=$1 AND deleted_at IS NULL AND paused=false AND status NOT IN ('done','failed','timeout')
 RETURNING COALESCE(queue_mode,''), active_run_seconds, run_segment_started_at`, n).Scan(&mode, &active, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil {
		t.updateLifecycle(func(s *taskLifecycleState) {
			s.Paused = true
			s.PauseReason = "paused_by_proxy"
			s.Queued = false
			s.QueuedAt = 0
			s.QueueMode = mode
			s.ActiveRunSeconds = active
			s.RunSegmentStartedAt = 0
		})
	}
	if callback != nil {
		callback()
	}
	return true, nil
}

func (m *Manager) ClearPauseReason(id string) error {
	if _, err := m.pg.Exec(`UPDATE tasks SET pause_reason='' WHERE id=$1 AND pause_reason='paused_by_proxy'`, id); err != nil {
		return err
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil && t.lifecycleSnapshot().PauseReason == "paused_by_proxy" {
		t.updateLifecycle(func(s *taskLifecycleState) {
			s.PauseReason = ""
			s.ReconnectAttempt, s.ReconnectMax, s.ReconnectNextAt = 0, 0, 0
			s.ReconnectExhausted, s.ReconnectLastError = false, ""
		})
	}
	return nil
}

func (m *Manager) ConvertProxyPauseToSchedule(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	res, err := m.pg.Exec(`UPDATE tasks SET pause_reason='paused_by_schedule', schedule_paused=true WHERE id=$1 AND paused=true AND pause_reason='paused_by_proxy' AND status NOT IN ('done','failed','timeout')`, n)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return nil
	}
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil {
		t.updateLifecycle(func(v *taskLifecycleState) {
			v.PauseReason = "paused_by_schedule"
			v.ReconnectAttempt, v.ReconnectMax, v.ReconnectNextAt = 0, 0, 0
			v.ReconnectExhausted, v.ReconnectLastError = false, ""
		})
	}
	return nil
}

func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var activeRunSeconds int64
	var segmentStartedAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    active_run_seconds=active_run_seconds + CASE WHEN run_segment_started_at IS NOT NULL THEN GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (now() - run_segment_started_at)))::bigint) ELSE 0 END,
		    run_segment_started_at=NULL,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode, active_run_seconds, run_segment_started_at`, n, mode).Scan(&queuedAt, &committedMode, &activeRunSeconds, &segmentStartedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
			state.ActiveRunSeconds = activeRunSeconds
			state.RunSegmentStartedAt = 0
			if segmentStartedAt.Valid {
				state.RunSegmentStartedAt = segmentStartedAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) StartTaskRunSegment(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	m.mu.RLock()
	if t := m.tasks[id]; t != nil && t.lifecycleSnapshot().RunSegmentStartedAt > 0 {
		m.mu.RUnlock()
		return nil
	}
	m.mu.RUnlock()
	active, started, err := m.pg.StartTaskRunSegment(n)
	if err != nil {
		return err
	}
	if started != nil {
		m.mirrorTaskRuntime(id, active, started)
	}
	return nil
}

func (m *Manager) FinalizeTaskRunSegment(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	active, started, err := m.pg.FinalizeTaskRunSegment(n)
	if err != nil {
		return err
	}
	m.mirrorTaskRuntime(id, active, started)
	return nil
}

func (m *Manager) mirrorTaskRuntime(id string, active int64, started *time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
		})
	}
}

func (m *Manager) syncTaskRuntime(id string, n int64) error {
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.NoResultBaseSeconds = pt.NoResultBaseSeconds
			state.NoResultCheckedAt = unixOrZero(pt.NoResultCheckedAt)
			state.StopReason = pt.StopReason
			state.ActiveRunSeconds = pt.ActiveRunSeconds
			state.RunSegmentStartedAt = unixOrZero(pt.RunSegmentStartedAt)
		})
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	return m.SetTaskStatusGuardedReason(id, status, "")
}

func (m *Manager) SetTaskStatusGuardedReason(id, status, reason string) (won bool, err error) {
	if status != "timeout" {
		reason = ""
	}

	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	active, started, won, err := m.pg.SetTerminalStatusGuardedReasonRuntime(n, status, reason)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.StopReason = reason
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
			if pgdb.IsTerminal(status) {
				state.RunSegmentStartedAt = 0
				state.Paused = false
				state.PauseReason = ""
				state.ReconnectAttempt, state.ReconnectMax, state.ReconnectNextAt = 0, 0, 0
				state.ReconnectExhausted, state.ReconnectLastError = false, ""
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			}
		})
	}
	m.mu.Unlock()
	if err := m.syncTaskRuntime(id, n); err != nil {
		return true, err
	}
	return true, nil
}

func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	active, started, err := m.pg.SetStatusRuntime(n, status)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if !pgdb.IsTerminal(status) && pgdb.IsTerminal(state.Status) {
				state.StopReason = ""
			}
			state.Status = status
			state.ActiveRunSeconds = active
			state.RunSegmentStartedAt = unixOrZero(started)
			if pgdb.IsTerminal(status) {
				state.RunSegmentStartedAt = 0
				state.Paused = false
				state.PauseReason = ""
				state.ReconnectAttempt, state.ReconnectMax, state.ReconnectNextAt = 0, 0, 0
				state.ReconnectExhausted, state.ReconnectLastError = false, ""
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	if err := m.syncTaskRuntime(id, n); err != nil {
		return err
	}
	return nil
}

func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts)
			if err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	for _, source := range targets {
		staged := filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", len(stage.moves), filepath.Base(source)))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := os.RemoveAll(s.stageDir)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}
