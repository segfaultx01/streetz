package agent

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

type ChatAgent struct {
	prov           llm.Provider
	model          string
	workDir        string
	tx             *transcript.Store
	window         int
	proxyAddr      string
	proxyAddrFn    func() string
	proxyCACert    string
	webSearch      WebSearchOpts
	guard          *guard.Guard
	nonStreamingFn func() bool
	noaEnabledFn   func() bool
	maxTokensFn    func() int
}

func NewChatAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	return &ChatAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window}
}

func (c *ChatAgent) SetNonStreaming(fn func() bool) { c.nonStreamingFn = fn }

func (c *ChatAgent) nonStreaming() bool { return c.nonStreamingFn != nil && c.nonStreamingFn() }

func (c *ChatAgent) SetNoaEnabled(fn func() bool) { c.noaEnabledFn = fn }

func (c *ChatAgent) SetMaxTokens(fn func() int) { c.maxTokensFn = fn }

func (c *ChatAgent) maxTokens() int {
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn()
}

func (c *ChatAgent) SetProxy(addr, caCert string)      { c.proxyAddr, c.proxyCACert = addr, caCert }
func (c *ChatAgent) SetProxyProvider(fn func() string) { c.proxyAddrFn = fn }

func (c *ChatAgent) SetWebSearch(o WebSearchOpts) { c.webSearch = o }

func (c *ChatAgent) SetGuard(g *guard.Guard) { c.guard = g }

func chatWorkDirSpec(workDir string) string {
	return "\n\n**File output convention**: Whenever writing files, always write to the working directory " + workDir + "(this is the default CWD; relative paths land here, or you can use this absolute path) -- do not write to /tmp or other absolute paths."
}

func chatSystem(agentKey, dataDir, workDir string) string {
	return renderSystem(agentKey, DefaultAssistantPrompt, chatVars{DataDir: dataDir, Now: nowStr()}) + chatWorkDirSpec(workDir)
}

type chatVars struct{ DataDir, Now string }

func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}

	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	_ = os.MkdirAll(sessionWorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)

	base := guardedDefaultTools()
	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID, WorkDir: sessionWorkDir})
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup()

	system, boundary := deferredSystem(chatSystem(agentKey, c.workDir, sessionWorkDir), def)
	proxyAddr := c.proxyAddr
	if c.proxyAddrFn != nil {
		proxyAddr = c.proxyAddrFn()
	}
	opts := agentcore.Options{
		Provider:           c.prov,
		SystemPrompt:       system,
		DynamicBoundary:    boundary,
		Tools:              append(tools, deepSeekTools(ws)...),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		PermissionMode:     permission.ModeBypass,
		EnableWebFetch:     true,
		WebFetchProxy:      proxyAddr,
		WebFetchCACert:     c.proxyCACert,
		EnableWebSearch:    ws.Enabled && ws.Backend != "deepseek",
		WebSearchBackend:   ws.Backend,
		BraveSearchAPIKey:  ws.BraveKey,
		TavilySearchAPIKey: ws.TavilyKey,
		WebSearchProxy:     ws.Proxy,
		BashEnv:            proxyEnv(proxyAddr, c.proxyCACert),
		WorkingDir:         sessionWorkDir,
		MaxTurns:           maxTurns,
		MaxDuration:        maxDuration,
		Compaction:         compactionConfig(c.window),
		Todos:              actool.NewTodoStore(),
		ToolOutputDir:      filepath.Join(sessionWorkDir, "cmd-output"),
		Settlement:         wrapupSettlement(agentKey, nil),
		NonStreaming:       c.nonStreaming(),
		MaxTokens:          c.maxTokens(),
	}
	if c.guard != nil {
		opts.Hooks = c.guard.Hooks()
	}
	if c.tx != nil {
		opts.Transcript = c.tx
		opts.SessionID = sessionID
	}
	enableNoa(&opts, c.noaEnabledFn, c.workDir, "chat-"+sessionID, noaWarn("chat-"+sessionID))
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer s.Close()
	if c.tx != nil {
		_ = s.Resume(sessionID)
	}
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}
