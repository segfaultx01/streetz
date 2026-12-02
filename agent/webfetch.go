package agent

import (
	"github.com/Autumn-27/artex/internal/webfetch"
	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"
)

func newAgentSession(opts agentcore.Options) *agentcore.Session {
	if opts.Tools == nil {
		opts.Tools = guardedDefaultTools()
	} else if opts.EnableWebFetch {
		opts.Tools = append([]actool.CoreTool{}, opts.Tools...)
	}
	if opts.EnableWebFetch {
		opts.EnableWebFetch = false
		opts.Tools = append(opts.Tools, webfetch.New(actool.WebFetchConfig{
			Proxy:       opts.WebFetchProxy,
			CACert:      opts.WebFetchCACert,
			InsecureTLS: opts.WebFetchInsecureTLS,
		}))
	}
	return agentcore.NewSession(opts)
}
