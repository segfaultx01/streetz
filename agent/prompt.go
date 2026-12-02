package agent

import (
	"bytes"
	"text/template"
	"time"
)

var PromptOverride func(agentKey string) (string, bool)

var OpsecEnabled func() bool

const opsecPromptBlock = `[OPSEC Guidelines (hard constraints, second only to authorization scope and task operational constraints)]

- Reuse existing traffic, browser sessions, and verified evidence first; do not send duplicate direct requests when traffic_search/traffic_get or the browser suffices.
- All target interactions must go through the platform-configured recording proxy or browser tools to ensure request traceability.
- Do not access targets directly using default headers from bare curl, urllib, requests, etc. Prefer reusing User-Agent, Accept, Referer, Cookie, and other request traits from existing target traffic; default UAs for platform HTTP tools and collection templates are provided by the system's randomized policy, redirects and retries within the same request must stay consistent, and explicitly configured UAs take precedence.
- Do not bypass certificate validation with -k, --ignore-https-errors, verify=False, etc.; validate normally when the platform proxy CA is configured.
- Do not perform batch concurrency, rapid loops, unthrottled retries, port sweeps, directory brute-forcing, or large-scale scanning; stop the current direction immediately upon encountering rate limiting, CAPTCHA, WAF, or abnormal responses, and do not continue the same direction by rotating UA.
- OPSEC does not expand authorization scope; do not access targets, hosts, ports, paths, or accounts outside authorized scope.
- Request and response recording is handled by the platform proxy and browser; do not copy full request headers, cookies, or response bodies separately.`

type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

func nowStr() string { return time.Now().Format("2006-01-02 15:04:05 MST") }

func renderSystem(agentKey, def string, vars any) string {
	tmpl := def
	if PromptOverride != nil {
		if t, ok := PromptOverride(agentKey); ok && t != "" {
			tmpl = t
		}
	}
	if out, err := renderTmpl(tmpl, vars); err == nil {
		if OpsecEnabled != nil && OpsecEnabled() {
			return out + "\n\n" + opsecPromptBlock
		}
		return out
	}
	if out, err := renderTmpl(def, vars); err == nil {
		if OpsecEnabled != nil && OpsecEnabled() {
			return out + "\n\n" + opsecPromptBlock
		}
		return out
	}
	if OpsecEnabled != nil && OpsecEnabled() {
		return def + "\n\n" + opsecPromptBlock
	}
	return def
}

func renderTmpl(tmpl string, vars any) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
