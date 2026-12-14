package server

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"streetz/db"
	"streetz/mcphttp"
)

type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

var lookPath = exec.LookPath

const bundledPlaywrightMCP = "0.0.86"

func resolveStdioMCPCommand(command string, args []string) (string, []string) {
	out := append([]string(nil), args...)
	if filepath.Base(strings.TrimSpace(command)) != "npx" {
		return command, out
	}
	pkgIdx := -1
	hasYes := false
	for i, arg := range out {
		if arg == "-y" || arg == "--yes" {
			hasYes = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "@playwright/mcp" || strings.HasPrefix(arg, "@playwright/mcp@") {
			pkgIdx = i
		}
		break
	}
	if pkgIdx < 0 {
		return command, out
	}
	if bin, err := lookPath("playwright-mcp"); err == nil && strings.TrimSpace(bin) != "" {
		rest := make([]string, 0, len(out)-1)
		for i, arg := range out {
			if i == pkgIdx || (i < pkgIdx && (arg == "-y" || arg == "--yes")) {
				continue
			}
			rest = append(rest, arg)
		}
		return bin, rest
	}
	if !hasYes {
		out = append([]string{"-y"}, out...)
		pkgIdx++
	}
	if out[pkgIdx] == "@playwright/mcp" {
		out[pkgIdx] = "@playwright/mcp@" + bundledPlaywrightMCP
	}
	return command, out
}

func connectMCP(ctx context.Context, m *db.MCPServer, workDir string) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing command")
		}
		cmd, args := resolveStdioMCPCommand(m.Command, jsonStrSlice(m.Args))
		return newStdioMCPClient(ctx, m.Name, workDir, cmd, jsonStrMap(m.Env), args...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing URL")
		}
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("Unknown transport type %q", m.Transport)
	}
}

func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m, s.m.dir)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] Startup auto-discovery: failed to read list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] Startup auto-discovery failed for %s: %v", m.Name, err)
		}
		cancel()
	}
}
