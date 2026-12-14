package agent

import "testing"

func setEnvProvider(t *testing.T) {
	t.Helper()
	t.Setenv("STREETZ_LLM_PROVIDER", "openai")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "local")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "")
	t.Setenv("STREETZ_LLM_MODEL", "deepseek-v4.1-flash-uncensored")
	t.Setenv("STREETZ_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
	t.Setenv("STREETZ_LLM_CONTEXT_WINDOW_K", "")
	t.Setenv("STREETZ_LLM_MAX_TOKENS", "")
}

func TestFromEnvContextWindowAndMaxTokens(t *testing.T) {
	setEnvProvider(t)
	t.Setenv("STREETZ_LLM_CONTEXT_WINDOW_K", "131")
	t.Setenv("STREETZ_LLM_MAX_TOKENS", " 8192 ")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if c.Provider() != "openai" || c.Model != "deepseek-v4.1-flash-uncensored" || c.BaseURL != "http://127.0.0.1:8000/v1" || c.APIKey != "local" {
		t.Fatalf("unexpected config: %+v", c)
	}
	if c.ContextWindowK != 131 || c.CompactionWindow() != 131000 {
		t.Fatalf("context window = %dK (%d tokens), want 131K (131000)", c.ContextWindowK, c.CompactionWindow())
	}
	if c.MaxTokens != 8192 {
		t.Fatalf("max tokens = %d, want 8192", c.MaxTokens)
	}
}

func TestFromEnvLimitsStayOptional(t *testing.T) {
	setEnvProvider(t)

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if c.ContextWindowK != 0 || c.CompactionWindow() != defaultWindowK*1000 || c.MaxTokens != 0 {
		t.Fatalf("unset limits must keep the defaults: window=%dK max=%d", c.ContextWindowK, c.MaxTokens)
	}
}

func TestFromEnvRejectsInvalidLimits(t *testing.T) {
	setEnvProvider(t)
	t.Setenv("STREETZ_LLM_CONTEXT_WINDOW_K", "many")
	t.Setenv("STREETZ_LLM_MAX_TOKENS", "-5")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if c.ContextWindowK != 0 || c.CompactionWindow() != defaultWindowK*1000 || c.MaxTokens != 0 {
		t.Fatalf("invalid limits must fall back to the defaults: window=%dK max=%d", c.ContextWindowK, c.MaxTokens)
	}
}
