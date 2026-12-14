package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (treating read failure as uninitialized would redirect users to /setup and overwrite the password); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("should not return initialized on read failure, got %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (allowing through on read failure would let unauthenticated requests overwrite the existing password); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("should not issue token on read failure: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"empty", "", true},
		{"7 chars", "1234567", true},
		{"8 chars", "12345678", false},
		{"8 multibyte characters counted by runes not bytes", "ḁḃḍḕḟḡḣḭ", false},
		{"3 multibyte characters are 9 bytes but only 3 runes", "ḁḃḍ", true},
		{"72 bytes", strings.Repeat("a", 72), false},
		{"73 bytes exceeds bcrypt limit", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

func TestVerifyJWTStrictChecks(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")

	valid, err := signJWT(key, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyJWT(valid, key, "v1") {
		t.Fatal("valid HS256 token rejected")
	}
	if verifyJWT(valid, key, "v2") {
		t.Fatal("token with mismatched version accepted")
	}

	hs512, err := jwt.NewWithClaims(jwt.SigningMethodHS512, authClaims{
		Ver: "v1",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "Streetz",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(hs512, key, "v1") {
		t.Fatal("HS512 token accepted when only HS256 is permitted")
	}

	noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		Ver:              "v1",
		RegisteredClaims: jwt.RegisteredClaims{Subject: "Streetz"},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(noExp, key, "v1") {
		t.Fatal("token without expiration accepted")
	}

	wrongSub, err := jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		Ver: "v1",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "other",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifyJWT(wrongSub, key, "v1") {
		t.Fatal("token with wrong subject accepted")
	}
}

func TestExtractTokenQueryRestrictedToSSE(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/tasks?token=secret", nil)
	if got := extractToken(r); got != "" {
		t.Fatalf("query token must be ignored on regular GET, got %q", got)
	}

	r = httptest.NewRequest(http.MethodPost, "/api/tasks?token=secret", nil)
	r.Header.Set("Accept", "text/event-stream")
	if got := extractToken(r); got != "" {
		t.Fatalf("query token must be ignored on POST even with SSE Accept header, got %q", got)
	}

	r = httptest.NewRequest(http.MethodGet, "/api/events?token=secret", nil)
	r.Header.Set("Accept", "text/event-stream")
	if got := extractToken(r); got != "secret" {
		t.Fatalf("query token must work for GET EventSource requests, got %q", got)
	}

	r = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer header-tok")
	if got := extractToken(r); got != "header-tok" {
		t.Fatalf("Bearer header failed, got %q", got)
	}
}

func TestLoginLimiterBlocksAndExpires(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	l := &loginLimiter{
		attempts:    make(map[string][]time.Time),
		window:      10 * time.Minute,
		maxAttempts: 3,
		now:         func() time.Time { return now },
	}
	for i := 0; i < 3; i++ {
		if ok, _ := l.check("1.2.3.4"); !ok {
			t.Fatalf("blocked early on attempt %d", i+1)
		}
		l.recordFailure("1.2.3.4")
	}
	if ok, retry := l.check("1.2.3.4"); ok || retry <= 0 {
		t.Fatalf("expected block after 3 failures, got ok=%v retry=%v", ok, retry)
	}
	if ok, _ := l.check("5.6.7.8"); !ok {
		t.Fatal("other IP should not be blocked")
	}

	now = now.Add(11 * time.Minute)
	if ok, _ := l.check("1.2.3.4"); !ok {
		t.Fatal("block should expire after window elapses")
	}

	l.recordFailure("1.2.3.4")
	l.reset("1.2.3.4")
	if len(l.attempts) != 0 {
		t.Fatal("reset should clear recorded failures")
	}
}

func TestAuthChangePasswordRevokesOldSessionsAndLoginRateLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	for _, key := range []string{authPassKey, authTokenVerKey} {
		old, exists, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		defer func(key, old string, exists bool) {
			if exists {
				_ = m.pg.SetSetting(key, old)
			} else {
				_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", key)
			}
		}(key, old, exists)
	}
	_, _ = m.pg.Exec("DELETE FROM settings WHERE key IN ($1, $2)", authPassKey, authTokenVerKey)

	s := &Server{
		m:          m,
		jwtKey:     []byte("0123456789abcdef0123456789abcdef"),
		loginLimit: newLoginLimiter(),
	}

	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest(http.MethodPost, "/api/auth/init", strings.NewReader(`{"password":"initial-password-1"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &initResp); err != nil || initResp.Token == "" {
		t.Fatalf("init token missing: %s", w.Body.String())
	}

	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+initResp.Token)
	w = httptest.NewRecorder()
	protected.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("initial token rejected: %d", w.Code)
	}

	changeReq := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{"old_password":"initial-password-1","new_password":"rotated-password-2"}`))
	changeReq.Header.Set("Authorization", "Bearer "+initResp.Token)
	w = httptest.NewRecorder()
	s.authChangePassword(w, changeReq)
	if w.Code != 200 {
		t.Fatalf("change-password status=%d body=%s", w.Code, w.Body.String())
	}
	var changeResp struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &changeResp); err != nil || !changeResp.OK || changeResp.Token == "" {
		t.Fatalf("change-password response missing rotated token: %s", w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+initResp.Token)
	w = httptest.NewRecorder()
	protected.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("old token must be rejected after password change, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("Authorization", "Bearer "+changeResp.Token)
	w = httptest.NewRecorder()
	protected.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("rotated token rejected: %d", w.Code)
	}

	for i := 0; i < loginLimitMaxAttempts; i++ {
		lr := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"Streetz","password":"wrong-password"}`))
		lr.RemoteAddr = "198.51.100.10:54321"
		w = httptest.NewRecorder()
		s.authLogin(w, lr)
		if w.Code != 401 {
			t.Fatalf("failed login #%d status=%d want 401", i+1, w.Code)
		}
	}
	lr := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"Streetz","password":"rotated-password-2"}`))
	lr.RemoteAddr = "198.51.100.10:54322"
	w = httptest.NewRecorder()
	s.authLogin(w, lr)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got status=%d Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
}
