package server

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"log"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename  = "jwt.key"
	authPassKey     = "auth.password_hash"
	authTokenVerKey = "auth.token_version"
	jwtTTL          = 7 * 24 * time.Hour
	keyChars        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	minPasswordRunes = 8
	maxPasswordBytes = 72
)

const errDataSourceUnavailable = "The data source is temporarily unavailable. Try again later."

type authClaims struct {
	Ver string `json:"ver,omitempty"`
	jwt.RegisteredClaims
}

func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password cannot exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (moved out of browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

func signJWT(key []byte, version ...string) (string, error) {
	ver := ""
	if len(version) > 0 {
		ver = version[0]
	}
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		Ver: ver,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "Streetz",
			ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(key)
}

func verifyJWT(tokenStr string, key []byte, expectedVersion ...string) bool {
	claims := &authClaims{}
	t, err := jwt.ParseWithClaims(
		tokenStr,
		claims,
		func(t *jwt.Token) (any, error) {
			return key, nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithSubject("Streetz"),
	)
	if err != nil || !t.Valid {
		return false
	}
	if len(expectedVersion) > 0 && expectedVersion[0] != "" {
		return subtle.ConstantTimeCompare([]byte(claims.Ver), []byte(expectedVersion[0])) == 1
	}
	return true
}

func isSSERequest(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("streetz_token"); err == nil && c.Value != "" {
		return c.Value
	}
	if isSSERequest(r) {
		return r.URL.Query().Get("token")
	}
	return ""
}

func (s *Server) currentTokenVersion() string {
	s.authVerMu.RLock()
	ver := s.authTokenVer
	s.authVerMu.RUnlock()
	return ver
}

func (s *Server) setTokenVersion(ver string) {
	s.authVerMu.Lock()
	s.authTokenVer = ver
	s.authVerMu.Unlock()
}

func (s *Server) loadTokenVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if ver, ok, err := s.m.pg.GetSetting(authTokenVerKey); err == nil && ok {
		s.setTokenVersion(strings.TrimSpace(ver))
	}
}

func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/basic-auth/check" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeProductError(w, 401, "unauthorized", "Unauthorized", nil)
			return
		}
		if !verifyJWT(tok, s.jwtKey, s.currentTokenVersion()) {
			writeProductError(w, 401, "token_expired", "Your sign-in token is invalid or expired", nil)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if existing != "" {
		writeProductError(w, 403, "password_already_set", "A password has already been set", nil)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeProductError(w, 400, "password_required", "Password is required", nil)
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		code, params := passwordValidationCode(req.Password)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "Unable to secure the password", nil)
		return
	}
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeProductError(w, 500, "save_failed", "Save failed: "+err.Error(), nil)
		return
	}
	if !inserted {
		writeProductError(w, 403, "password_already_set", "A password has already been set", nil)
		return
	}
	ver := uuid.NewString()
	if err := pg.SetSetting(authTokenVerKey, ver); err != nil {
		writeProductError(w, 500, "save_failed", "Save failed: "+err.Error(), nil)
		return
	}
	s.setTokenVersion(ver)
	tok, err := signJWT(s.jwtKey, ver)
	if err != nil {
		writeProductError(w, 500, "token_failed", "Unable to create a sign-in token", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !verifyJWT(extractToken(r), s.jwtKey, s.currentTokenVersion()) {
		writeProductError(w, 401, "unauthorized", "Unauthorized", nil)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeProductError(w, 400, "invalid_request", "Invalid request format", nil)
		return
	}
	if req.NewPassword == "" {
		writeProductError(w, 400, "new_password_required", "New password is required", nil)
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		code, params := passwordValidationCode(req.NewPassword)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if !ok || hash == "" {
		writeProductError(w, 403, "password_not_initialized", "Set up a password first", nil)
		return
	}
	if len(req.OldPassword) > maxPasswordBytes || bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)) != nil {
		writeProductError(w, 401, "current_password_incorrect", "The current password is incorrect", nil)
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "Unable to secure the password", nil)
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeProductError(w, 500, "save_failed", "Save failed: "+err.Error(), nil)
		return
	}
	newVer := uuid.NewString()
	if err := pg.SetSetting(authTokenVerKey, newVer); err != nil {
		writeProductError(w, 500, "save_failed", "Save failed: "+err.Error(), nil)
		return
	}
	s.setTokenVersion(newVer)
	tok, err := signJWT(s.jwtKey, newVer)
	if err != nil {
		writeProductError(w, 500, "token_failed", "Unable to create a sign-in token", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ip := clientIP(r)
	if ok, retryAfter := s.loginLimit.check(ip); !ok {
		secs := int(math.Ceil(retryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeProductError(w, http.StatusTooManyRequests, "too_many_attempts", "Too many failed sign-in attempts. Try again later.", map[string]any{"retry_after": secs})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeProductError(w, 400, "invalid_request", "Invalid request format", nil)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if !ok || hash == "" {
		writeProductError(w, 403, "password_not_initialized", "Set up a password first", nil)
		return
	}
	userMatch := subtle.ConstantTimeCompare([]byte(req.Username), []byte("Streetz")) == 1
	passOK := len(req.Password) <= maxPasswordBytes && bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) == nil
	if !userMatch || !passOK {
		s.loginLimit.recordFailure(ip)
		writeProductError(w, 401, "invalid_credentials", "Incorrect username or password", nil)
		return
	}
	s.loginLimit.reset(ip)
	tok, err := signJWT(s.jwtKey, s.currentTokenVersion())
	if err != nil {
		writeProductError(w, 500, "token_failed", "Unable to create a sign-in token", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

func passwordValidationCode(password string) (string, map[string]any) {
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return "password_too_short", map[string]any{"min": minPasswordRunes}
	}
	return "password_too_long", map[string]any{"max": maxPasswordBytes}
}
