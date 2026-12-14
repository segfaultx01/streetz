package server

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	loginLimitMaxAttempts = 10
	loginLimitWindow      = 10 * time.Minute
	loginLimitMaxEntries  = 4096
)

type loginLimiter struct {
	mu          sync.Mutex
	attempts    map[string][]time.Time
	window      time.Duration
	maxAttempts int
	now         func() time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		attempts:    make(map[string][]time.Time),
		window:      loginLimitWindow,
		maxAttempts: loginLimitMaxAttempts,
		now:         time.Now,
	}
}

func (l *loginLimiter) check(key string) (bool, time.Duration) {
	if l == nil || key == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	kept := l.pruneKeyLocked(key, now)
	if len(kept) < l.maxAttempts {
		return true, 0
	}
	retryAfter := kept[0].Add(l.window).Sub(now)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (l *loginLimiter) recordFailure(key string) {
	if l == nil || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.attempts == nil {
		l.attempts = make(map[string][]time.Time)
	}
	if _, exists := l.attempts[key]; !exists && len(l.attempts) >= loginLimitMaxEntries {
		l.evictStaleLocked(now)
	}
	kept := l.pruneKeyLocked(key, now)
	l.attempts[key] = append(kept, now)
}

func (l *loginLimiter) reset(key string) {
	if l == nil || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

func (l *loginLimiter) pruneKeyLocked(key string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	list := l.attempts[key]
	if len(list) == 0 {
		return nil
	}
	i := 0
	for i < len(list) && !list[i].After(cutoff) {
		i++
	}
	if i == len(list) {
		delete(l.attempts, key)
		return nil
	}
	if i > 0 {
		kept := append([]time.Time(nil), list[i:]...)
		l.attempts[key] = kept
		return kept
	}
	return list
}

func (l *loginLimiter) evictStaleLocked(now time.Time) {
	cutoff := now.Add(-l.window)
	oldestKey := ""
	var oldestTime time.Time
	for k, list := range l.attempts {
		last := list[len(list)-1]
		if !last.After(cutoff) {
			delete(l.attempts, k)
			continue
		}
		if oldestKey == "" || last.Before(oldestTime) {
			oldestKey = k
			oldestTime = last
		}
	}
	if len(l.attempts) >= loginLimitMaxEntries && oldestKey != "" {
		delete(l.attempts, oldestKey)
	}
}

func clientIP(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if addr == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
		return host
	}
	return addr
}
