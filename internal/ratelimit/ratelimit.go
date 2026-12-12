// Package ratelimit limits guesses of a secret (PIN, password): a few wrong
// tries per client lock that client out for a while, and a cap on wrong tries
// across all clients stops someone spreading guesses over many addresses.
package ratelimit

import (
	"sync"
	"time"
)

type Limiter struct {
	MaxPerKey    int           // wrong tries before one client is locked out
	Lockout      time.Duration // how long a client stays locked out
	MaxGlobal    int           // wrong tries across all clients per window
	GlobalWindow time.Duration

	mu     sync.Mutex
	perKey map[string]*entry
	global []time.Time
}

type entry struct {
	n           int
	lockedUntil time.Time
}

// Allowed reports whether key may try a secret right now.
func (l *Limiter) Allowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if e := l.perKey[key]; e != nil && now.Before(e.lockedUntil) {
		return false
	}
	l.prune(now)
	return len(l.global) < l.MaxGlobal
}

// Fail records a wrong try.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.perKey == nil {
		l.perKey = map[string]*entry{}
	}
	e := l.perKey[key]
	if e == nil {
		e = &entry{}
		l.perKey[key] = e
	}
	e.n++
	if e.n >= l.MaxPerKey {
		e.n = 0
		e.lockedUntil = now.Add(l.Lockout)
	}
	l.prune(now)
	l.global = append(l.global, now)
}

// Success forgets the client's wrong tries.
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.perKey, key)
}

func (l *Limiter) prune(now time.Time) {
	cut := now.Add(-l.GlobalWindow)
	i := 0
	for i < len(l.global) && l.global[i].Before(cut) {
		i++
	}
	l.global = l.global[i:]
	for k, e := range l.perKey { // drop stale clients
		if e.n == 0 && now.After(e.lockedUntil) {
			delete(l.perKey, k)
		}
	}
}
