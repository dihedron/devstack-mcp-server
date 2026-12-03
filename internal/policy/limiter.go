package policy

import (
	"fmt"
	"sync"
	"time"
)

// Limiter is a token bucket that limits the calls that change the cloud: the
// bucket holds a minute's worth of calls and refills evenly. A runaway agent
// is slowed before the quota is reached.
type Limiter struct {
	mu        sync.Mutex
	now       func() time.Time
	perMinute int
	tokens    float64
	last      time.Time
}

// NewLimiter returns a limiter of perMinute calls a minute; zero or less is no
// limit. now is the clock, which tests replace.
func NewLimiter(perMinute int, now func() time.Time) *Limiter {
	return &Limiter{now: now, perMinute: perMinute, tokens: float64(perMinute), last: now()}
}

// Allow takes a token, or refuses the call.
func (l *Limiter) Allow() error {
	if l.perMinute <= 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if elapsed := now.Sub(l.last); elapsed > 0 {
		l.tokens = min(float64(l.perMinute), l.tokens+elapsed.Minutes()*float64(l.perMinute))
		l.last = now
	}
	if l.tokens < 1 {
		return &Error{Code: CodeQuota, Rule: "max_mutations_per_minute", Message: fmt.Sprintf("more than %d changes a minute: wait a few seconds", l.perMinute)}
	}
	l.tokens--
	return nil
}
