// SPDX-License-Identifier: MIT

package pubsub

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOrdinarySecurityEvent: an admitted action is an ordinary observation;
// the other events are security facts, counted apart when they are lost.
func TestOrdinarySecurityEvent(t *testing.T) {
	require.True(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityActionAdmitted}))
	require.False(t, ordinarySecurityEvent(SecurityEvent{Kind: SecurityActionRefused}))
	require.Zero(t, (&PubSub{}).SecurityFactsDropped())
}

// TestSecurityFactsReserved: with the observer blocked and a flood of
// admitted actions, a refusal is still admitted and delivered, and only the
// admitted actions are lost (OBS-R03).
func TestSecurityFactsReserved(t *testing.T) {
	block, blocked := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var refused int
	obs := SecurityObserverFunc(func(e SecurityEvent) {
		if e.Kind == SecurityApplication {
			close(blocked)
			<-block
		}
		if e.Kind == SecurityActionRefused {
			mu.Lock()
			refused++
			mu.Unlock()
		}
	})
	p := &PubSub{}
	p.opts.securityObserver, p.opts.securityOptions = obs, SecurityObserverOptions{QueueSize: 8}
	p.startSecurityObserver()
	p.ReportSecurityEvent(SecurityEvent{}) // the observer blocks on it
	<-blocked
	for range 100 {
		p.ReportSecurityEvent(SecurityEvent{Kind: SecurityActionAdmitted})
	}
	p.ReportSecurityEvent(SecurityEvent{Kind: SecurityActionRefused})
	require.Zero(t, p.SecurityFactsDropped())
	require.NotZero(t, p.SecurityEventsDropped())
	close(block)
	p.stopSecurityObserver()
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, refused)
}
