// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// dialFunc is a Dialer.
type dialFunc func(ctx context.Context, addr ServerAddress) (Session, error)

func (f dialFunc) Dial(ctx context.Context, addr ServerAddress) (Session, error) { return f(ctx, addr) }

// waitContext tells when something waits for its end.
type waitContext struct {
	context.Context
	waits chan struct{}
}

func (c waitContext) Done() <-chan struct{} {
	c.waits <- struct{}{}
	return c.Context.Done()
}

// TestPoolOtherCaller: a caller that waits for the dial of another one dials
// itself when that failed because the context of the other ended, and gets the
// error of the dial otherwise.
func TestPoolOtherCaller(t *testing.T) {
	t.Parallel()
	addr := ServerAddress{Address: "opc.tcp://ac:4840"}
	refused := errors.New("refused")
	for _, tc := range []struct {
		name  string
		ended bool // the context of the first caller
		want  error
		dials int
	}{
		{"context ended", true, nil, 2},
		{"refused", false, refused, 1},
	} {
		first, cancel := context.WithCancel(context.Background())
		second := waitContext{context.Background(), make(chan struct{}, 4)}
		got := make(chan error, 1)
		dials := 0
		var p *pool
		p = newPool(dialFunc(func(ctx context.Context, _ ServerAddress) (Session, error) {
			dials++
			if dials > 1 {
				return offlineSession{}, nil
			}
			go func() {
				_, err := p.get(second, addr)
				got <- err
			}()
			<-second.waits // the second caller waits for this dial
			if tc.ended {
				cancel()
				return nil, ctx.Err()
			}
			return nil, refused
		}))
		_, err := p.get(first, addr)
		require.Error(t, err, tc.name)
		require.Equal(t, tc.want, <-got, tc.name)
		require.Equal(t, tc.dials, dials, tc.name)
		cancel()
	}
}

// TestPoolClosed: a closed pool gives no session, also when it is closed during
// the dial, and a caller does not wait for the dial of another one beyond its
// own context.
func TestPoolClosed(t *testing.T) {
	t.Parallel()
	addr := ServerAddress{Address: "opc.tcp://ac:4840"}
	ctx := context.Background()
	ended, cancel := context.WithCancel(ctx)
	cancel()
	var p *pool
	p = newPool(dialFunc(func(context.Context, ServerAddress) (Session, error) {
		_, err := p.get(ended, addr)
		require.ErrorIs(t, err, context.Canceled)
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		return offlineSession{}, nil
	}))
	for range 2 {
		_, err := p.get(ctx, addr)
		require.ErrorIs(t, err, ua.StatusBadShutdown)
	}
}
