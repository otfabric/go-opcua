package opcua_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// A client with message security needs the certificate of the server to open
// the channel. Without it, the error names the options that give it.
func TestClientNoServerCertificate(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	l, err := uacp.Listen(ctx, "opc.tcp://127.0.0.1:0", nil)
	require.NoError(t, err)
	done := make(chan struct{})
	cleanup.Register(t, func() {
		cancel()
		_ = l.Close()
		<-done
	})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			if c, err := l.Accept(ctx); err == nil {
				_ = c.Close()
			}
		}
	}()

	for _, mode := range []ua.MessageSecurityMode{ua.MessageSecurityModeSign, ua.MessageSecurityModeSignAndEncrypt} {
		for name, trust := range map[string]opcua.Option{
			"Trust":    opcua.TrustedCertificates(),
			"Insecure": opcua.InsecureSkipVerify(),
		} {
			t.Run(mode.String()+name, func(t *testing.T) {
				c, err := opcua.NewClient("opc.tcp://"+l.Addr().String(), trust,
					opcua.SecurityPolicy("Basic256Sha256"), opcua.SecurityMode(mode), opcua.AutoReconnect(false))
				require.NoError(t, err)
				err = c.Connect(ctx)
				require.ErrorIs(t, err, errors.ErrNoCertificate)
				require.ErrorContains(t, err, "SecurityFromEndpoint")
				require.ErrorContains(t, err, "RemoteCertificate")
			})
		}
	}
}
