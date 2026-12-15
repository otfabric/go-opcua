// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/stretchr/testify/require"
)

// A run waits for the SKS step of another only as long as its context
// allows: the pull step fails the run, the push step returns the error and
// the remove step leaves the records for a later run.
func TestSKSStepWaitsWithContext(t *testing.T) {
	t.Parallel()
	m := offlineManager(t, Options{})
	m.opts.SecurityKeyServer = &LocalSKS{KeyService: security.NewKeyService()}
	require.NoError(t, m.sksStep.acquire(context.Background()))
	defer m.sksStep.release()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	conf := &uafx.ConnectionConfigurationSetConf{SecurityKeyServer: &uafx.SecurityKeyServerAddressConf{
		SecurityGroups: []*ua.SecurityGroupDataType{testGroup()},
	}}
	x := &run{m: m, cfg: &Config{conf: conf}}
	require.False(t, x.configureSKS(ctx))
	require.ErrorIs(t, x.addPush(ctx, conf.SecurityKeyServer), context.DeadlineExceeded)
	x.removeSKS(ctx) // returns
}
