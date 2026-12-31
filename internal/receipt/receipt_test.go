// SPDX-License-Identifier: MIT

package receipt

import (
	"context"
	"errors"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestOptions(t *testing.T) {
	t.Parallel()
	none := From(context.Background())
	none.Notify(&ua.PublishResponse{})
	none.MarkSent()
	require.False(t, none.Keeps(ua.StatusBadSubscriptionIDInvalid), "without options")

	var got ua.Response
	o := From(With(context.Background(), Options{
		Received:    func(r ua.Response) { got = r },
		CallerFault: func(s ua.StatusCode) bool { return s == ua.StatusBadSubscriptionIDInvalid },
	}))
	sent := 0
	Options{Sent: func() { sent++ }}.MarkSent()
	require.Equal(t, 1, sent)
	res := &ua.PublishResponse{}
	o.Notify(res)
	require.Same(t, res, got)
	require.True(t, o.Keeps(ua.StatusBadSubscriptionIDInvalid))
	require.False(t, o.Keeps(ua.StatusBadSessionIDInvalid))
	require.False(t, o.Keeps(errors.New("not a status")))
	require.False(t, o.Keeps(nil))
}
