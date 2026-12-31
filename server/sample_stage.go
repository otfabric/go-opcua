// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strconv"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
)

// sampleStageSize is the number of samples that ask the application which
// a subscription may have waiting (one per item at most: an item is not
// sampled again while it is read).
const sampleStageSize = 4096

// sampleRetry is the least time after which an item whose sample a stage
// refused is sampled again.
const sampleRetry = 100 * time.Millisecond

// sampleStage returns the data stage of the subscription, created at first
// use: the samples of its items that ask the application for their value
// (asksApplication) are taken there, in order, so that the sampler, which
// serves every subscription, never waits on the application (callback
// isolation §5.2 rule 13). Each subscription is a resource of its own of
// the data budget, so that one whose application does not answer takes at
// most its share. A stage of a deleted subscription is closed and refuses.
func (s *Subscription) sampleStage(svc *MonitoredItemService) *callback.Stage[itemSample] {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.samples == nil {
		s.samples = callback.NewStage(svc.SubService.srv.callbacks(), callback.Data, "samples "+strconv.FormatUint(uint64(s.ID), 10), sessionKey(s.Session), sampleStageSize,
			func(_ context.Context, p itemSample) { svc.takeSampleSafe(p, "sampling monitored items") })
		if s.authClosed {
			s.samples.Close()
		}
	}
	return s.samples
}

// asksApplication reports whether the sample of item asks code of the
// application for its value: a NameSpace of the application or a value
// function of the application.
func (s *MonitoredItemService) asksApplication(item *MonitoredItem) bool {
	if n := item.keptNode(); n != nil {
		return n.appValue()
	}
	srv := s.SubService.srv
	nid := item.Req.ItemToMonitor.NodeID
	if nid == nil {
		return false
	}
	if sp, err := srv.space(int(nid.Namespace())); err != nil || !ownNamespace(sp) {
		return err == nil
	}
	n := srv.Node(nid)
	return n != nil && n.appValue()
}

// stageSamples hands the samples of ps that ask the application to the
// stages of their subscriptions and returns the others, which the sampler
// takes itself, in the array of ps. A sample a stage refuses (full, or its
// subscription deleted) is not taken: its item is sampled again an interval
// later.
func (s *MonitoredItemService) stageSamples(ps []itemSample) []itemSample {
	own := 0
	var refused []itemSample
	for i := range ps {
		switch p := &ps[i]; {
		case p.item.Sub == nil || !s.asksApplication(p.item):
			if own < i {
				ps[own] = *p
			}
			own++
		case !p.item.Sub.sampleStage(s).Append(*p):
			refused = append(refused, *p)
		}
	}
	if len(refused) > 0 {
		s.Mu.Lock()
		now := time.Now()
		for i := range refused {
			item := refused[i].item
			s.endRead(&refused[i])
			s.resume(item, now.Add(max(item.samplingInterval, sampleRetry)))
		}
		s.Mu.Unlock()
	}
	return ps[:own]
}
