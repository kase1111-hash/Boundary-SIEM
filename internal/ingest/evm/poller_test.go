package evm

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"boundary-siem/internal/queue"
)

func TestBlockTimestamp(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()

	tests := []struct {
		name string
		sec  uint64
		want time.Time
	}{
		{name: "zero", sec: 0, want: epoch},
		{name: "typical block time", sec: 1700000000, want: time.Unix(1700000000, 0).UTC()},
		{name: "latest representable", sec: maxBlockTimestamp, want: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)},
		{name: "past latest representable", sec: maxBlockTimestamp + 1, want: epoch},
		{name: "max int64", sec: math.MaxInt64, want: epoch},
		{name: "just past max int64", sec: math.MaxInt64 + 1, want: epoch},
		{name: "max uint64", sec: math.MaxUint64, want: epoch},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := blockTimestamp(tt.sec)
			if !got.Equal(tt.want) {
				t.Errorf("blockTimestamp(%d) = %v, want %v", tt.sec, got, tt.want)
			}
			if got.Before(epoch) {
				t.Errorf("blockTimestamp(%d) = %v, must never wrap to before the epoch", tt.sec, got)
			}
		})
	}
}

// TestPoller_StopAbortsHungRPC is the regression test for shutdown waiting
// on the EVM poller: an RPC endpoint that never answers held Stop for the
// HTTP client timeout (30s per call), which delayed the queue drain past the
// orchestrator's kill deadline.
func TestPoller_StopAbortsHungRPC(t *testing.T) {
	requested := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	p := NewPoller(Config{
		Enabled:      true,
		PollInterval: 10 * time.Millisecond,
		StartBlock:   "latest", // resolving it calls the hung endpoint
		Chains:       []ChainConfig{{Name: "test", ChainID: 1, RPCURL: srv.URL, Enabled: true}},
	}, queue.NewRingBuffer(10))
	p.Start(context.Background())

	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("poller never called the RPC endpoint")
	}

	stopped := make(chan struct{})
	start := time.Now()
	go func() {
		p.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not return while an RPC call hung")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Stop took %v with a hung RPC endpoint", elapsed)
	}
	p.Stop() // idempotent
}

// fakeChain is a JSON-RPC endpoint with one new block, holding one
// transfer, per eth_blockNumber call.
func fakeChain(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	head := uint64(100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var result any
		mu.Lock()
		switch req.Method {
		case "eth_blockNumber":
			head++
			result = fmt.Sprintf("0x%x", head)
		case "eth_getBlockByNumber":
			result = map[string]any{
				"number": req.Params[0], "hash": "0xb10c", "timestamp": "0x6553f100",
				"gasUsed": "0x5208", "gasLimit": "0x1c9c380",
				"transactions": []map[string]any{{
					"hash": "0x7a", "from": "0xA1", "to": "0xB2", "value": "0xde0b6b3a7640000",
					"gas": "0x5208", "gasPrice": "0x1", "input": "0x", "nonce": "0x1",
				}},
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// E2E round 3: EVM events were stored under the tenant "evm". Search covers
// the default tenant only, so the chain's events never showed up and an alert
// on them pointed to events GET /v1/events/{id} answered 404 for. They carry
// the configured tenant, like HTTP and CEF events.
func TestPoller_EventsCarryTheConfiguredTenant(t *testing.T) {
	for _, tt := range []struct{ configured, want string }{
		{"", DefaultTenantID},
		{"acme", "acme"},
	} {
		t.Run("tenant="+tt.want, func(t *testing.T) {
			srv := fakeChain(t)
			q := queue.NewRingBuffer(100)
			p := NewPoller(Config{
				Enabled:      true,
				PollInterval: 10 * time.Millisecond,
				TenantID:     tt.configured,
				Chains:       []ChainConfig{{Name: "testnet", ChainID: 31337, RPCURL: srv.URL, Enabled: true}},
			}, q)
			p.Start(context.Background())
			defer p.Stop()

			deadline := time.Now().Add(5 * time.Second)
			seen := map[string]bool{}
			for len(seen) < 2 && time.Now().Before(deadline) {
				event, err := q.Pop()
				if err != nil {
					time.Sleep(5 * time.Millisecond)
					continue
				}
				seen[event.Action] = true
				if event.TenantID != tt.want {
					t.Fatalf("%s event tenant = %q, want %q", event.Action, event.TenantID, tt.want)
				}
			}
			if !seen["evm.block.mined"] || !seen["evm.transaction"] {
				t.Fatalf("events seen = %v, want a block and a transaction", seen)
			}
		})
	}
}
