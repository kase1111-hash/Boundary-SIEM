package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"boundary-siem/internal/config"
	"boundary-siem/internal/schema"
)

// E2E round 3: the EVM poller stored its events under the tenant "evm"
// while search, GET /v1/events/{id} and the other transports use
// ingest.cef.normalizer.default_tenant_id: 60 stored chain events gave 0
// search hits, and alerts on them pointed to events nobody could open.
func TestEVMEventsUseTheConfiguredTenant(t *testing.T) {
	var mu sync.Mutex
	head := uint64(7000)
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			result = map[string]any{"number": req.Params[0], "hash": "0xb10c", "timestamp": "0x6553f100"}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(chain.Close)

	cfg := testConfig(t)
	cfg.Ingest.CEF.Normalizer.DefaultTenantID = "acme"
	cfg.Ingest.EVM = config.EVMConfig{
		Enabled:      true,
		PollInterval: 10 * time.Millisecond,
		Chains:       []config.EVMChainConfig{{Name: "testnet", ChainID: 31337, RPCURL: chain.URL, Enabled: true}},
	}
	store := newMemStore()
	startApp(t, cfg, store)

	var block *schema.Event
	waitFor(t, "an EVM block event in storage", func() bool {
		block = store.find(func(e *schema.Event) bool { return e.Action == "evm.block.mined" })
		return block != nil
	})
	if block.TenantID != "acme" {
		t.Errorf("EVM event tenant = %q, want the configured default tenant %q", block.TenantID, "acme")
	}
}
