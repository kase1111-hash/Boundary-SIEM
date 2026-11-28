package tui

import (
	"strings"
	"testing"
	"time"

	"boundary-siem/internal/tui/api"
	"boundary-siem/internal/tui/scenes"

	tea "github.com/charmbracelet/bubbletea"
)

// E2E round 3: driven in a terminal, Tab to the System tab showed "Loading
// system information..." for 10 seconds (Tab started only the scene's tick,
// while the number keys also fetched its data), and every scene switch left
// the previous scene's refresh loop running, rescheduled as the new scene's:
// after n switches, n+1 loops polled the server.

// runNow runs cmd, and the commands of the batches it produces, and returns
// the messages they produce within d. A scene's tick fires later than that.
func runNow(cmd tea.Cmd, d time.Duration) []tea.Msg {
	out := make(chan tea.Msg, 64)
	var run func(c tea.Cmd)
	run = func(c tea.Cmd) {
		if c == nil {
			return
		}
		go func() {
			msg := c()
			if batch, ok := msg.(tea.BatchMsg); ok {
				for _, sub := range batch {
					run(sub)
				}
				return
			}
			out <- msg
		}()
	}
	run(cmd)

	var msgs []tea.Msg
	timeout := time.After(d)
	for {
		select {
		case msg := <-out:
			msgs = append(msgs, msg)
		case <-timeout:
			return msgs
		}
	}
}

func TestTabFetchesTheSceneItSwitchesTo(t *testing.T) {
	srv := newAuthServer(t, api.DefaultAuthHeader, testAPIKey)
	m := New(srv.URL, api.WithAPIKey(testAPIKey))

	m.Update(keyMsg("tab")) // Events
	_, cmd := m.Update(keyMsg("tab"))
	if m.scene != SceneSystem {
		t.Fatalf("scene after two tabs = %d, want System", m.scene)
	}
	for _, msg := range runNow(cmd, time.Second) {
		m.Update(msg)
	}
	if view := m.system.View(); strings.Contains(view, "Loading system information") {
		t.Errorf("System tab reached with Tab is still loading after 1s (it waited for its 10s tick):\n%s", view)
	}
	if _, ok := srv.headerFor("/metrics"); !ok {
		t.Error("Tab to the System tab did not fetch its data")
	}
}

func TestSceneSwitchesKeepOneRefreshLoop(t *testing.T) {
	m := New("http://localhost:8080")
	// The tick of the loop Init started, delivered after two switches.
	stale := scenes.TickMsg{Scene: "dashboard", Time: time.Now()}
	m.Update(keyMsg("2"))
	m.Update(keyMsg("1"))
	if _, cmd := m.Update(stale); cmd != nil {
		t.Error("a tick of the refresh loop from before the scene switches was rescheduled: every switch adds a polling loop")
	}
	m.Update(keyMsg("tab"))
	if _, cmd := m.Update(scenes.TickMsg{Scene: "dashboard", Time: time.Now(), Loop: m.loop}); cmd != nil {
		t.Error("a dashboard tick was rescheduled while the Events tab is active")
	}

	// The active scene's loop goes on.
	if _, cmd := m.Update(scenes.TickMsg{Scene: "events", Time: time.Now(), Loop: m.loop}); cmd == nil {
		t.Error("the active loop's tick was not rescheduled")
	}
}
