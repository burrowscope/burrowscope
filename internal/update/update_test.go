// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v1.0.1", "v1.0.0", true},
		{"v1.1.0", "v1.0.9", true},
		{"v2.0.0", "v1.99.99", true},
		{"v1.0.10", "v1.0.9", true}, // numbers, not strings
		{"v1.0.0", "v1.0.0", false},
		{"v1.0.0", "v1.0.1", false},
		{"v1.0.0", "v1.0.0-rc.2", true}, // the final release after its candidates
		{"v1.0.0-rc.3", "v1.0.0-rc.2", true},
		{"v1.0.0-rc.2", "v1.0.0", false},
		{"v1.0.1", "v1.0.0-3-gabc1234", false}, // a local build after a tag: not a release
		{"v1.0.1", "v1.0.0-dirty", false},
		{"v9.9.9", "dev", false}, // not a release build: never "older"
		{"v9.9.9", "9806eac-dirty", false},
		{"1.0.1", "v1.0.0", false}, // not a version
		{"v1.0.1\n", "v1.0.0", false},
		{"v1.0.1 <b>", "v1.0.0", false},
		{"v99999.0.0", "v1.0.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
}

// server answers VERSION requests with body, counting them.
func server(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32, *sync.Map) {
	t.Helper()
	var n atomic.Int32
	var seen sync.Map
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		seen.Store("path", r.URL.Path)
		seen.Store("ua", r.Header.Get("User-Agent"))
		seen.Store("cookie", r.Header.Get("Cookie"))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s, &n, &seen
}

func newChecker(base, current string, enabled bool, now func() time.Time, save func(Saved)) *Checker {
	return New(Options{Edition: "free", Current: current, Enabled: enabled, Settable: true, BaseURL: base + "/", Now: now, Save: save})
}

func TestCheckFindsANewerVersion(t *testing.T) {
	s, n, seen := server(t, http.StatusOK, "v1.0.1\n")
	var saved Saved
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	c := newChecker(s.URL, "v1.0.0", true, func() time.Time { return now }, func(v Saved) { saved = v })
	if !c.due() {
		t.Fatal("not due on first use")
	}
	c.check(t.Context())
	st := c.Status()
	if !st.Enabled || !st.Newer || st.Latest != "v1.0.1" || st.Current != "v1.0.0" || saved.Latest != "v1.0.1" || !saved.CheckedAt.Equal(now) {
		t.Fatalf("status %+v, saved %+v", st, saved)
	}
	// Only the edition's VERSION file, and nothing but the version.
	if p, _ := seen.Load("path"); p != "/free/latest/VERSION" {
		t.Errorf("asked for %v", p)
	}
	if ua, _ := seen.Load("ua"); ua != "BurrowScope/v1.0.0" {
		t.Errorf("User-Agent %v", ua)
	}
	if ck, _ := seen.Load("cookie"); ck != "" {
		t.Errorf("sent a cookie: %v", ck)
	}
	if n.Load() != 1 {
		t.Errorf("%d requests", n.Load())
	}
	// Not due again for a week.
	now = now.Add(Interval - time.Minute)
	if c.due() {
		t.Error("due again within a week")
	}
	now = now.Add(time.Minute)
	if !c.due() {
		t.Error("not due after a week")
	}
}

func TestCheckRefusesWhatIsNotAVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"not found":   {http.StatusNotFound, "v9.0.0"},
		"html":        {http.StatusOK, "<html>v9.0.0</html>"},
		"too long":    {http.StatusOK, "v1.0.1" + strings.Repeat(" ", 100)},
		"two lines":   {http.StatusOK, "v1.0.1\nv2.0.0\n"},
		"empty":       {http.StatusOK, ""},
		"no v prefix": {http.StatusOK, "1.0.1"},
	} {
		s, _, _ := server(t, tc.status, tc.body)
		now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		saves := 0
		c := newChecker(s.URL, "v1.0.0", true, func() time.Time { return now }, func(Saved) { saves++ })
		c.check(t.Context())
		if st := c.Status(); st.Latest != "" || st.Newer || saves != 0 {
			t.Errorf("%s: status %+v, %d saves", name, st, saves)
		}
		// A failure retries the next day, not the next hour.
		now = now.Add(retryAfter - time.Minute)
		if c.due() {
			t.Errorf("%s: due again within a day of a failure", name)
		}
		now = now.Add(time.Minute)
		if !c.due() {
			t.Errorf("%s: not due a day after a failure", name)
		}
	}
}

func TestCheckFollowsNoRedirect(t *testing.T) {
	target, hits, _ := server(t, http.StatusOK, "v9.0.0")
	redirect := httptest.NewServer(http.RedirectHandler(target.URL+"/free/latest/VERSION", http.StatusFound))
	t.Cleanup(redirect.Close)
	c := newChecker(redirect.URL, "v1.0.0", true, time.Now, nil)
	c.check(t.Context())
	if st := c.Status(); st.Latest != "" || hits.Load() != 0 {
		t.Errorf("followed a redirect: %+v, %d requests to its target", st, hits.Load())
	}
}

// Off, or a development build: Run sends nothing, ever.
func TestRunSendsNothingWhenOffOrADevelopmentBuild(t *testing.T) {
	for _, tc := range []struct {
		current string
		enabled bool
	}{{"v1.0.0", false}, {"dev", true}, {"9806eac-dirty", true}, {"v1.0.0-10-g9f6ee41-dirty", true}} {
		s, n, _ := server(t, http.StatusOK, "v9.0.0")
		c := newChecker(s.URL, tc.current, tc.enabled, time.Now, nil)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		c.SetEnabled(tc.enabled) // a wake-up, as from the app
		time.Sleep(50 * time.Millisecond)
		cancel()
		<-done
		if n.Load() != 0 {
			t.Errorf("%+v: %d requests", tc, n.Load())
		}
	}
}

// Turning it on checks at once; a saved check from this week is reused.
func TestRunChecksWhenTurnedOnUnlessCheckedThisWeek(t *testing.T) {
	s, n, _ := server(t, http.StatusOK, "v1.0.1")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	c := New(Options{Edition: "free", Current: "v1.0.0", BaseURL: s.URL + "/", Now: func() time.Time { return now },
		Saved: Saved{CheckedAt: now.Add(-24 * time.Hour), Latest: "v1.0.1"}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go c.Run(ctx)
	c.SetEnabled(true)
	time.Sleep(50 * time.Millisecond)
	if n.Load() != 0 || !c.Status().Newer {
		t.Fatalf("checked again a day after the last check: %d requests, %+v", n.Load(), c.Status())
	}
	c2 := newChecker(s.URL, "v1.0.0", false, func() time.Time { return now }, nil)
	go c2.Run(ctx)
	c2.SetEnabled(true)
	deadline := time.Now().Add(2 * time.Second)
	for n.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n.Load() != 1 || !c2.Status().Newer {
		t.Fatalf("turned on, no check: %d requests, %+v", n.Load(), c2.Status())
	}
}

func TestSavedLatestIsCheckedOnLoad(t *testing.T) {
	c := New(Options{Edition: "free", Current: "v1.0.0", Saved: Saved{CheckedAt: time.Now(), Latest: "<script>"}})
	if st := c.Status(); st.Latest != "" || st.Newer {
		t.Errorf("kept a saved latest that isn't a version: %+v", st)
	}
}

func TestAFutureSavedCheckStartsAfresh(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	c := New(Options{Edition: "free", Current: "v1.0.0", Enabled: true, Now: func() time.Time { return now },
		Saved: Saved{CheckedAt: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), Latest: "v1.0.1"}})
	if !c.due() || c.Status().Latest != "" {
		t.Errorf("a check dated 9999 stopped the checks: due %v, %+v", c.due(), c.Status())
	}
}

// Turned off while the request is out: its answer is not kept or saved.
func TestTurnedOffDuringACheckKeepsNothing(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte("v1.0.1"))
	}))
	t.Cleanup(s.Close)
	saves := 0
	c := newChecker(s.URL, "v1.0.0", true, time.Now, func(Saved) { saves++ })
	done := make(chan struct{})
	go func() { c.check(t.Context()); close(done) }()
	time.Sleep(20 * time.Millisecond)
	c.SetEnabled(false)
	close(release)
	<-done
	if st := c.Status(); st.Latest != "" || saves != 0 {
		t.Errorf("kept a check made after turning off: %+v, %d saves", st, saves)
	}
}

func TestStatusSaysWhetherThisBuildChecks(t *testing.T) {
	for v, want := range map[string]bool{"v1.0.0": true, "v1.0.0-rc.2": true, "dev": false, "v1.0.0-3-gabc1234": false} {
		if got := New(Options{Edition: "free", Current: v}).Status().Releasable; got != want {
			t.Errorf("%s: releasable %v", v, got)
		}
	}
}

func TestStatusNamesTheHost(t *testing.T) {
	if h := New(Options{Edition: "free", Current: "v1.0.0"}).Status().Host; h != "downloads.burrowscope.com" {
		t.Errorf("default host %q", h)
	}
	if h := New(Options{Edition: "pro", Current: "v1.0.0", BaseURL: "https://downloads-pro.burrowscope.com/"}).Status().Host; h != "downloads-pro.burrowscope.com" {
		t.Errorf("pro host %q", h)
	}
}
