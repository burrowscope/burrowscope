// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package update is the opt-in weekly check for a newer BurrowScope. Off
// unless the user turns it on (the Help & feedback page, or -update-check):
// then, at most once a week, it asks downloads.burrowscope.com for the
// edition's latest version number (<edition>/latest/VERSION, a few bytes)
// and says when a newer one is out. That request is all it sends: the
// address and the User-Agent carry nothing but BurrowScope's version.
// Only release builds check: a development build never does. The answer is untrusted: only a plain
// vX.Y.Z of a few bytes is accepted.
package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	neturl "net/url"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	// Interval is how often a check runs while turned on.
	Interval = 7 * 24 * time.Hour
	// retryAfter is the wait after a failed check (offline, a proxy).
	retryAfter = 24 * time.Hour
	// maxBody bounds the answer: "v12.345.6789\n" is 13 bytes.
	maxBody = 64
	timeout = 15 * time.Second
	// DownloadsURL is where releases are published.
	DownloadsURL = "https://downloads.burrowscope.com/"
)

// release is a release version: vX.Y.Z, optionally -rc.N. Only a program
// built from a release tag is one: a local build after a tag (git
// describe's v1.0.0-3-gabc1234[-dirty]) or from no tag never checks.
var release = regexp.MustCompile(`^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-rc\.(\d{1,4}))?$`)

// version is a parsed version; rc 0 means a final release, which sorts
// after its release candidates.
type version struct{ major, minor, patch, rc int }

func parse(re *regexp.Regexp, s string) (version, bool) {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	return version{n(m[1]), n(m[2]), n(m[3]), n(m[4])}, true
}

func (v version) less(w version) bool {
	if v.major != w.major {
		return v.major < w.major
	}
	if v.minor != w.minor {
		return v.minor < w.minor
	}
	if v.patch != w.patch {
		return v.patch < w.patch
	}
	// A final release (rc 0) is newer than any of its release candidates.
	switch {
	case v.rc == w.rc:
		return false
	case v.rc == 0:
		return false
	case w.rc == 0:
		return true
	}
	return v.rc < w.rc
}

// ValidLatest says whether s is a version a check may report.
func ValidLatest(s string) bool { _, ok := parse(release, s); return ok }

// Newer says whether latest is a newer release than current. A current
// version that isn't a release build (dev, a bare commit) is never older.
func Newer(latest, current string) bool {
	l, ok := parse(release, latest)
	if !ok {
		return false
	}
	c, ok := parse(release, current)
	return ok && c.less(l)
}

// Releasable says whether current is a release build, which may check.
func Releasable(current string) bool { _, ok := parse(release, current); return ok }

// Saved is what a check leaves behind, kept between runs where possible.
type Saved struct {
	CheckedAt time.Time // the last successful check
	Latest    string    // the version it found
}

// Status is what the app shows.
type Status struct {
	// Enabled: the weekly check is on.
	Enabled bool `json:"enabled"`
	// Settable: the user can turn it on or off in the app (local mode);
	// otherwise -update-check sets it.
	Settable bool `json:"settable"`
	// Latest is the newest version found (empty: none yet), and Newer
	// whether it is newer than this program.
	Latest string `json:"latest,omitempty"`
	Newer  bool   `json:"newer"`
	// Current is this program's version, and Releasable whether it is a
	// release build, the only kind that checks.
	Current    string `json:"current"`
	Releasable bool   `json:"releasable"`
	// Host is the host a check asks (the edition's downloads host).
	Host string `json:"host"`
}

// Checker runs the weekly check while it is enabled.
type Checker struct {
	url, host, current string
	client             *http.Client
	log                *slog.Logger
	now                func() time.Time
	save               func(Saved) // nil: kept in memory only
	settable           bool

	mu      sync.Mutex
	enabled bool
	saved   Saved
	failed  time.Time // the last failed attempt
	wake    chan struct{}
}

// Options configure a Checker.
type Options struct {
	Edition  string // "free" or "pro": the folder under DownloadsURL
	Current  string // this program's version
	Enabled  bool
	Settable bool
	Saved    Saved
	Save     func(Saved)
	Log      *slog.Logger
	// BaseURL is where the edition's releases are (default DownloadsURL;
	// Pro's are on their own host). Tests point it at a test server.
	BaseURL string
	Client  *http.Client
	Now     func() time.Time
}

// New makes a Checker; Run starts it.
func New(o Options) *Checker {
	base := o.BaseURL
	if base == "" {
		base = DownloadsURL
	}
	client := o.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	// The answer must come from the address asked: no redirects.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := o.Now
	if now == nil {
		now = time.Now
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	saved := o.Saved
	// A saved check that isn't one, or one dated in the future (a clock
	// that was wrong, a hand edit), would stop the checks: start afresh.
	if !ValidLatest(saved.Latest) || saved.CheckedAt.After(now()) {
		saved = Saved{}
	}
	host := base
	if u, err := neturl.Parse(base); err == nil && u.Host != "" {
		host = u.Host
	}
	return &Checker{url: base + o.Edition + "/latest/VERSION", host: host, current: o.Current, client: &c, log: log, now: now,
		save: o.Save, settable: o.Settable, enabled: o.Enabled, saved: saved, wake: make(chan struct{}, 1)}
}

// URL is the address a check asks.
func (c *Checker) URL() string { return c.url }

// Status is the check's state for the app.
func (c *Checker) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Status{Enabled: c.enabled, Settable: c.settable, Latest: c.saved.Latest,
		Newer: Newer(c.saved.Latest, c.current), Current: c.current, Releasable: Releasable(c.current), Host: c.host}
}

// SetEnabled turns the weekly check on or off; on, it runs at once if one
// is due.
func (c *Checker) SetEnabled(on bool) {
	c.mu.Lock()
	c.enabled = on
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// due says whether a check should run now.
func (c *Checker) due() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	return c.enabled && Releasable(c.current) &&
		!now.Before(c.saved.CheckedAt.Add(Interval)) && !now.Before(c.failed.Add(retryAfter))
}

// Run checks whenever one is due, until ctx ends: at start, when turned
// on, and then hourly it looks whether a week has passed.
func (c *Checker) Run(ctx context.Context) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		if c.due() {
			c.check(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-c.wake:
		}
	}
}

func (c *Checker) check(ctx context.Context) {
	latest, err := c.fetch(ctx)
	c.mu.Lock()
	if !c.enabled { // turned off while asking: keep nothing
		c.mu.Unlock()
		return
	}
	if err != nil {
		c.failed = c.now()
		c.mu.Unlock()
		if ctx.Err() == nil {
			c.log.Warn("could not check for a newer version (will try again tomorrow)", "err", err)
		}
		return
	}
	c.saved = Saved{CheckedAt: c.now(), Latest: latest}
	saved, newer := c.saved, Newer(latest, c.current)
	c.mu.Unlock()
	if newer {
		c.log.Info("a newer version is available", "latest", latest, "current", c.current)
	} else {
		c.log.Debug("checked for a newer version", "latest", latest)
	}
	if c.save != nil {
		c.save(saved)
	}
}

func (c *Checker) fetch(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "BurrowScope/"+c.current)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s", c.url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxBody {
		return "", errors.New("the answer is too long for a version number")
	}
	v := string(b)
	if n := len(v); n > 0 && v[n-1] == '\n' {
		v = v[:n-1]
	}
	if !ValidLatest(v) {
		return "", fmt.Errorf("the answer %q is not a version number", v)
	}
	return v, nil
}
