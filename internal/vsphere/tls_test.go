// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vmware/govmomi/simulator"
)

func TestParseFingerprint(t *testing.T) {
	canon := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	for _, in := range []string{canon, strings.ToLower(canon), strings.Repeat("ab", 32), "  " + canon + " "} {
		if got, err := ParseFingerprint(in); err != nil || got != canon {
			t.Errorf("ParseFingerprint(%q) = %q, %v; want %q", in, got, err, canon)
		}
	}
	if got, err := ParseFingerprint(""); got != "" || err != nil {
		t.Errorf("empty: %q, %v", got, err)
	}
	sha1 := strings.TrimSuffix(strings.Repeat("AB:", 20), ":") // SHA-1 thumbprints are not accepted
	for _, in := range []string{sha1, canon + ":AB", "zz" + canon[2:], "AB-CD", canon[:len(canon)-1]} {
		if _, err := ParseFingerprint(in); !errors.Is(err, ErrInvalidFingerprint) {
			t.Errorf("ParseFingerprint(%q) accepted", in)
		}
	}
}

func TestConnectPinsUntrustedCertificate(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	model.Service.TLS = new(tls.Config)
	srv := model.Service.NewServer()
	defer srv.Close()
	ctx := context.Background()
	want := Fingerprint(srv.Certificate())
	cred := Credentials{Server: srv.URL.Host, Username: "user", Password: "pass"}

	// Not pinned: refused, with the presented certificate's details.
	_, err := Connect(ctx, cred)
	var ue *UntrustedCertError
	if !errors.As(err, &ue) || ue.Fingerprint != want || ue.Changed || ue.Subject == "" {
		t.Fatalf("unpinned: %v (%+v)", err, ue)
	}

	// Pinned to another certificate: refused and flagged as changed.
	cred.Fingerprint = strings.Repeat("00", 32)
	_, err = Connect(ctx, cred)
	if !errors.As(err, &ue) || !ue.Changed || ue.Fingerprint != want {
		t.Fatalf("wrong pin: %v (%+v)", err, ue)
	}

	// Pinned to this certificate, in any accepted spelling: connects.
	cred.Fingerprint = strings.ToLower(strings.ReplaceAll(want, ":", ""))
	s, err := Connect(ctx, cred)
	if err != nil {
		t.Fatalf("pinned: %v", err)
	}
	_ = s.Logout(ctx)
}

func TestConnectFollowsNoRedirect(t *testing.T) {
	// A trusted vCenter (pinned) redirects the SDK elsewhere, to a server
	// with a certificate the pin also accepts: the client must not follow.
	// A 302 (Go follows it as a GET, with the session cookie); a 307 isn't
	// followed anyway, as govmomi's request body can't be sent again.
	var reached atomic.Bool
	elsewhere := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer elsewhere.Close()
	vc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+elsewhere.Listener.Addr().String()+"/sdk", http.StatusFound)
	}))
	defer vc.Close()
	elsewhere.TLS = &tls.Config{Certificates: vc.TLS.Certificates}
	elsewhere.StartTLS()
	pin := Fingerprint(vc.Certificate())
	_, err := Connect(context.Background(), Credentials{Server: strings.TrimPrefix(vc.URL, "https://"), Username: "user", Password: "pass", Fingerprint: pin})
	if err == nil {
		t.Fatal("connected through a redirect")
	}
	if reached.Load() {
		t.Error("the redirect was followed")
	}
}
