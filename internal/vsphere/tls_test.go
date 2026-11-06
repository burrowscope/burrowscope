// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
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
