// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"
)

// ErrInvalidFingerprint is returned for a pinned fingerprint that is not a
// SHA-256 hash in hex.
var ErrInvalidFingerprint = errors.New("certificate fingerprint must be a SHA-256 hash in hex (64 digits, colons optional)")

// UntrustedCertError means the server's certificate is not trusted by this
// computer and does not match the pinned fingerprint (if any). It carries
// the certificate's details so the user can decide whether to pin it.
type UntrustedCertError struct {
	Host        string
	Fingerprint string // SHA-256 of the leaf certificate, "AB:CD:..."
	Subject     string
	Issuer      string
	NotAfter    time.Time
	// Changed is true when a different certificate was pinned: the server's
	// certificate was replaced, or someone is intercepting the connection.
	Changed bool
	Reason  error // why normal verification failed
}

func (e *UntrustedCertError) Error() string {
	if e.Changed {
		return "the certificate of " + e.Host + " does not match the one you trusted (SHA-256 " + e.Fingerprint + ")"
	}
	return "the certificate of " + e.Host + " is not trusted by this computer: " + e.Reason.Error()
}

func (e *UntrustedCertError) Unwrap() error { return e.Reason }

// Fingerprint is the SHA-256 fingerprint of a certificate as uppercase hex
// pairs separated by colons, the form vCenter and browsers show.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return formatFingerprint(sum[:])
}

func formatFingerprint(b []byte) string {
	pairs := make([]string, len(b))
	for i, x := range b {
		pairs[i] = strings.ToUpper(hex.EncodeToString([]byte{x}))
	}
	return strings.Join(pairs, ":")
}

// ParseFingerprint accepts a SHA-256 fingerprint in hex, with or without
// colons, in either case, and returns it in Fingerprint's form. An empty
// string means nothing is pinned.
func ParseFingerprint(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	if err != nil || len(b) != sha256.Size {
		return "", ErrInvalidFingerprint
	}
	return formatFingerprint(b), nil
}

// pinnedDialer verifies the server like any HTTPS client (system roots,
// host name, expiry). If that fails, the connection is still accepted when
// the leaf certificate is exactly the one pinned by SHA-256 fingerprint:
// that is how self-signed lab certificates are trusted without turning
// verification off. Anything else fails with *UntrustedCertError, built
// from this same handshake, so the fingerprint shown is the one presented.
func pinnedDialer(pin string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		d := tls.Dialer{Config: &tls.Config{
			ServerName: host,
			// Verification is done in VerifyConnection below, which runs
			// during the handshake: nothing is sent before it passes.
			InsecureSkipVerify: true, // #nosec G402 -- verified in VerifyConnection
			VerifyConnection:   func(cs tls.ConnectionState) error { return verifyPinned(cs, host, pin) },
		}}
		return d.DialContext(ctx, network, addr)
	}
}

// verifyRoots is the trust store for verifyPinned; nil means the system's.
// Tests set their own CA, as they cannot add one to the system's.
var verifyRoots *x509.CertPool

func verifyPinned(cs tls.ConnectionState, host, pin string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: verifyRoots})
	if verr == nil {
		return nil
	}
	fp := Fingerprint(leaf)
	if pin != "" && fp == pin {
		return nil
	}
	return &UntrustedCertError{
		Host: host, Fingerprint: fp, Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		NotAfter: leaf.NotAfter, Changed: pin != "", Reason: verr,
	}
}
