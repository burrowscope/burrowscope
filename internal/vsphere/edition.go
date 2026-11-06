// SPDX-FileCopyrightText: 2026 Brandon Honeycutt
// SPDX-License-Identifier: FSL-1.1-ALv2

package vsphere

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/burrowscope/burrowscope/edition"
	"github.com/burrowscope/burrowscope/inventory"
)

// Open signs in like the connect form does (address, username and
// fingerprint checked first; certificate verified or pinned) and returns
// the session as an edition.Session. Input the user can fix comes back as
// edition.InputError.
func Open(ctx context.Context, cred edition.Credentials, log *slog.Logger) (edition.Session, error) {
	if _, err := ParseServer(cred.Server); err != nil {
		return nil, edition.InputError{Err: err}
	}
	if strings.TrimSpace(cred.Username) == "" {
		return nil, edition.InputError{Err: errors.New("username is required")}
	}
	if _, err := ParseFingerprint(cred.Fingerprint); err != nil {
		return nil, edition.InputError{Err: err}
	}
	sess, err := Connect(ctx, Credentials{
		Server: cred.Server, Username: strings.TrimSpace(cred.Username), Password: cred.Password, Fingerprint: cred.Fingerprint,
	})
	if err != nil {
		return nil, err
	}
	return editionSession{sess: sess, log: log}, nil
}

// Certificate gives an untrusted certificate to edition.UntrustedCertificate.
func (e *UntrustedCertError) Certificate() edition.Certificate {
	return edition.Certificate{Host: e.Host, Fingerprint: e.Fingerprint, Subject: e.Subject, Issuer: e.Issuer, NotAfter: e.NotAfter, Changed: e.Changed}
}

// editionSession is a Session as an edition.Session.
type editionSession struct {
	sess *Session
	log  *slog.Logger
}

func (s editionSession) Server() string { return s.sess.Server() }

func (s editionSession) Logout(ctx context.Context) error { return s.sess.Logout(ctx) }

func (s editionSession) Scan(ctx context.Context) (*inventory.Inventory, func(context.Context, *inventory.Inventory) *inventory.Inventory, error) {
	inv, files, err := s.sess.Collect(ctx, s.log)
	if err != nil {
		return nil, nil, err
	}
	if files == nil {
		return inv, nil, nil
	}
	return inv, files.Run, nil
}
