// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package edition

import (
	"errors"
	"fmt"
	"testing"
)

func TestFree(t *testing.T) {
	if e := Free(); e.Name != "Free" {
		t.Errorf("Free() = %+v", e)
	}
}

func TestInputError(t *testing.T) {
	cause := errors.New("bad server address")
	err := fmt.Errorf("connect: %w", InputError{Err: cause})
	var ie InputError
	if !errors.As(err, &ie) || ie.Error() != "bad server address" || !errors.Is(err, cause) {
		t.Errorf("InputError does not wrap its cause: %v", err)
	}
}

type certError struct{ c Certificate }

func (e certError) Error() string            { return "certificate not trusted" }
func (e certError) Certificate() Certificate { return e.c }

func TestUntrustedCertificate(t *testing.T) {
	want := Certificate{Host: "vc.example", Fingerprint: "AB:CD", Changed: true}
	if c, ok := UntrustedCertificate(fmt.Errorf("connect: %w", certError{want})); !ok || c != want {
		t.Errorf("wrapped certificate error: %+v, %v", c, ok)
	}
	for _, err := range []error{nil, errors.New("connection refused")} {
		if c, ok := UntrustedCertificate(err); ok || c != (Certificate{}) {
			t.Errorf("%v: %+v, %v", err, c, ok)
		}
	}
}
