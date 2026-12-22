// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"log/slog"
	"testing"

	"github.com/burrowscope/burrowscope/edition"
)

// The update check asks the edition's own downloads host: the free
// edition's by default, Pro's own (edition.Downloads).
func TestUpdateCheckAsksTheEditionsHost(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	for _, tc := range []struct {
		ed   edition.Edition
		want string
	}{
		{edition.Free(), "https://downloads.burrowscope.com/free/latest/VERSION"},
		{edition.Edition{Name: "Pro", Downloads: "https://downloads-pro.burrowscope.com/"}, "https://downloads-pro.burrowscope.com/pro/latest/VERSION"},
	} {
		c := startUpdateCheck(t.Context(), tc.ed, false, nil, log)
		if got := c.URL(); got != tc.want {
			t.Errorf("%s: asks %s, want %s", tc.ed.Name, got, tc.want)
		}
	}
}
