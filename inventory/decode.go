// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package inventory

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// MaxNested bounds the elements of the lists inside a scan's objects (a
// VM's disks, NICs and their IPs, snapshots, partitions; a host's NICs,
// HBAs and paths; a datastore's hosts; ...) and of notCollected and its
// reasons, all together: about 25 per VM at MaxVMs.
const MaxNested = 5_000_000

// maxValueBytes bounds each value read from a scan, as JSON: one object
// of a list (a VM with all its disks is a few KiB, with thousands still
// under 1 MiB), one of the other members, one key. It is checked while
// reading, so the decoder never buffers more than about twice this for
// one value, however large the file.
const maxValueBytes = 16 << 20

// lists are the scan's object lists.
var lists = []string{"vms", "hosts", "clusters", "sources", "resourcePools",
	"datastores", "dvSwitches", "dvPortGroups", "licenses", "files", "filesUnlisted"}

// listOf is the list a key names, matched as encoding/json and object
// match keys (strings.EqualFold, so "fileſ" is "files"), or "".
func listOf(key string) string {
	for _, l := range lists {
		if strings.EqualFold(key, l) {
			return l
		}
	}
	return ""
}

// maxMembers bounds the members of a scan's top-level object, a few times
// the ~20 it has. Each member that isn't a list is decoded on its own, so
// millions of tiny repeated or unknown members would cost minutes of CPU.
const maxMembers = 64

var (
	errNotScan = errors.New("not a scan: expected a JSON object")
	errNotList = errors.New("not a scan: expected a JSON array")
)

// Decode reads a saved scan from r, which is untrusted, and checks it
// (Check). Every reader of scan files uses it.
//
// JSON is much smaller than what it decodes to (an empty VM is 3 bytes of
// JSON and ~800 bytes of memory), so checking the caps after decoding
// would come too late: a 256 MiB file would take tens of GB first. Decode
// enforces them while it reads. The object lists are read one object at a
// time and decoding stops with ErrTooLarge as soon as one is over its cap,
// and each object's lists are counted against MaxNested before the object
// is decoded. Memory is thus bounded by the caps, whatever the file.
//
// Strings cost what they take in the file, so the reader bounds the bytes
// (MaxScanBytes); one value over maxValueBytes is refused with ErrTooLarge
// while it is read, so no single string or object is buffered in full.
//
// It accepts what json.Decoder.Decode into an Inventory accepts, with the
// same result (values over maxValueBytes aside). Read and JSON errors are
// returned as they are.
func Decode(r io.Reader) (*Inventory, error) {
	lr := &valueLimit{r: r}
	d := &decoder{dec: json.NewDecoder(lr), lr: lr}
	inv := new(Inventory)
	if err := d.object(inv); err != nil {
		return nil, err
	}
	if err := inv.Check(); err != nil {
		return nil, err
	}
	return inv, nil
}

type decoder struct {
	dec    *json.Decoder
	lr     *valueLimit
	raw    json.RawMessage // reused for each value read
	nested int             // elements counted against MaxNested
}

// valueLimit is the decoder's reader. It fails with ErrTooLarge once more
// than maxValueBytes past where the current value started (next) have been
// read. The decoder reads ahead by at most what it has buffered, which
// this bounds too.
type valueLimit struct {
	r     io.Reader
	read  int64 // bytes read so far
	limit int64 // read may not pass this
}

func (l *valueLimit) Read(p []byte) (int, error) {
	if l.read >= l.limit {
		return 0, ErrTooLarge
	}
	if rest := l.limit - l.read; int64(len(p)) > rest {
		p = p[:rest]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

// next starts a value (or a token): it may take up to maxValueBytes more.
func (d *decoder) next() { d.lr.limit = d.lr.read + maxValueBytes }

// object decodes the scan's top-level object into inv.
func (d *decoder) object(inv *Inventory) error {
	d.next()
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	if tok == nil { // null leaves the scan empty, as json.Decoder does
		return nil
	}
	if tok != json.Delim('{') {
		return errNotScan
	}
	other := func() int {
		return len(inv.ResourcePools) + len(inv.Datastores) + len(inv.DVSwitches) + len(inv.DVPortGroups) + len(inv.Licenses) + len(inv.Files) + len(inv.FilesUnlisted)
	}
	listSeen := map[string]bool{}
	for members := 0; ; members++ {
		if d.next(); !d.dec.More() {
			break
		}
		if members == maxMembers {
			return ErrTooLarge
		}
		tok, err := d.dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string) // always a string inside an object
		if l := listOf(key); l != "" {
			// A list given twice, under any spelling that matches it, would
			// be read again in full each time: 64 times the caps' worth of
			// work.
			if listSeen[l] {
				return ErrTooLarge
			}
			listSeen[l] = true
		}
		// encoding/json matches keys case-insensitively, so this does too.
		is := func(name string) bool { return strings.EqualFold(key, name) }
		switch {
		case is("vms"):
			err = list(d, &inv.VMs, func() bool { return len(inv.VMs) >= MaxVMs })
		case is("hosts"):
			err = list(d, &inv.Hosts, func() bool { return len(inv.Hosts) >= MaxHosts })
		case is("clusters"):
			err = list(d, &inv.Clusters, func() bool { return len(inv.Clusters) >= MaxClusters })
		case is("sources"):
			err = list(d, &inv.Sources, func() bool { return len(inv.Sources) >= MaxSources })
		case is("resourcePools"):
			err = list(d, &inv.ResourcePools, func() bool { return other() >= MaxOther })
		case is("datastores"):
			err = list(d, &inv.Datastores, func() bool { return other() >= MaxOther })
		case is("dvSwitches"):
			err = list(d, &inv.DVSwitches, func() bool { return other() >= MaxOther })
		case is("dvPortGroups"):
			err = list(d, &inv.DVPortGroups, func() bool { return other() >= MaxOther })
		case is("licenses"):
			err = list(d, &inv.Licenses, func() bool { return other() >= MaxOther })
		case is("files"):
			err = list(d, &inv.Files, func() bool { return other() >= MaxOther })
		case is("filesUnlisted"):
			err = list(d, &inv.FilesUnlisted, func() bool { return other() >= MaxOther })
		default:
			err = d.member(inv, key)
		}
		if err != nil {
			return err
		}
	}
	d.next()
	_, err = d.dec.Token() // '}'
	return err
}

// member decodes one of the scan's small members (schemaVersion, source,
// notCollected, ...; unknown ones are skipped) the way json.Unmarshal
// would. notCollected's names and its reasons count against MaxNested.
func (d *decoder) member(inv *Inventory, key string) error {
	d.next()
	if err := d.dec.Decode(&d.raw); err != nil {
		return err
	}
	if err := d.spend(d.raw, true); err != nil {
		return err
	}
	k, err := json.Marshal(key)
	if err != nil {
		return err
	}
	obj := make([]byte, 0, len(k)+len(d.raw)+3)
	obj = append(append(append(append(append(obj, '{'), k...), ':'), d.raw...), '}')
	return json.Unmarshal(obj, inv)
}

// list decodes a JSON array (or null) into *dst one element at a time,
// stopping with ErrTooLarge when full reports the list at its cap and
// another element follows. A repeated key replaces the list.
func list[T any](d *decoder, dst *[]T, full func() bool) error {
	d.next()
	tok, err := d.dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		*dst = nil
		return nil
	}
	if tok != json.Delim('[') {
		return errNotList
	}
	*dst = []T{}
	for d.next(); d.dec.More(); d.next() {
		if full() {
			return ErrTooLarge
		}
		if err := d.dec.Decode(&d.raw); err != nil {
			return err
		}
		if err := d.spend(d.raw, false); err != nil {
			return err
		}
		var v T
		if err := json.Unmarshal(d.raw, &v); err != nil {
			return err
		}
		*dst = append(*dst, v)
	}
	d.next()
	_, err = d.dec.Token() // ']'
	return err
}

// spend counts the elements of the arrays in raw (and with members, the
// members of its objects, for maps) against MaxNested, before raw is
// decoded into anything larger.
func (d *decoder) spend(raw []byte, members bool) error {
	d.nested += countElems(raw, members)
	if d.nested > MaxNested {
		return ErrTooLarge
	}
	return nil
}

// countElems counts the elements of every array in data, a valid JSON
// value, at any depth; with members, object members too. Struct fields
// aren't counted by default: they cost nothing beyond their struct, while
// each array element (or map entry) is a new allocation.
func countElems(data []byte, members bool) int {
	var open []byte // the containers we are in, innermost last
	counts := func() bool {
		top := open[len(open)-1]
		return top == '[' || members && top == '{'
	}
	n, first, inStr, esc := 0, false, false, false
	for _, c := range data {
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		}
		// The first thing after '[' or '{' is its first element, unless
		// the container is empty; the others each follow a comma.
		if first {
			first = false
			if c != ']' && c != '}' && counts() {
				n++
			}
		}
		switch c {
		case '"':
			inStr = true
		case '[', '{':
			open = append(open, c)
			first = true
		case ']', '}':
			open = open[:len(open)-1]
		case ',':
			if counts() {
				n++
			}
		}
	}
	return n
}
