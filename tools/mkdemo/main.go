// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

// Command mkdemo builds the static demo site of the free edition (see the
// demosite package). Run it with `make demo-site`.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/burrowscope/burrowscope/demosite"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// run is main without the exit, so tests can drive it.
func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	out := flags.String("out", "dist/demo-site", "output directory (replaced)")
	link := flags.String("link", "https://github.com/burrowscope/burrowscope", "where the banner's \"Get BurrowScope\" link points (https)")
	proDemo := flags.String("pro-demo", "", "where the Pro demo is, relative to this one (e.g. pro/) or https; shows a Free | Pro switch in the banner")
	serve := flags.String("serve", "", "after building, serve the site on this loopback address (e.g. 127.0.0.1:7650)")
	_ = flags.Parse(args) // ExitOnError: it exits rather than return an error

	o := demosite.Options{Out: *out, Link: *link}
	if *proDemo != "" {
		o.Switch = &demosite.Switch{Free: "./", Pro: *proDemo, Current: "free"}
	}
	sum, err := demosite.Build(o)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "demo site: %s (%d views, data %d KB)\n", *out, sum.Views, sum.Bytes>>10)
	if *serve != "" {
		return serveSite(*out, *serve, stdout)
	}
	return nil
}

// serveSite serves the built site for a local look. Browsers won't run it
// from file:// (module scripts and fetch are blocked there).
func serveSite(dir, addr string, stdout io.Writer) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("-serve needs a loopback address such as 127.0.0.1:7650, got %q", addr)
	}
	_, _ = fmt.Fprintf(stdout, "serving it at http://%s/ (Ctrl+C to stop)\n", addr)
	srv := &http.Server{Addr: addr, Handler: http.FileServer(http.Dir(dir)), ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}
