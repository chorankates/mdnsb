// mdnsb is a terminal browser for mDNS / DNS-SD services on the local network.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/chorankates/mdnsb/internal/mdns"
	"github.com/chorankates/mdnsb/internal/tree"
	"github.com/chorankates/mdnsb/internal/ui"
)

func main() {
	var (
		group  = flag.String("g", "host", "initial grouping: "+strings.Join(tree.GroupNames(), ", "))
		ifaces = flag.String("i", "", "comma-separated interfaces to browse (default: all)")
		only4  = flag.Bool("4", false, "use IPv4 transport only")
		only6  = flag.Bool("6", false, "use IPv6 transport only")
		list   = flag.Bool("list", false, "no TUI: browse for -wait, print what was found, and exit")
		asJSON = flag.Bool("json", false, "like -list, but print JSON")
		wait   = flag.Duration("wait", 3*time.Second, "how long -list/-json browse before printing")
	)
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: mdnsb [flags]\n\nBrowse mDNS / DNS-SD services on the local network.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	by, err := tree.ParseGroupBy(*group)
	if err != nil {
		fatal(err)
	}
	if *only4 && *only6 {
		fatal(fmt.Errorf("-4 and -6 are mutually exclusive"))
	}
	opts := mdns.Options{NoIPv4: *only6, NoIPv6: *only4}
	for _, n := range strings.Split(*ifaces, ",") {
		if n = strings.TrimSpace(n); n != "" {
			opts.Interfaces = append(opts.Interfaces, n)
		}
	}

	b, err := mdns.New(opts)
	if err != nil {
		fatal(err)
	}
	defer b.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go b.Run(ctx)

	if *list || *asJSON {
		select {
		case <-time.After(*wait):
		case <-ctx.Done():
		}
		if err := dump(b.Services(), by, *asJSON); err != nil {
			fatal(err)
		}
		return
	}
	if err := ui.Run(ctx, b, by); err != nil {
		fatal(err)
	}
}

func dump(svcs []mdns.Service, by tree.GroupBy, asJSON bool) error {
	if asJSON {
		if svcs == nil {
			svcs = []mdns.Service{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(svcs)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, g := range tree.Build(svcs, tree.Options{By: by}) {
		hint := ""
		if g.Hint != "" {
			hint = "  (" + g.Hint + ")"
		}
		fmt.Fprintf(w, "%s%s\n", g.Label, hint)
		for _, s := range g.Services {
			host, port := s.Host, fmt.Sprint(s.Port)
			if !s.Resolved {
				host, port = "?", "?"
			}
			addrs := make([]string, len(s.Addrs))
			for i, a := range s.Addrs {
				addrs[i] = a.String()
			}
			gone := ""
			if s.Gone {
				gone = "\t(gone)"
			}
			fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s%s\n", s.Instance, s.Type, host, port, strings.Join(addrs, ","), gone)
		}
	}
	return w.Flush()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "mdnsb:", err)
	os.Exit(1)
}
