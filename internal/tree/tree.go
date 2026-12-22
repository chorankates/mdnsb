// Package tree arranges discovered services into a two-level tree, grouped
// by one of several keys.
package tree

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/chorankates/mdnsb/internal/mdns"
)

// GroupBy selects the top level of the tree.
type GroupBy int

const (
	ByAddress GroupBy = iota
	ByHost
	ByType
	ByInstance
	ByPort
	ByProto
	ByInterface
	numGroupBy
)

var groupNames = [...]string{"address", "host", "type", "instance", "port", "protocol", "interface"}

func (g GroupBy) String() string { return groupNames[g] }

// Next cycles forwards (or backwards) through the groupings.
func (g GroupBy) Next(delta int) GroupBy {
	return GroupBy((int(g) + delta + int(numGroupBy)) % int(numGroupBy))
}

// GroupNames lists the valid grouping names, in cycle order.
func GroupNames() []string { return groupNames[:] }

// ParseGroupBy accepts a grouping name or any unambiguous prefix of one.
func ParseGroupBy(s string) (GroupBy, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	match := -1
	for i, n := range groupNames {
		if n == s {
			return GroupBy(i), nil
		}
		if s != "" && strings.HasPrefix(n, s) {
			if match >= 0 {
				return 0, fmt.Errorf("ambiguous grouping %q", s)
			}
			match = i
		}
	}
	if match < 0 {
		return 0, fmt.Errorf("unknown grouping %q (want one of: %s)", s, strings.Join(groupNames[:], ", "))
	}
	return GroupBy(match), nil
}

// Family filters which addresses are shown.
type Family int

const (
	AnyFamily Family = iota
	IPv4Only
	IPv6Only
)

func (f Family) String() string { return [...]string{"v4+v6", "v4", "v6"}[f] }

// Next cycles through the families.
func (f Family) Next() Family { return (f + 1) % 3 }

// Match reports whether a belongs to the family.
func (f Family) Match(a netip.Addr) bool {
	return f == AnyFamily || (f == IPv4Only) == a.Is4()
}

// Addrs returns the addresses of s that belong to the family.
func (f Family) Addrs(s mdns.Service) []netip.Addr {
	if f == AnyFamily {
		return s.Addrs
	}
	var out []netip.Addr
	for _, a := range s.Addrs {
		if f.Match(a) {
			out = append(out, a)
		}
	}
	return out
}

// Group is one top-level node and the services beneath it.
type Group struct {
	Key      string // stable identity, unique within a grouping
	Label    string
	Hint     string // secondary text, e.g. the hostname for an address
	Services []mdns.Service

	missing bool       // the "(unresolved)" style bucket; sorts last
	addr    netip.Addr // sort key for ByAddress
	num     int        // sort key for ByPort
	hints   map[string]struct{}
}

// Options controls Build.
type Options struct {
	By     GroupBy
	Family Family
	Filter string // case-insensitive substring; empty matches everything
}

// Build groups the services. A service appears under every group it belongs
// to (for example, once per address).
func Build(svcs []mdns.Service, o Options) []Group {
	idx := map[string]*Group{}
	add := func(g Group, s mdns.Service, hint string) {
		p := idx[g.Key]
		if p == nil {
			g.hints = map[string]struct{}{}
			p = &g
			idx[g.Key] = p
		}
		p.Services = append(p.Services, s)
		if hint != "" {
			p.hints[hint] = struct{}{}
		}
	}
	missing := func(label string) Group { return Group{Key: "\x00missing", Label: label, missing: true} }
	filter := strings.ToLower(o.Filter)

	for _, s := range svcs {
		if filter != "" && !Matches(s, filter) {
			continue
		}
		switch o.By {
		case ByAddress:
			addrs := o.Family.Addrs(s)
			if len(addrs) == 0 {
				add(missing("(no address)"), s, "")
			}
			for _, a := range addrs {
				add(Group{Key: a.String(), Label: a.String(), addr: a}, s, s.Host)
			}
		case ByHost:
			if s.Host == "" {
				add(missing("(unresolved)"), s, "")
				break
			}
			hint := ""
			if a := o.Family.Addrs(s); len(a) > 0 {
				hint = a[0].String()
			}
			add(Group{Key: strings.ToLower(s.Host), Label: s.Host}, s, hint)
		case ByType:
			add(Group{Key: s.Type, Label: s.Type}, s, "")
		case ByInstance:
			add(Group{Key: strings.ToLower(s.Instance), Label: s.Instance}, s, s.Host)
		case ByPort:
			if !s.Resolved {
				add(missing("(unresolved)"), s, "")
				break
			}
			p := strconv.Itoa(int(s.Port))
			add(Group{Key: p, Label: p, num: int(s.Port)}, s, "")
		case ByProto:
			add(Group{Key: s.Proto(), Label: s.Proto()}, s, "")
		case ByInterface:
			if len(s.Ifaces) == 0 {
				add(missing("(unknown)"), s, "")
			}
			for _, i := range s.Ifaces {
				add(Group{Key: i, Label: i}, s, "")
			}
		}
	}

	out := make([]Group, 0, len(idx))
	for _, g := range idx {
		// Only show a hint when it is unambiguous for the whole group.
		if len(g.hints) == 1 {
			for h := range g.hints {
				g.Hint = h
			}
		} else if len(g.hints) > 1 {
			g.Hint = fmt.Sprintf("%d hosts", len(g.hints))
		}
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.missing != b.missing {
			return b.missing
		}
		switch o.By {
		case ByAddress:
			return mdns.AddrLess(a.addr, b.addr)
		case ByPort:
			return a.num < b.num
		}
		al, bl := strings.ToLower(a.Label), strings.ToLower(b.Label)
		if al != bl {
			return al < bl
		}
		return a.Key < b.Key
	})
	return out
}

// Matches reports whether any field of s contains filter, which must already
// be lower-case.
func Matches(s mdns.Service, filter string) bool {
	has := func(v string) bool { return strings.Contains(strings.ToLower(v), filter) }
	if has(s.Instance) || has(s.Type) || has(s.Host) || has(strconv.Itoa(int(s.Port))) {
		return true
	}
	for _, a := range s.Addrs {
		if has(a.String()) {
			return true
		}
	}
	for _, t := range s.TXT {
		if has(t) {
			return true
		}
	}
	for _, i := range s.Ifaces {
		if has(i) {
			return true
		}
	}
	return false
}

// LeafLabel describes a service beneath a group, leaving out whatever the
// group label already says.
func LeafLabel(by GroupBy, s mdns.Service) (label, hint string) {
	port := ""
	if s.Resolved {
		port = ":" + strconv.Itoa(int(s.Port))
	}
	switch by {
	case ByType:
		if s.Host != "" {
			return s.Instance, s.Host + port
		}
		return s.Instance, "resolving…"
	case ByInstance:
		return s.Type, strings.TrimPrefix(port, ":")
	case ByPort:
		return s.Instance, s.Type
	default:
		return s.Instance, s.Type + port
	}
}
