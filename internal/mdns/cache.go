package mdns

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	domain    = "local."
	metaQuery = "_services._dns-sd._udp." + domain
)

// Service is one advertised DNS-SD service instance, joined together from the
// PTR, SRV, TXT and A/AAAA records that describe it.
type Service struct {
	Instance  string        `json:"instance"` // "Living Room TV"
	Type      string        `json:"type"`     // "_airplay._tcp"
	Domain    string        `json:"domain"`   // "local"
	Host      string        `json:"host"`     // "living-room.local", empty until resolved
	Port      uint16        `json:"port"`
	Addrs     []netip.Addr  `json:"addrs"`
	TXT       []string      `json:"txt"`
	Ifaces    []string      `json:"interfaces"`
	Resolved  bool          `json:"resolved"` // an SRV record has been seen
	Gone      bool          `json:"gone"`     // said goodbye; kept for reference
	FirstSeen time.Time     `json:"first_seen"`
	LastSeen  time.Time     `json:"last_seen"`
	TTL       time.Duration `json:"ttl"`
}

// MarshalJSON renders the TTL in seconds rather than nanoseconds.
func (s Service) MarshalJSON() ([]byte, error) {
	type plain Service
	return json.Marshal(struct {
		plain
		TTL int `json:"ttl"`
	}{plain(s), int(s.TTL / time.Second)})
}

// FullName is the DNS name of the instance, without the trailing dot.
func (s Service) FullName() string {
	return s.Instance + "." + s.Type + "." + s.Domain
}

// Proto returns "tcp" or "udp".
func (s Service) Proto() string {
	if i := strings.LastIndex(s.Type, "._"); i >= 0 {
		return s.Type[i+2:]
	}
	return ""
}

// lifetime tracks when a record was received and how long it is valid for.
type lifetime struct {
	seen time.Time
	ttl  time.Duration
	gone bool // withdrawn by a goodbye (TTL 0); seen and ttl keep their last values
}

func (l lifetime) expired(now time.Time) bool { return now.After(l.seen.Add(l.ttl)) }

// goodbye marks the record as withdrawn and reports whether that is news.
func (l *lifetime) goodbye(now time.Time) bool {
	if l.gone {
		return false
	}
	l.gone, l.seen = true, now
	return true
}

// stale reports whether the record has used up 80% of its TTL and should be
// re-queried before it expires.
func (l lifetime) stale(now time.Time) bool { return now.After(l.seen.Add(l.ttl * 4 / 5)) }

type ptrEntry struct {
	lifetime
	instance string // a single label, original case; may contain dots
	typ      string // "_http._tcp.local." original case
	first    time.Time
	ifaces   map[string]struct{}
}

type srvEntry struct {
	lifetime
	host string // "name.local." original case
	port uint16
}

type txtEntry struct {
	lifetime
	txt []string
}

// cache holds the raw record state. All map keys are lower-cased full DNS
// names (with trailing dot) since DNS names compare case-insensitively.
type cache struct {
	mu    sync.Mutex
	types map[string]string // key -> original case "_http._tcp.local."
	ptrs  map[string]*ptrEntry
	srvs  map[string]*srvEntry
	txts  map[string]*txtEntry
	addrs map[string]map[netip.Addr]lifetime
}

func newCache() *cache {
	return &cache{
		types: map[string]string{},
		ptrs:  map[string]*ptrEntry{},
		srvs:  map[string]*srvEntry{},
		txts:  map[string]*txtEntry{},
		addrs: map[string]map[netip.Addr]lifetime{},
	}
}

// isServiceType reports whether name looks like "_app._tcp.local.".
func isServiceType(name string) bool {
	l := strings.Split(strings.ToLower(name), ".")
	return len(l) == 4 && l[3] == "" && l[2]+"." == domain &&
		(l[1] == "_tcp" || l[1] == "_udp") && strings.HasPrefix(l[0], "_") && len(l[0]) > 1
}

// handle parses one mDNS packet and merges its records into the cache. It
// reports whether anything visible changed.
func (c *cache) handle(pkt []byte, iface string, now time.Time) bool {
	recs, ok := parseResponse(pkt)
	if !ok || len(recs) == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	for _, r := range recs {
		if c.record(r, iface, now) {
			changed = true
		}
	}
	return changed
}

func (c *cache) record(r record, iface string, now time.Time) bool {
	name := joinName(r.name)
	key := strings.ToLower(name)
	life := lifetime{seen: now, ttl: time.Duration(r.ttl) * time.Second}
	goodbye := r.ttl == 0

	switch r.typ {
	case typePTR:
		if key == metaQuery {
			return c.addType(joinName(r.target))
		}
		// Subtype browse results ("_printer._sub._ipp._tcp.local.") point at
		// instances of the base type.
		if i := strings.Index(key, "._sub."); i >= 0 {
			name, key = name[i+6:], key[i+6:]
		}
		// The target must be exactly one instance label in front of the type.
		if !isServiceType(key) || len(r.target) != 4 ||
			!strings.EqualFold(joinName(r.target[1:]), key) {
			return false
		}
		tkey := strings.ToLower(joinName(r.target))
		// A goodbye does not remove the instance: it stays, marked as gone,
		// until it is announced again.
		if goodbye {
			if e := c.ptrs[tkey]; e != nil {
				return e.goodbye(now)
			}
			return false
		}
		changed := c.addType(name)
		e := c.ptrs[tkey]
		if e == nil {
			e = &ptrEntry{instance: r.target[0], typ: name, first: now, ifaces: map[string]struct{}{}}
			c.ptrs[tkey] = e
			changed = true
		} else if e.gone {
			changed = true // it came back
		}
		e.lifetime = life
		if _, ok := e.ifaces[iface]; !ok && iface != "" {
			e.ifaces[iface] = struct{}{}
			changed = true
		}
		return changed

	case typeSRV:
		if goodbye {
			if e := c.srvs[key]; e != nil {
				return e.goodbye(now)
			}
			return false
		}
		host := joinName(r.target)
		old := c.srvs[key]
		c.srvs[key] = &srvEntry{lifetime: life, host: host, port: r.port}
		return old == nil || old.gone || old.port != r.port || !strings.EqualFold(old.host, host)

	case typeTXT:
		if goodbye {
			if e := c.txts[key]; e != nil {
				return e.goodbye(now)
			}
			return false
		}
		old := c.txts[key]
		c.txts[key] = &txtEntry{lifetime: life, txt: r.txt}
		return old == nil || old.gone || strings.Join(old.txt, "\x00") != strings.Join(r.txt, "\x00")

	case typeA, typeAAAA:
		a := r.addr
		if a.Is4In6() {
			a = a.Unmap()
		} else if a.IsLinkLocalUnicast() && a.Is6() && iface != "" {
			a = a.WithZone(iface)
		}
		return c.addAddr(key, a, life, goodbye)
	}
	return false
}

func (c *cache) addType(name string) bool {
	key := strings.ToLower(name)
	if !isServiceType(key) {
		return false
	}
	if _, ok := c.types[key]; ok {
		return false
	}
	c.types[key] = name
	return true
}

func (c *cache) addAddr(host string, a netip.Addr, life lifetime, goodbye bool) bool {
	m := c.addrs[host]
	old, had := m[a]
	if goodbye {
		if !had {
			return false
		}
		changed := old.goodbye(life.seen)
		m[a] = old
		return changed
	}
	if m == nil {
		m = map[netip.Addr]lifetime{}
		c.addrs[host] = m
	}
	m[a] = life
	return !had || old.gone
}

// prune drops expired records and reports whether any were removed.
//
// Instances that said goodbye are kept, along with the records that describe
// them, so that they can still be shown. Everything else that was withdrawn
// or has outlived its TTL goes.
func (c *cache) prune(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := false
	keep := map[string]bool{} // hosts of instances that said goodbye
	for k, e := range c.ptrs {
		if e.gone {
			if srv := c.srvs[k]; srv != nil {
				keep[strings.ToLower(srv.host)] = true
			}
		} else if e.expired(now) {
			delete(c.ptrs, k)
			removed = true
		}
	}
	held := func(k string) bool { p := c.ptrs[k]; return p != nil && p.gone }
	for k, e := range c.srvs {
		if !held(k) && (e.gone || e.expired(now)) {
			delete(c.srvs, k)
			removed = true
		}
	}
	for k, e := range c.txts {
		if !held(k) && (e.gone || e.expired(now)) {
			delete(c.txts, k)
			removed = true
		}
	}
	for h, m := range c.addrs {
		if keep[h] {
			continue
		}
		for a, l := range m {
			if l.gone || l.expired(now) {
				delete(m, a)
				removed = true
			}
		}
		if len(m) == 0 {
			delete(c.addrs, h)
		}
	}
	return removed
}

// services joins the records into a sorted list of service instances.
func (c *cache) services() []Service {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Service, 0, len(c.ptrs))
	for key, p := range c.ptrs {
		typ := strings.TrimSuffix(p.typ, "."+domain)
		s := Service{
			Instance:  p.instance,
			Type:      typ,
			Domain:    strings.TrimSuffix(domain, "."),
			FirstSeen: p.first,
			LastSeen:  p.seen,
			TTL:       p.ttl,
			Gone:      p.gone,
		}
		for i := range p.ifaces {
			s.Ifaces = append(s.Ifaces, i)
		}
		sort.Strings(s.Ifaces)
		// Withdrawn records only count towards an instance that is itself gone.
		if srv := c.srvs[key]; srv != nil && (p.gone || !srv.gone) {
			s.Resolved = true
			s.Host = strings.TrimSuffix(srv.host, ".")
			s.Port = srv.port
			for a, l := range c.addrs[strings.ToLower(srv.host)] {
				if p.gone || !l.gone {
					s.Addrs = append(s.Addrs, a)
				}
			}
			sort.Slice(s.Addrs, func(i, j int) bool { return AddrLess(s.Addrs[i], s.Addrs[j]) })
		}
		if txt := c.txts[key]; txt != nil && (p.gone || !txt.gone) {
			s.TXT = txt.txt
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Instance), strings.ToLower(out[j].Instance)
		if a != b {
			return a < b
		}
		return out[i].Type < out[j].Type
	})
	return out
}

// AddrLess orders IPv4 before IPv6, then numerically.
func AddrLess(a, b netip.Addr) bool {
	if a.Is4() != b.Is4() {
		return a.Is4()
	}
	return a.Compare(b) < 0
}

// question is one mDNS question. Labels are kept separately (rather than as a
// dotted string) because instance names may themselves contain dots.
type question struct {
	labels []string
	qtype  uint16
}

func (q question) key() string {
	return strings.ToLower(strings.Join(q.labels, "\x00")) + "\x00" + string(rune(q.qtype))
}

// questions lists everything worth asking right now: the standing browse
// queries, plus resolves for records that are missing or about to expire.
func (c *cache) questions(now time.Time) []question {
	c.mu.Lock()
	defer c.mu.Unlock()
	qs := []question{{labels: splitName(metaQuery), qtype: typePTR}}
	for _, t := range c.types {
		qs = append(qs, question{labels: splitName(t), qtype: typePTR})
	}
	hosts := map[string]string{}
	for key, p := range c.ptrs {
		if p.gone {
			continue // the browse queries will notice if it comes back
		}
		labels := append([]string{p.instance}, splitName(p.typ)...)
		srv := c.srvs[key]
		if srv != nil && srv.gone {
			srv = nil
		}
		if srv == nil || srv.stale(now) {
			qs = append(qs, question{labels: labels, qtype: typeSRV})
		}
		if txt := c.txts[key]; txt == nil || txt.gone || txt.stale(now) {
			qs = append(qs, question{labels: labels, qtype: typeTXT})
		}
		if srv != nil {
			hosts[strings.ToLower(srv.host)] = srv.host
		}
	}
	for key, host := range hosts {
		need, live := false, 0
		for _, l := range c.addrs[key] {
			if l.gone {
				continue
			}
			live++
			if l.stale(now) {
				need = true
			}
		}
		need = need || live == 0
		if need {
			qs = append(qs,
				question{labels: splitName(host), qtype: typeA},
				question{labels: splitName(host), qtype: typeAAAA})
		}
	}
	return qs
}

func (c *cache) typeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.types)
}
