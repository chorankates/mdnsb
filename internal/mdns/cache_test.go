package mdns

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// pkt builds an mDNS response by hand, one record at a time.
type pkt struct {
	b []byte
	n int
}

func (p *pkt) add(name []string, typ uint16, ttl uint32, rdata []byte) int {
	if p.b == nil {
		p.b = make([]byte, 12)
		p.b[2] = 0x84 // response, authoritative
	}
	off := len(p.b)
	p.b = appendName(p.b, name)
	class := classIN | 0x8000 // cache-flush bit, as real responders set
	p.b = append(p.b, byte(typ>>8), byte(typ), byte(class>>8), byte(class),
		byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl), byte(len(rdata)>>8), byte(len(rdata)))
	p.b = append(p.b, rdata...)
	p.n++
	p.b[6], p.b[7] = byte(p.n>>8), byte(p.n)
	return off // offset of the record's name, usable as a compression target
}

func ptrTo(off int) []byte { return []byte{0xC0 | byte(off>>8), byte(off)} }

// response is a typical answer for one instance: PTR, SRV, TXT, A and AAAA.
// The SRV target and the address record names use compression pointers, as
// real responders do.
func response(typ, instance, host string, port uint16, ttl uint32) []byte {
	var p pkt
	full := append([]string{instance}, splitName(typ)...)
	p.add(splitName(typ), typePTR, ttl, appendName(nil, full))
	hostOff := p.add(splitName(host), typeA, ttl, []byte{192, 168, 1, 10})
	v6 := netip.MustParseAddr("fe80::1").As16()
	// A name that is nothing but a pointer back to the host name.
	off := len(p.b)
	p.b = append(p.b, ptrTo(hostOff)...)
	p.b = append(p.b, 0, byte(typeAAAA), 0x80, 1, 0, 0, byte(ttl>>8), byte(ttl), 0, 16)
	p.b = append(p.b, v6[:]...)
	p.n++
	p.b[6], p.b[7] = 0, byte(p.n)
	_ = off
	p.add(full, typeSRV, ttl, append([]byte{0, 0, 0, 0, byte(port >> 8), byte(port)}, ptrTo(hostOff)...))
	p.add(full, typeTXT, ttl, []byte("\x06path=/\x04flag"))
	return p.b
}

func TestHandleJoinsRecords(t *testing.T) {
	c := newCache()
	now := time.Now()
	// The instance name contains dots and mixed case on purpose.
	if !c.handle(response("_http._tcp.local.", "Web v2.0", "Box.local.", 8080, 120), "en0", now) {
		t.Fatal("expected a change")
	}
	svcs := c.services()
	if len(svcs) != 1 {
		t.Fatalf("got %d services, want 1", len(svcs))
	}
	s := svcs[0]
	if s.Instance != "Web v2.0" || s.Type != "_http._tcp" || s.Domain != "local" {
		t.Errorf("name parsed as %q %q %q", s.Instance, s.Type, s.Domain)
	}
	if !s.Resolved || s.Host != "Box.local" || s.Port != 8080 {
		t.Errorf("srv: resolved=%v host=%q port=%d", s.Resolved, s.Host, s.Port)
	}
	want := []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fe80::1%en0")}
	if len(s.Addrs) != 2 || s.Addrs[0] != want[0] || s.Addrs[1] != want[1] {
		t.Errorf("addrs = %v, want %v", s.Addrs, want)
	}
	if len(s.TXT) != 2 || s.TXT[0] != "path=/" || s.TXT[1] != "flag" {
		t.Errorf("txt = %q", s.TXT)
	}
	if len(s.Ifaces) != 1 || s.Ifaces[0] != "en0" {
		t.Errorf("ifaces = %v", s.Ifaces)
	}
	if s.FullName() != "Web v2.0._http._tcp.local" {
		t.Errorf("FullName = %q", s.FullName())
	}
	// The same packet again changes nothing.
	if c.handle(response("_http._tcp.local.", "Web v2.0", "Box.local.", 8080, 120), "en0", now) {
		t.Error("duplicate packet reported a change")
	}
}

func TestGoodbyeAndExpiry(t *testing.T) {
	c := newCache()
	now := time.Now()
	c.handle(response("_http._tcp.local.", "a", "a.local.", 80, 120), "en0", now)
	c.handle(response("_ssh._tcp.local.", "b", "b.local.", 22, 120), "en0", now)

	// TTL 0 is a goodbye.
	if !c.handle(response("_http._tcp.local.", "a", "a.local.", 80, 0), "en0", now) {
		t.Fatal("goodbye should report a change")
	}
	if c.handle(response("_http._tcp.local.", "a", "a.local.", 80, 0), "en0", now) {
		t.Error("repeated goodbye reported a change")
	}
	// The instance stays, marked as gone, with everything known about it.
	gone := func() Service {
		t.Helper()
		for _, s := range c.services() {
			if s.Instance == "a" {
				return s
			}
		}
		t.Fatal("instance was removed by its goodbye")
		return Service{}
	}
	if s := gone(); !s.Gone || s.Host != "a.local" || s.Port != 80 || len(s.Addrs) != 2 || len(s.TXT) != 2 {
		t.Fatalf("after goodbye: %+v", s)
	}
	if svcs := c.services(); len(svcs) != 2 || svcs[1].Gone {
		t.Fatalf("after goodbye: %+v", svcs)
	}
	// Nothing is asked about an instance that has gone.
	for _, q := range c.questions(now) {
		if q.qtype != typePTR && strings.EqualFold(q.labels[0], "a") {
			t.Errorf("still querying %v", q.labels)
		}
	}
	if c.prune(now.Add(119 * time.Second)) {
		t.Error("pruned before the TTL ran out")
	}
	// Only the instance that left without a goodbye expires.
	if !c.prune(now.Add(121*time.Second)) || len(c.services()) != 1 {
		t.Error("record survived past its TTL")
	}
	if s := gone(); !s.Gone || s.Host != "a.local" || len(s.Addrs) != 2 || len(s.TXT) != 2 {
		t.Fatalf("after expiry: %+v", s)
	}
	// Announcing it again brings it back.
	later := now.Add(200 * time.Second)
	if !c.handle(response("_http._tcp.local.", "a", "a.local.", 80, 120), "en0", later) {
		t.Error("return after goodbye should report a change")
	}
	if s := gone(); s.Gone || len(s.Addrs) != 2 || !s.FirstSeen.Equal(now) {
		t.Fatalf("after return: %+v", s)
	}
}

func TestMalformedInput(t *testing.T) {
	c := newCache()
	now := time.Now()
	q := packQuery([]question{{labels: splitName(metaQuery), qtype: typePTR}})
	if c.handle(q, "en0", now) || c.handle([]byte{1, 2, 3}, "en0", now) {
		t.Error("query or garbage changed the cache")
	}
	// Every truncation of a valid packet must be handled without panicking.
	good := response("_http._tcp.local.", "x", "x.local.", 80, 120)
	for i := range good {
		newCache().handle(good[:i], "en0", now)
	}
	// A name that points at itself must not loop forever.
	loop := make([]byte, 12, 32)
	loop[2], loop[7] = 0x84, 1
	loop = append(loop, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, 2, 0xC0, 12)
	if c.handle(loop, "en0", now) {
		t.Error("pointer loop produced a record")
	}
}

func TestSubtypeAndMetaPTR(t *testing.T) {
	c := newCache()
	var p pkt
	p.add(splitName(metaQuery), typePTR, 4500, appendName(nil, splitName("_ipp._tcp.local.")))
	p.add(splitName("_universal._sub._ipp._tcp.local."), typePTR, 4500,
		appendName(nil, []string{"Laser", "_ipp", "_tcp", "local"}))
	// Not DNS-SD: a reverse-lookup PTR.
	p.add(splitName("10.1.168.192.in-addr.arpa."), typePTR, 120, appendName(nil, splitName("box.local.")))
	c.handle(p.b, "en0", time.Now())
	svcs := c.services()
	if len(svcs) != 1 || svcs[0].Instance != "Laser" || svcs[0].Type != "_ipp._tcp" {
		t.Fatalf("services = %+v", svcs)
	}
	if c.typeCount() != 1 {
		t.Errorf("typeCount = %d, want 1", c.typeCount())
	}
}

func TestQuestions(t *testing.T) {
	c := newCache()
	now := time.Now()
	keys := func(at time.Time) map[string]bool {
		m := map[string]bool{}
		for _, q := range c.questions(at) {
			m[q.key()] = true
		}
		return m
	}
	meta := question{labels: splitName(metaQuery), qtype: typePTR}.key()
	if k := keys(now); len(k) != 1 || !k[meta] {
		t.Fatalf("empty cache should only ask the meta query, got %v", k)
	}

	// Learn a type from the meta query, and a bare PTR with nothing resolved.
	inst := []string{"My.Printer", "_ipp", "_tcp", "local"}
	var p pkt
	p.add(splitName(metaQuery), typePTR, 4500, appendName(nil, splitName("_ipp._tcp.local.")))
	p.add(splitName("_ipp._tcp.local."), typePTR, 4500, appendName(nil, inst))
	c.handle(p.b, "en0", now)

	srv := question{labels: inst, qtype: typeSRV}.key()
	txt := question{labels: inst, qtype: typeTXT}.key()
	typ := question{labels: splitName("_ipp._tcp.local."), qtype: typePTR}.key()
	if k := keys(now); !k[srv] || !k[txt] || !k[typ] || !k[meta] {
		t.Fatalf("missing browse/resolve questions: %v", k)
	}

	// Once resolved, nothing more to ask until the records go stale.
	c.handle(response("_ipp._tcp.local.", "My.Printer", "p.local.", 631, 120), "en0", now)
	if k := keys(now.Add(time.Second)); k[srv] || k[txt] || len(k) != 2 {
		t.Errorf("resolved service still being asked about: %v", k)
	}
	host := question{labels: []string{"p", "local"}, qtype: typeA}.key()
	if k := keys(now.Add(100 * time.Second)); !k[srv] || !k[host] {
		t.Errorf("stale records not refreshed: %v", k)
	}
}

func TestPackQuery(t *testing.T) {
	b := packQuery([]question{
		{labels: []string{"Dotted v2.0", "_http", "_tcp", "local"}, qtype: typeSRV},
		{labels: splitName(metaQuery), qtype: typePTR},
	})
	if b[2]&0x80 != 0 || b[5] != 2 {
		t.Fatalf("header = % x", b[:12])
	}
	// The dotted instance must be a single label on the wire.
	labels, off, err := readName(b, 12)
	if err != nil || len(labels) != 4 || labels[0] != "Dotted v2.0" {
		t.Fatalf("q0 name = %q, %v", labels, err)
	}
	if be16(b[off:]) != typeSRV || be16(b[off+2:]) != classIN {
		t.Errorf("q0 type/class = % x", b[off:off+4])
	}
	labels, off, err = readName(b, off+4)
	if err != nil || joinName(labels) != metaQuery || off+4 != len(b) {
		t.Errorf("q1 name = %q, %v", labels, err)
	}
}

func TestIsServiceType(t *testing.T) {
	for name, want := range map[string]bool{
		"_http._tcp.local.":          true,
		"_Sleep-Proxy._UDP.local.":   true,
		"_http._tcp.example.com.":    false,
		"host.local.":                false,
		"10.1.168.192.in-addr.arpa.": false,
		"x._http._tcp.local.":        false,
	} {
		if got := isServiceType(name); got != want {
			t.Errorf("isServiceType(%q) = %v, want %v", name, got, want)
		}
	}
}
