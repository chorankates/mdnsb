//go:build unix

// Package mdns is a small, browse-only multicast DNS / DNS-SD client. It
// discovers every service type advertised on the local link (the equivalent
// of "dns-sd -B _services._dns-sd._udp local."), browses each type, and
// resolves each instance to host, port, TXT and addresses.
package mdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	port        = 5353
	minInterval = time.Second
	maxInterval = time.Minute
	maxPerQuery = 12 // questions per packet; keeps packets well under the MTU
)

var (
	group4 = net.IPv4(224, 0, 0, 251)
	group6 = net.ParseIP("ff02::fb")
)

// Options configures a Browser.
type Options struct {
	// Interfaces restricts browsing to the named interfaces. Empty means all
	// multicast-capable, non-loopback interfaces that are up.
	Interfaces []string
	NoIPv4     bool
	NoIPv6     bool
}

// Browser continuously browses the local link for DNS-SD services.
type Browser struct {
	opts  Options
	cache *cache

	p4 *ipv4.PacketConn
	p6 *ipv6.PacketConn

	mu     sync.Mutex // guards ifaces, joined, sched and socket writes
	ifaces map[int]net.Interface
	sched  map[string]*qstate

	updates chan struct{}
	kick    chan struct{}
}

type qstate struct {
	next     time.Time
	interval time.Duration
}

// New opens the mDNS sockets. At least one of IPv4/IPv6 must succeed.
func New(opts Options) (*Browser, error) {
	b := &Browser{
		opts:    opts,
		cache:   newCache(),
		ifaces:  map[int]net.Interface{},
		sched:   map[string]*qstate{},
		updates: make(chan struct{}, 1),
		kick:    make(chan struct{}, 1),
	}
	var errs []error
	if !opts.NoIPv4 {
		if c, err := listen("udp4", "0.0.0.0"); err != nil {
			errs = append(errs, err)
		} else {
			b.p4 = ipv4.NewPacketConn(c)
			_ = b.p4.SetControlMessage(ipv4.FlagInterface, true)
			_ = b.p4.SetMulticastTTL(255)
			_ = b.p4.SetMulticastLoopback(true)
		}
	}
	if !opts.NoIPv6 {
		if c, err := listen("udp6", "[::]"); err != nil {
			errs = append(errs, err)
		} else {
			b.p6 = ipv6.NewPacketConn(c)
			_ = b.p6.SetControlMessage(ipv6.FlagInterface, true)
			_ = b.p6.SetMulticastHopLimit(255)
			_ = b.p6.SetMulticastLoopback(true)
		}
	}
	if b.p4 == nil && b.p6 == nil {
		return nil, fmt.Errorf("mdns: no usable socket: %w", errors.Join(errs...))
	}
	if b.joinInterfaces() == 0 {
		b.Close()
		return nil, errors.New("mdns: no multicast-capable interface could be joined")
	}
	return b, nil
}

// listen binds the mDNS port, sharing it with any system responder
// (mDNSResponder, Avahi). If the port cannot be shared it falls back to an
// ephemeral port, where responders reply by unicast instead.
func listen(network, host string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			if serr == nil && runtime.GOOS != "linux" {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}}
	c, err := lc.ListenPacket(context.Background(), network, fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		c, err = net.ListenPacket(network, host+":0")
	}
	return c, err
}

// joinInterfaces (re)joins the mDNS groups on every eligible interface and
// returns how many interfaces are in use. It is safe to call repeatedly;
// interfaces that appear later (Wi-Fi reconnect, VPN) get picked up.
func (b *Browser) joinInterfaces() int {
	all, err := net.Interfaces()
	if err != nil {
		return 0
	}
	want := map[string]bool{}
	for _, n := range b.opts.Interfaces {
		want[n] = true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	current := map[int]net.Interface{}
	for _, ifi := range all {
		if len(want) > 0 {
			if !want[ifi.Name] {
				continue
			}
		} else if ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		if _, ok := b.ifaces[ifi.Index]; ok {
			current[ifi.Index] = ifi
			continue
		}
		ok := false
		if b.p4 != nil && b.p4.JoinGroup(&ifi, &net.UDPAddr{IP: group4}) == nil {
			ok = true
		}
		if b.p6 != nil && b.p6.JoinGroup(&ifi, &net.UDPAddr{IP: group6}) == nil {
			ok = true
		}
		if ok {
			current[ifi.Index] = ifi
		}
	}
	added := false
	for idx := range current {
		if _, ok := b.ifaces[idx]; !ok {
			added = true
		}
	}
	b.ifaces = current
	if added {
		// Ask everything again right away on the new interface.
		for _, st := range b.sched {
			st.next, st.interval = time.Time{}, minInterval
		}
	}
	return len(current)
}

// Run drives the browser until ctx is cancelled.
func (b *Browser) Run(ctx context.Context) {
	if b.p4 != nil {
		go b.read4()
	}
	if b.p6 != nil {
		go b.read6()
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	lastJoin := time.Now()
	for {
		now := time.Now()
		if now.Sub(lastJoin) > 10*time.Second {
			lastJoin = now
			b.joinInterfaces()
		}
		if b.cache.prune(now) {
			b.notify()
		}
		b.sendDue(now)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-b.kick:
		}
	}
}

// sendDue sends every scheduled question whose time has come, backing each
// one off exponentially.
func (b *Browser) sendDue(now time.Time) {
	wanted := b.cache.questions(now)
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := make(map[string]bool, len(wanted))
	var due []question
	for _, q := range wanted {
		k := q.key()
		seen[k] = true
		st := b.sched[k]
		if st == nil {
			st = &qstate{interval: minInterval}
			b.sched[k] = st
		}
		if now.Before(st.next) {
			continue
		}
		due = append(due, q)
		st.next = now.Add(st.interval)
		st.interval = min(st.interval*2, maxInterval)
	}
	for k := range b.sched {
		if !seen[k] {
			delete(b.sched, k)
		}
	}
	for len(due) > 0 {
		n := min(len(due), maxPerQuery)
		b.send(packQuery(due[:n]))
		due = due[n:]
	}
}

// send multicasts pkt on every joined interface. Callers hold b.mu.
func (b *Browser) send(pkt []byte) {
	for _, ifi := range b.ifaces {
		if b.p4 != nil && b.p4.SetMulticastInterface(&ifi) == nil {
			_, _ = b.p4.WriteTo(pkt, nil, &net.UDPAddr{IP: group4, Port: port})
		}
		if b.p6 != nil && b.p6.SetMulticastInterface(&ifi) == nil {
			_, _ = b.p6.WriteTo(pkt, nil, &net.UDPAddr{IP: group6, Port: port, Zone: ifi.Name})
		}
	}
}

func (b *Browser) read4() {
	buf := make([]byte, 65536)
	for {
		n, cm, _, err := b.p4.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		idx := 0
		if cm != nil {
			idx = cm.IfIndex
		}
		b.receive(buf[:n], idx)
	}
}

func (b *Browser) read6() {
	buf := make([]byte, 65536)
	for {
		n, cm, _, err := b.p6.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		idx := 0
		if cm != nil {
			idx = cm.IfIndex
		}
		b.receive(buf[:n], idx)
	}
}

func (b *Browser) receive(pkt []byte, ifIndex int) {
	b.mu.Lock()
	ifi, ok := b.ifaces[ifIndex]
	restricted := len(b.opts.Interfaces) > 0
	b.mu.Unlock()
	if !ok && restricted && ifIndex != 0 {
		return // arrived on an interface the user excluded
	}
	if b.cache.handle(pkt, ifi.Name, time.Now()) {
		b.notify()
		// New records usually mean new questions (resolve the instance we
		// just learned about); don't wait for the next tick.
		select {
		case b.kick <- struct{}{}:
		default:
		}
	}
}

func (b *Browser) notify() {
	select {
	case b.updates <- struct{}{}:
	default:
	}
}

// Updates receives a value whenever the set of services may have changed.
func (b *Browser) Updates() <-chan struct{} { return b.updates }

// Services returns a snapshot of everything currently known, sorted by
// instance name.
func (b *Browser) Services() []Service { return b.cache.services() }

// TypeCount returns the number of distinct service types seen.
func (b *Browser) TypeCount() int { return b.cache.typeCount() }

// Interfaces returns the names of the interfaces being browsed.
func (b *Browser) Interfaces() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var names []string
	for _, ifi := range b.ifaces {
		names = append(names, ifi.Name)
	}
	return names
}

// Refresh re-sends every query immediately and resets the backoff.
func (b *Browser) Refresh() {
	b.mu.Lock()
	for _, st := range b.sched {
		st.next, st.interval = time.Time{}, minInterval
	}
	b.mu.Unlock()
	select {
	case b.kick <- struct{}{}:
	default:
	}
}

// Close releases the sockets.
func (b *Browser) Close() {
	if b.p4 != nil {
		_ = b.p4.Close()
	}
	if b.p6 != nil {
		_ = b.p6.Close()
	}
}
