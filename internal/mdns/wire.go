package mdns

import (
	"errors"
	"net/netip"
	"strings"
)

// A minimal DNS wire-format codec: just enough to write mDNS questions and
// read the record types DNS-SD uses. Names are handled as label slices
// because DNS-SD instance names are arbitrary UTF-8 and may contain dots,
// which dotted-string based parsers reject or mangle.

const (
	typeA    uint16 = 1
	typePTR  uint16 = 12
	typeTXT  uint16 = 16
	typeAAAA uint16 = 28
	typeSRV  uint16 = 33
	classIN  uint16 = 1
)

var errMalformed = errors.New("mdns: malformed packet")

// record is one parsed resource record. Only the fields relevant to its
// type are set.
type record struct {
	name   []string
	typ    uint16
	ttl    uint32
	target []string   // PTR, SRV
	port   uint16     // SRV
	txt    []string   // TXT
	addr   netip.Addr // A, AAAA
}

// joinName renders labels as a dotted name with a trailing dot.
func joinName(labels []string) string { return strings.Join(labels, ".") + "." }

func splitName(name string) []string {
	return strings.Split(strings.TrimSuffix(name, "."), ".")
}

func be16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

// readName decodes a possibly-compressed name starting at off and returns
// the offset just past it.
func readName(pkt []byte, off int) (labels []string, next int, err error) {
	next = -1
	total := 0
	for hops := 0; ; {
		if off >= len(pkt) {
			return nil, 0, errMalformed
		}
		n := int(pkt[off])
		switch n & 0xC0 {
		case 0x00:
			off++
			if n == 0 {
				if next < 0 {
					next = off
				}
				return labels, next, nil
			}
			if total += n + 1; off+n > len(pkt) || total > 255 {
				return nil, 0, errMalformed
			}
			labels = append(labels, string(pkt[off:off+n]))
			off += n
		case 0xC0:
			if off+1 >= len(pkt) {
				return nil, 0, errMalformed
			}
			if next < 0 {
				next = off + 2
			}
			if hops++; hops > 32 {
				return nil, 0, errMalformed // pointer loop
			}
			off = int(be16(pkt[off:]) & 0x3FFF)
		default:
			return nil, 0, errMalformed
		}
	}
}

// parseResponse decodes the answer and additional records of an mDNS
// response. Queries yield ok=false. If the packet is truncated or damaged
// part-way through, the records decoded so far are still returned.
func parseResponse(pkt []byte) (recs []record, ok bool) {
	if len(pkt) < 12 || pkt[2]&0x80 == 0 {
		return nil, false
	}
	qd, an, ns, ar := int(be16(pkt[4:])), int(be16(pkt[6:])), int(be16(pkt[8:])), int(be16(pkt[10:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if _, off, err = readName(pkt, off); err != nil || off+4 > len(pkt) {
			return nil, true
		}
		off += 4
	}
	for i := 0; i < an+ns+ar; i++ {
		var r record
		if r.name, off, err = readName(pkt, off); err != nil || off+10 > len(pkt) {
			return recs, true
		}
		r.typ = be16(pkt[off:])
		class := be16(pkt[off+2:]) &^ 0x8000 // strip the cache-flush bit
		r.ttl = uint32(be16(pkt[off+4:]))<<16 | uint32(be16(pkt[off+6:]))
		rdlen := int(be16(pkt[off+8:]))
		off += 10
		if off+rdlen > len(pkt) {
			return recs, true
		}
		data, start := pkt[off:off+rdlen], off
		off += rdlen
		if class != classIN || (i >= an && i < an+ns) {
			continue // authority section holds nothing we use
		}
		switch r.typ {
		case typePTR:
			if r.target, _, err = readName(pkt, start); err != nil {
				continue
			}
		case typeSRV:
			if rdlen < 7 {
				continue
			}
			r.port = be16(data[4:])
			if r.target, _, err = readName(pkt, start+6); err != nil {
				continue
			}
		case typeTXT:
			for len(data) > 0 {
				n := int(data[0])
				if 1+n > len(data) {
					break
				}
				r.txt = append(r.txt, string(data[1:1+n]))
				data = data[1+n:]
			}
		case typeA:
			if rdlen != 4 {
				continue
			}
			r.addr = netip.AddrFrom4([4]byte(data))
		case typeAAAA:
			if rdlen != 16 {
				continue
			}
			r.addr = netip.AddrFrom16([16]byte(data))
		default:
			continue
		}
		recs = append(recs, r)
	}
	return recs, true
}

func appendName(b []byte, labels []string) []byte {
	for _, l := range labels {
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// packQuery builds an mDNS query packet.
func packQuery(qs []question) []byte {
	b := make([]byte, 12, 512)
	b[4], b[5] = byte(len(qs)>>8), byte(len(qs))
	for _, q := range qs {
		b = appendName(b, q.labels)
		b = append(b, byte(q.qtype>>8), byte(q.qtype), byte(classIN>>8), byte(classIN))
	}
	return b
}
