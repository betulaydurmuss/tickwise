// Package packet turns captured frames into the UDP datagrams tickwise
// reads: addresses, ports, hop limit and payload. Anything that is not UDP
// over IPv4 or IPv6 is reported as ErrNotUDP and skipped.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/betulaydurmuss/tickwise/internal/pcap"
)

// Errors that callers count rather than fail on.
var (
	// ErrNotUDP marks a frame that carries something other than UDP.
	ErrNotUDP = errors.New("not a UDP datagram")
	// ErrFragment marks a later fragment of an IP datagram, which holds no
	// UDP header.
	ErrFragment = errors.New("IP fragment")
	// ErrShort marks a frame cut off before the end of the UDP header, or
	// one whose lengths do not add up.
	ErrShort = errors.New("frame too short")
	// ErrLink marks a link type this package does not decode.
	ErrLink = errors.New("unsupported link type")
)

// Packet is a decoded UDP datagram.
type Packet struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	// TTL is the IPv4 time to live or the IPv6 hop limit.
	TTL uint8
	// Payload holds the captured part of the UDP payload; Len is the size
	// the UDP header claims, which is right even when the capture kept
	// only the first bytes of the frame.
	Payload []byte
	Len     int
	// Fragmented is set on the first fragment of a datagram that was split.
	Fragmented bool
}

// Source returns the sending address and port.
func (p Packet) Source() netip.AddrPort { return netip.AddrPortFrom(p.Src, p.SrcPort) }

// Destination returns the receiving address and port.
func (p Packet) Destination() netip.AddrPort { return netip.AddrPortFrom(p.Dst, p.DstPort) }

// Cut reports whether the capture kept less of the payload than was sent.
func (p Packet) Cut() bool { return len(p.Payload) < p.Len }

// Decode reads one frame of the given link type.
func Decode(link pcap.LinkType, b []byte) (Packet, error) {
	var ip []byte
	switch link {
	case pcap.LinkEthernet:
		if len(b) < 14 {
			return Packet{}, ErrShort
		}
		et := binary.BigEndian.Uint16(b[12:14])
		b = b[14:]
		// 802.1Q, 802.1ad and the old QinQ tag type may be stacked.
		for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
			if len(b) < 4 {
				return Packet{}, ErrShort
			}
			et = binary.BigEndian.Uint16(b[2:4])
			b = b[4:]
		}
		if et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotUDP
		}
		ip = b
	case pcap.LinkNull, pcap.LinkLoop:
		// A 4-byte address family in host (null) or network (loop) order;
		// the IP version nibble says the same thing more reliably.
		if len(b) < 4 {
			return Packet{}, ErrShort
		}
		ip = b[4:]
	case pcap.LinkRaw, pcap.LinkIPv4, pcap.LinkIPv6:
		ip = b
	case pcap.LinkLinuxSLL:
		if len(b) < 16 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[14:16]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotUDP
		}
		ip = b[16:]
	case pcap.LinkSLL2:
		if len(b) < 20 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[0:2]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotUDP
		}
		ip = b[20:]
	default:
		return Packet{}, fmt.Errorf("%w: %s", ErrLink, link)
	}
	if len(ip) < 1 {
		return Packet{}, ErrShort
	}
	switch ip[0] >> 4 {
	case 4:
		return decodeIPv4(ip)
	case 6:
		return decodeIPv6(ip)
	}
	return Packet{}, ErrNotUDP
}

func decodeIPv4(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, ErrShort
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{}, ErrShort
	}
	if b[9] != 17 {
		return Packet{}, ErrNotUDP
	}
	frag := binary.BigEndian.Uint16(b[6:8])
	if frag&0x1fff != 0 {
		return Packet{}, ErrFragment
	}
	var p Packet
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	p.TTL = b[8]
	p.Fragmented = frag&0x2000 != 0
	return p, decodeUDP(&p, b[ihl:])
}

func decodeIPv6(b []byte) (Packet, error) {
	if len(b) < 40 {
		return Packet{}, ErrShort
	}
	var p Packet
	p.Src = netip.AddrFrom16([16]byte(b[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	p.TTL = b[7]
	next := b[6]
	b = b[40:]
	// Walk the extension headers that may sit before UDP.
	for range 8 {
		switch next {
		case 17:
			return p, decodeUDP(&p, b)
		case 0, 43, 60:
			if len(b) < 8 {
				return Packet{}, ErrShort
			}
			n := (int(b[1]) + 1) * 8
			if len(b) < n {
				return Packet{}, ErrShort
			}
			next, b = b[0], b[n:]
		case 44:
			if len(b) < 8 {
				return Packet{}, ErrShort
			}
			off := binary.BigEndian.Uint16(b[2:4])
			if off>>3 != 0 {
				return Packet{}, ErrFragment
			}
			p.Fragmented = off&1 != 0
			next, b = b[0], b[8:]
		default:
			return Packet{}, ErrNotUDP
		}
	}
	return Packet{}, ErrNotUDP
}

func decodeUDP(p *Packet, b []byte) error {
	if len(b) < 8 {
		return ErrShort
	}
	p.SrcPort = binary.BigEndian.Uint16(b[0:2])
	p.DstPort = binary.BigEndian.Uint16(b[2:4])
	n := int(binary.BigEndian.Uint16(b[4:6]))
	// A length of zero is used by IPv6 jumbograms and some offloading
	// captures; trust the frame then.
	if n == 0 {
		n = len(b)
	}
	if n < 8 {
		return ErrShort
	}
	p.Len = n - 8
	p.Payload = b[8:min(len(b), n)]
	return nil
}
