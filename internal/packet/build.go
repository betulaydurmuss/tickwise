package packet

import (
	"encoding/binary"
	"net/netip"
)

// Spec describes a datagram to build.
type Spec struct {
	Src, Dst netip.AddrPort
	// TTL defaults to 64.
	TTL     uint8
	Payload []byte
}

// MACOf gives an address a stable documentation MAC address
// (00:00:5e:00:53:xx), taken from its last byte.
func MACOf(a netip.Addr) [6]byte {
	s := a.AsSlice()
	return [6]byte{0x00, 0x00, 0x5e, 0x00, 0x53, s[len(s)-1]}
}

// Ethernet builds an Ethernet frame holding the datagram.
func Ethernet(s Spec) []byte {
	ip := IP(s)
	b := make([]byte, 14, 14+len(ip))
	dst, src := MACOf(s.Dst.Addr()), MACOf(s.Src.Addr())
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	et := uint16(0x0800)
	if s.Src.Addr().Is6() {
		et = 0x86dd
	}
	binary.BigEndian.PutUint16(b[12:14], et)
	return append(b, ip...)
}

// IP builds the IPv4 or IPv6 packet of the datagram, with checksums.
func IP(s Spec) []byte {
	ttl := s.TTL
	if ttl == 0 {
		ttl = 64
	}
	udp := make([]byte, 8+len(s.Payload))
	binary.BigEndian.PutUint16(udp[0:2], s.Src.Port())
	binary.BigEndian.PutUint16(udp[2:4], s.Dst.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp))) //nolint:gosec // datagrams built here are small
	copy(udp[8:], s.Payload)
	src, dst := s.Src.Addr().AsSlice(), s.Dst.Addr().AsSlice()
	sum := pseudo(src, dst, len(udp))
	c := checksum(sum, udp)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], c)

	if s.Src.Addr().Is4() {
		h := make([]byte, 20, 20+len(udp))
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:4], uint16(20+len(udp))) //nolint:gosec // datagrams built here are small
		h[8] = ttl
		h[9] = 17
		copy(h[12:16], src)
		copy(h[16:20], dst)
		binary.BigEndian.PutUint16(h[10:12], checksum(0, h))
		return append(h, udp...)
	}
	h := make([]byte, 40, 40+len(udp))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(udp))) //nolint:gosec // datagrams built here are small
	h[6] = 17
	h[7] = ttl
	copy(h[8:24], src)
	copy(h[24:40], dst)
	return append(h, udp...)
}

func pseudo(src, dst []byte, n int) uint32 {
	var sum uint32
	for _, b := range [][]byte{src, dst} {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	return sum + 17 + uint32(n) //nolint:gosec // n is a datagram length
}

func checksum(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits above
}
