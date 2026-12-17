package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/betulaydurmuss/tickwise/internal/pcap"
)

var (
	v4a = netip.MustParseAddrPort("192.0.2.10:40123")
	v4b = netip.MustParseAddrPort("192.0.2.1:123")
	v6a = netip.MustParseAddrPort("[2001:db8::10]:40123")
	v6b = netip.MustParseAddrPort("[2001:db8::123]:123")
)

func TestRoundTrip(t *testing.T) {
	for _, s := range []Spec{
		{Src: v4a, Dst: v4b, Payload: []byte("hello, clock")},
		{Src: v6a, Dst: v6b, TTL: 255, Payload: make([]byte, 48)},
	} {
		p, err := Decode(pcap.LinkEthernet, Ethernet(s))
		if err != nil {
			t.Fatal(err)
		}
		if p.Source() != s.Src || p.Destination() != s.Dst || string(p.Payload) != string(s.Payload) || p.Len != len(s.Payload) || p.Cut() || p.Fragmented {
			t.Fatalf("%+v", p)
		}
		want := s.TTL
		if want == 0 {
			want = 64
		}
		if p.TTL != want {
			t.Fatal(p.TTL)
		}
	}
}

func TestChecksums(t *testing.T) {
	ip := IP(Spec{Src: v4a, Dst: v4b, Payload: []byte{1, 2, 3}})
	if checksum(0, ip[:20]) != 0 {
		t.Fatal("IPv4 header checksum")
	}
	udp := ip[20:]
	if checksum(pseudo(ip[12:16], ip[16:20], len(udp)), udp) != 0 {
		t.Fatal("UDP checksum")
	}
	ip6 := IP(Spec{Src: v6a, Dst: v6b, Payload: []byte{1, 2, 3, 4}})
	if checksum(pseudo(ip6[8:24], ip6[24:40], len(ip6)-40), ip6[40:]) != 0 {
		t.Fatal("UDP over IPv6 checksum")
	}
}

func TestOtherLinks(t *testing.T) {
	ip := IP(Spec{Src: v4a, Dst: v4b, Payload: []byte{9}})
	vlan := Ethernet(Spec{Src: v4a, Dst: v4b, Payload: []byte{9}})
	vlan = append(vlan[:12:12], append([]byte{0x81, 0x00, 0x00, 0x07, 0x08, 0x00}, vlan[14:]...)...)
	sll := append(make([]byte, 16), ip...)
	binary.BigEndian.PutUint16(sll[14:16], 0x0800)
	sll2 := append(make([]byte, 20), ip...)
	binary.BigEndian.PutUint16(sll2[0:2], 0x0800)
	for _, c := range []struct {
		link pcap.LinkType
		b    []byte
	}{
		{pcap.LinkEthernet, vlan},
		{pcap.LinkRaw, ip},
		{pcap.LinkIPv4, ip},
		{pcap.LinkNull, append([]byte{2, 0, 0, 0}, ip...)},
		{pcap.LinkLoop, append([]byte{0, 0, 0, 2}, ip...)},
		{pcap.LinkLinuxSLL, sll},
		{pcap.LinkSLL2, sll2},
	} {
		p, err := Decode(c.link, c.b)
		if err != nil || p.Source() != v4a || len(p.Payload) != 1 {
			t.Errorf("%s: %+v %v", c.link, p, err)
		}
	}
	if _, err := Decode(pcap.LinkType(147), ip); !errors.Is(err, ErrLink) {
		t.Fatal(err)
	}
}

func TestNotUDPAndShort(t *testing.T) {
	ip := IP(Spec{Src: v4a, Dst: v4b, Payload: []byte{1, 2, 3, 4}})
	tcp := append([]byte(nil), ip...)
	tcp[9] = 6
	arp := Ethernet(Spec{Src: v4a, Dst: v4b})
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	for _, c := range []struct {
		link pcap.LinkType
		b    []byte
		want error
	}{
		{pcap.LinkRaw, tcp, ErrNotUDP},
		{pcap.LinkEthernet, arp, ErrNotUDP},
		{pcap.LinkRaw, []byte{0x10}, ErrNotUDP},
		{pcap.LinkRaw, nil, ErrShort},
		{pcap.LinkRaw, ip[:24], ErrShort},
		{pcap.LinkRaw, ip[:10], ErrShort},
		{pcap.LinkEthernet, []byte{1, 2}, ErrShort},
		{pcap.LinkEthernet, append(make([]byte, 12), 0x81, 0x00, 1), ErrShort},
		{pcap.LinkNull, []byte{2}, ErrShort},
		{pcap.LinkLinuxSLL, make([]byte, 10), ErrShort},
		{pcap.LinkSLL2, make([]byte, 10), ErrShort},
		{pcap.LinkLinuxSLL, make([]byte, 30), ErrNotUDP},
		{pcap.LinkSLL2, make([]byte, 30), ErrNotUDP},
		{pcap.LinkRaw, IP(Spec{Src: v6a, Dst: v6b})[:30], ErrShort},
	} {
		if _, err := Decode(c.link, c.b); !errors.Is(err, c.want) {
			t.Errorf("%s %x: %v, want %v", c.link, c.b, err, c.want)
		}
	}
	bad := append([]byte(nil), ip...)
	bad[0] = 0x44 // header length 16
	if _, err := Decode(pcap.LinkRaw, bad); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	small := append([]byte(nil), ip...)
	binary.BigEndian.PutUint16(small[24:26], 4)
	if _, err := Decode(pcap.LinkRaw, small); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func TestCutAndZeroLength(t *testing.T) {
	ip := IP(Spec{Src: v4a, Dst: v4b, Payload: make([]byte, 48)})
	p, err := Decode(pcap.LinkRaw, ip[:40])
	if err != nil || !p.Cut() || p.Len != 48 || len(p.Payload) != 12 {
		t.Fatalf("%+v %v", p, err)
	}
	binary.BigEndian.PutUint16(ip[24:26], 0)
	if p, err = Decode(pcap.LinkRaw, ip); err != nil || p.Len != 48 {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestFragments(t *testing.T) {
	ip := IP(Spec{Src: v4a, Dst: v4b, Payload: make([]byte, 8)})
	first := append([]byte(nil), ip...)
	binary.BigEndian.PutUint16(first[6:8], 0x2000)
	p, err := Decode(pcap.LinkRaw, first)
	if err != nil || !p.Fragmented {
		t.Fatalf("%+v %v", p, err)
	}
	later := append([]byte(nil), ip...)
	binary.BigEndian.PutUint16(later[6:8], 0x0010)
	if _, err := Decode(pcap.LinkRaw, later); !errors.Is(err, ErrFragment) {
		t.Fatal(err)
	}

	// IPv6 with a hop-by-hop header, then a first and a later fragment.
	ip6 := IP(Spec{Src: v6a, Dst: v6b, Payload: make([]byte, 8)})
	withExt := func(ext []byte) []byte {
		b := append([]byte(nil), ip6[:40]...)
		b[6] = ext[len(ext)-1]
		ext = ext[:len(ext)-1]
		binary.BigEndian.PutUint16(b[4:6], uint16(len(ext)+len(ip6)-40)) //nolint:gosec // small
		return append(append(b, ext...), ip6[40:]...)
	}
	hop := withExt([]byte{17, 0, 0, 0, 0, 0, 0, 0, 0})
	if p, err := Decode(pcap.LinkRaw, hop); err != nil || p.Source() != v6a {
		t.Fatalf("%+v %v", p, err)
	}
	frag1 := withExt([]byte{17, 0, 0x00, 0x01, 0, 0, 0, 1, 44})
	if p, err := Decode(pcap.LinkRaw, frag1); err != nil || !p.Fragmented {
		t.Fatalf("%+v %v", p, err)
	}
	frag2 := withExt([]byte{17, 0, 0x00, 0x10, 0, 0, 0, 1, 44})
	if _, err := Decode(pcap.LinkRaw, frag2); !errors.Is(err, ErrFragment) {
		t.Fatal(err)
	}
	other := withExt([]byte{6, 0, 0, 0, 0, 0, 0, 0, 60})
	if _, err := Decode(pcap.LinkRaw, other); !errors.Is(err, ErrNotUDP) {
		t.Fatal(err)
	}
	cut := withExt([]byte{17, 4, 0, 0, 0, 0, 0, 0, 0})
	if _, err := Decode(pcap.LinkRaw, cut); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func TestMACOf(t *testing.T) {
	if m := MACOf(netip.MustParseAddr("192.0.2.77")); m != [6]byte{0, 0, 0x5e, 0, 0x53, 77} {
		t.Fatal(m)
	}
}
