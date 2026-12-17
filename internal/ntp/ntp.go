// Package ntp reads and builds the Network Time Protocol messages of
// RFC 5905: the 48-byte header of modes 1 to 5 with its extension fields
// and message authentication code, NTS extension fields (RFC 8915), and
// the control (mode 6) and private (mode 7) messages ntpd answers.
package ntp

import (
	"crypto/md5" //nolint:gosec // RFC 5905 defines the IPv6 reference ID as an MD5 prefix
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Port is the NTP port.
const Port = 123

// Modes.
const (
	ModeReserved     uint8 = 0
	ModeSymActive    uint8 = 1
	ModeSymPassive   uint8 = 2
	ModeClient       uint8 = 3
	ModeServer       uint8 = 4
	ModeBroadcast    uint8 = 5
	ModeControl      uint8 = 6
	ModePrivate      uint8 = 7
	headerLen              = 48
	maxStratum             = 16
	unixToNTP              = 2208988800
	extensionMinimum       = 16
)

// Leap indicator values.
const (
	LeapNone    uint8 = 0
	LeapAdd     uint8 = 1
	LeapDelete  uint8 = 2
	LeapUnsync  uint8 = 3
	StratumKiss uint8 = 0
	// StratumUnsync is the stratum of a clock that is not synchronised.
	StratumUnsync uint8 = maxStratum
)

// NTS extension field types (RFC 8915).
const (
	ExtUniqueID      uint16 = 0x0104
	ExtCookie        uint16 = 0x0204
	ExtCookieHolder  uint16 = 0x0304
	ExtAuthenticator uint16 = 0x0404
)

// Errors.
var (
	ErrShort     = errors.New("ntp: message too short")
	ErrExtension = errors.New("ntp: extension fields or MAC do not add up")
	ErrMode      = errors.New("ntp: wrong mode for this parser")
)

var modeNames = [...]string{"reserved", "symmetric active", "symmetric passive", "client", "server", "broadcast", "control", "private"}

// ModeName names a mode.
func ModeName(m uint8) string { return modeNames[m&7] }

// ModeOf returns the version and mode of any NTP message, or false when it
// is too short to have them.
func ModeOf(b []byte) (version, mode uint8, ok bool) {
	if len(b) < 1 {
		return 0, 0, false
	}
	return b[0] >> 3 & 7, b[0] & 7, true
}

// Time is an NTP timestamp: seconds since 1900 in the upper 32 bits and
// the fraction in the lower 32. It wraps every 136 years.
type Time uint64

// TimeOf converts a time to an NTP timestamp.
func TimeOf(t time.Time) Time {
	sec := uint64(t.Unix() + unixToNTP)        //nolint:gosec // wraps on purpose, like the protocol
	frac := uint64(t.Nanosecond()) << 32 / 1e9 //nolint:gosec // 0 to 999999999
	return Time(sec<<32 | frac)
}

// IsZero reports whether the timestamp is unset.
func (t Time) IsZero() bool { return t == 0 }

// Time converts the timestamp to a time, choosing the era nearest to
// pivot, so stamps after 2036 read correctly with a pivot near them.
func (t Time) Time(pivot time.Time) time.Time {
	if t == 0 {
		return time.Time{}
	}
	p := pivot.Unix() + unixToNTP
	sec := int64(t >> 32) //nolint:gosec // 32 bits
	era := p >> 32
	best := int64(0)
	for i, e := range []int64{era - 1, era, era + 1} {
		s := e<<32 + sec
		if i == 0 || abs(s-p) < abs(best-p) {
			best = s
		}
	}
	ns := int64((uint64(t) & 0xffffffff) * 1e9 >> 32) //nolint:gosec // below 1e9
	return time.Unix(best-unixToNTP, ns).UTC()
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// Sub returns t-u, taken as the shortest signed distance around the era.
func (t Time) Sub(u Time) time.Duration {
	d := int64(t - u) //nolint:gosec // the wrap is the point
	sec := d >> 32
	frac := d & 0xffffffff
	return time.Duration(sec)*time.Second + time.Duration(frac*1e9>>32)
}

// Add returns t moved by d.
func (t Time) Add(d time.Duration) Time {
	sec := int64(d / time.Second)
	frac := int64(d%time.Second) << 32 / 1e9
	return t + Time(sec<<32+frac) //nolint:gosec // wraps like the protocol
}

// Short is the 16.16 fixed-point format of the root delay and dispersion.
type Short uint32

// Duration converts it.
func (s Short) Duration() time.Duration {
	return time.Duration(uint64(s) * uint64(time.Second) >> 16) //nolint:gosec // at most 65536 s
}

// ShortOf converts a duration, saturating at the largest value.
func ShortOf(d time.Duration) Short {
	if d <= 0 {
		return 0
	}
	v := uint64(d) << 16 / uint64(time.Second) //nolint:gosec // positive here
	if v > 0xffffffff {
		return 0xffffffff
	}
	return Short(v)
}

// Extension is one extension field.
type Extension struct {
	Type uint16
	Body []byte
}

// Message is an NTP message of modes 1 to 5.
type Message struct {
	Leap, Version, Mode uint8
	Stratum             uint8
	// Poll is the log2 of the poll interval in seconds; Precision the
	// log2 of the clock's precision in seconds.
	Poll, Precision     int8
	RootDelay, RootDisp Short
	RefID               [4]byte
	Ref, Orig, Recv     Time
	Xmit                Time
	Ext                 []Extension
	// KeyID and Digest are the message authentication code when one is
	// present. A crypto-NAK has HasMAC with a zero key and no digest.
	HasMAC bool
	KeyID  uint32
	Digest []byte
}

// Parse reads a message of modes 1 to 5.
func Parse(b []byte) (Message, error) {
	if len(b) < headerLen {
		return Message{}, ErrShort
	}
	var m Message
	m.Leap, m.Version, m.Mode = b[0]>>6, b[0]>>3&7, b[0]&7
	if m.Mode == ModeControl || m.Mode == ModePrivate {
		return Message{}, ErrMode
	}
	m.Stratum = b[1]
	m.Poll, m.Precision = int8(b[2]), int8(b[3]) //nolint:gosec // signed on the wire
	m.RootDelay = Short(binary.BigEndian.Uint32(b[4:]))
	m.RootDisp = Short(binary.BigEndian.Uint32(b[8:]))
	copy(m.RefID[:], b[12:16])
	m.Ref = Time(binary.BigEndian.Uint64(b[16:]))
	m.Orig = Time(binary.BigEndian.Uint64(b[24:]))
	m.Recv = Time(binary.BigEndian.Uint64(b[32:]))
	m.Xmit = Time(binary.BigEndian.Uint64(b[40:]))
	rest := b[headerLen:]
	// Extension fields come first; whatever remains, at most 24 bytes, is
	// the MAC (RFC 7822).
	for len(rest) > 24 {
		if len(rest) < 4 {
			return m, ErrExtension
		}
		n := int(binary.BigEndian.Uint16(rest[2:4]))
		if n < extensionMinimum || n%4 != 0 || n > len(rest) {
			return m, ErrExtension
		}
		m.Ext = append(m.Ext, Extension{Type: binary.BigEndian.Uint16(rest[0:2]), Body: rest[4:n]})
		rest = rest[n:]
	}
	switch len(rest) {
	case 0:
	case 4:
		m.HasMAC, m.KeyID = true, binary.BigEndian.Uint32(rest)
	case 20, 24:
		m.HasMAC, m.KeyID, m.Digest = true, binary.BigEndian.Uint32(rest), rest[4:]
	default:
		return m, ErrExtension
	}
	return m, nil
}

// Marshal builds the message.
func (m Message) Marshal() []byte {
	b := make([]byte, headerLen)
	b[0] = m.Leap<<6 | (m.Version&7)<<3 | m.Mode&7
	b[1] = m.Stratum
	b[2], b[3] = byte(m.Poll), byte(m.Precision)
	binary.BigEndian.PutUint32(b[4:], uint32(m.RootDelay))
	binary.BigEndian.PutUint32(b[8:], uint32(m.RootDisp))
	copy(b[12:16], m.RefID[:])
	binary.BigEndian.PutUint64(b[16:], uint64(m.Ref))
	binary.BigEndian.PutUint64(b[24:], uint64(m.Orig))
	binary.BigEndian.PutUint64(b[32:], uint64(m.Recv))
	binary.BigEndian.PutUint64(b[40:], uint64(m.Xmit))
	for _, e := range m.Ext {
		n := (4 + len(e.Body) + 3) &^ 3
		n = max(n, extensionMinimum)
		f := make([]byte, n)
		binary.BigEndian.PutUint16(f[0:], e.Type)
		binary.BigEndian.PutUint16(f[2:], uint16(n)) //nolint:gosec // extension fields are small
		copy(f[4:], e.Body)
		b = append(b, f...)
	}
	if m.HasMAC {
		b = binary.BigEndian.AppendUint32(b, m.KeyID)
		b = append(b, m.Digest...)
	}
	return b
}

// Auth names how a message is authenticated: nts, symmetric (a key and
// digest), crypto-nak, or none.
func (m Message) Auth() string {
	for _, e := range m.Ext {
		if e.Type == ExtAuthenticator {
			return "nts"
		}
	}
	switch {
	case m.HasMAC && len(m.Digest) > 0:
		return "symmetric"
	case m.HasMAC:
		return "crypto-nak"
	}
	return "none"
}

// Kiss returns the kiss code of a kiss-o'-death message, or "".
func (m Message) Kiss() string {
	if m.Stratum != StratumKiss || (m.Mode != ModeServer && m.Mode != ModeSymPassive && m.Mode != ModeBroadcast) {
		return ""
	}
	return ascii(m.RefID)
}

func ascii(id [4]byte) string {
	s := strings.TrimRight(string(id[:]), "\x00")
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return fmt.Sprintf("%x", id)
		}
	}
	return s
}

// RefString shows the reference ID as its kind: the source name of a
// stratum 1 clock, the kiss code of stratum 0, the state code of an
// unsynchronised clock, an IPv4 address otherwise (for an IPv6 upstream
// it is a hash, shown as an address all the same).
func (m Message) RefString() string {
	if m.Stratum <= 1 || m.Stratum >= StratumUnsync {
		return ascii(m.RefID)
	}
	return netip.AddrFrom4(m.RefID).String()
}

// RefIDOf is the reference ID a server synchronised to a gives: its IPv4
// address, or the first four bytes of the MD5 of its IPv6 address.
func RefIDOf(a netip.Addr) [4]byte {
	a = a.Unmap()
	if a.Is4() {
		return a.As4()
	}
	b := a.As16()
	h := md5.Sum(b[:]) //nolint:gosec // as RFC 5905 defines it
	return [4]byte(h[:4])
}

// RootDistance is half the root delay plus the root dispersion: how far
// the server's time may be from the reference clock at the root.
func (m Message) RootDistance() time.Duration {
	return m.RootDelay.Duration()/2 + m.RootDisp.Duration()
}

// PollInterval is 2^Poll seconds, for polls between 0 and 17.
func PollInterval(poll int8) time.Duration {
	if poll < 0 || poll > 17 {
		return 0
	}
	return time.Duration(1<<poll) * time.Second
}
