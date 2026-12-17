package ntp

import (
	"encoding/binary"
	"fmt"
)

// Control is a mode 6 control message, as ntpq sends.
type Control struct {
	Version  uint8
	Response bool
	Error    bool
	More     bool
	Opcode   uint8
	Seq      uint16
	Status   uint16
	Assoc    uint16
	Offset   uint16
	Count    uint16
	Data     []byte
}

// Control opcodes.
const (
	OpReadStat  uint8 = 1
	OpReadVar   uint8 = 2
	OpWriteVar  uint8 = 3
	OpReadClock uint8 = 4
	OpConfigure uint8 = 8
	OpReadMRU   uint8 = 10
	OpReqNonce  uint8 = 12
)

var opNames = map[uint8]string{
	1: "readstat", 2: "readvar", 3: "writevar", 4: "readclock", 5: "writeclock",
	6: "setrap", 7: "asyncmsg", 8: "configure", 9: "saveconfig", 10: "readmru",
	11: "readordlist", 12: "reqnonce", 31: "unsetrap",
}

// OpName names a control opcode.
func OpName(op uint8) string {
	if n, ok := opNames[op]; ok {
		return n
	}
	return fmt.Sprintf("opcode %d", op)
}

// ParseControl reads a mode 6 message.
func ParseControl(b []byte) (Control, error) {
	if len(b) < 12 {
		return Control{}, ErrShort
	}
	if b[0]&7 != ModeControl {
		return Control{}, ErrMode
	}
	c := Control{
		Version: b[0] >> 3 & 7, Response: b[1]&0x80 != 0, Error: b[1]&0x40 != 0, More: b[1]&0x20 != 0, Opcode: b[1] & 0x1f,
		Seq: binary.BigEndian.Uint16(b[2:]), Status: binary.BigEndian.Uint16(b[4:]), Assoc: binary.BigEndian.Uint16(b[6:]),
		Offset: binary.BigEndian.Uint16(b[8:]), Count: binary.BigEndian.Uint16(b[10:]),
	}
	c.Data = b[12:min(len(b), 12+int(c.Count))]
	return c, nil
}

// Marshal builds the message, padded to a multiple of four bytes.
func (c Control) Marshal() []byte {
	b := make([]byte, 12, 12+len(c.Data)+3)
	b[0] = (c.Version&7)<<3 | ModeControl
	b[1] = c.Opcode & 0x1f
	if c.Response {
		b[1] |= 0x80
	}
	if c.Error {
		b[1] |= 0x40
	}
	if c.More {
		b[1] |= 0x20
	}
	binary.BigEndian.PutUint16(b[2:], c.Seq)
	binary.BigEndian.PutUint16(b[4:], c.Status)
	binary.BigEndian.PutUint16(b[6:], c.Assoc)
	binary.BigEndian.PutUint16(b[8:], c.Offset)
	binary.BigEndian.PutUint16(b[10:], uint16(len(c.Data))) //nolint:gosec // control data is small
	b = append(b, c.Data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// Private is a mode 7 message, the old ntpdc protocol.
type Private struct {
	Version  uint8
	Response bool
	More     bool
	Auth     bool
	Seq      uint8
	Impl     uint8
	Request  uint8
	Err      uint8
	Items    uint16
	ItemSize uint16
	Data     []byte
}

// Private request codes.
const (
	ReqPeerList    uint8 = 0
	ReqPeerListSum uint8 = 1
	ReqSysInfo     uint8 = 4
	ReqMonGetList  uint8 = 20
	ReqMonGetList1 uint8 = 42
)

var reqNames = map[uint8]string{
	0: "peer_list", 1: "peer_list_sum", 2: "peer_info", 4: "sys_info", 5: "sys_stats",
	6: "io_stats", 7: "mem_stats", 9: "timer_stats", 20: "mon_getlist", 42: "mon_getlist_1",
}

// RequestName names a private request code.
func RequestName(r uint8) string {
	if n, ok := reqNames[r]; ok {
		return n
	}
	return fmt.Sprintf("request %d", r)
}

// Monlist reports whether the request asks for the monitor list, the
// classic amplification request.
func (p Private) Monlist() bool {
	return p.Request == ReqMonGetList || p.Request == ReqMonGetList1
}

// ParsePrivate reads a mode 7 message.
func ParsePrivate(b []byte) (Private, error) {
	if len(b) < 8 {
		return Private{}, ErrShort
	}
	if b[0]&7 != ModePrivate {
		return Private{}, ErrMode
	}
	p := Private{
		Response: b[0]&0x80 != 0, More: b[0]&0x40 != 0, Version: b[0] >> 3 & 7,
		Auth: b[1]&0x80 != 0, Seq: b[1] & 0x7f, Impl: b[2], Request: b[3],
		Err: b[4] >> 4, Items: binary.BigEndian.Uint16(b[4:]) & 0x0fff, ItemSize: binary.BigEndian.Uint16(b[6:]) & 0x0fff,
	}
	p.Data = b[8:]
	return p, nil
}

// Marshal builds the message.
func (p Private) Marshal() []byte {
	b := make([]byte, 8, 8+len(p.Data))
	b[0] = (p.Version&7)<<3 | ModePrivate
	if p.Response {
		b[0] |= 0x80
	}
	if p.More {
		b[0] |= 0x40
	}
	b[1] = p.Seq & 0x7f
	if p.Auth {
		b[1] |= 0x80
	}
	b[2], b[3] = p.Impl, p.Request
	binary.BigEndian.PutUint16(b[4:], uint16(p.Err)<<12|p.Items&0x0fff)
	binary.BigEndian.PutUint16(b[6:], p.ItemSize&0x0fff)
	return append(b, p.Data...)
}
