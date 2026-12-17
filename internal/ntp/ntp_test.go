package ntp

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 10, 9, 0, 0, 250_000_000, time.UTC)

func TestTimeRoundTrip(t *testing.T) {
	for _, tm := range []time.Time{t0, time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2040, 5, 1, 12, 0, 0, 500_000_000, time.UTC)} {
		got := TimeOf(tm).Time(tm)
		if d := got.Sub(tm); d < -time.Microsecond || d > time.Microsecond {
			t.Errorf("%s came back as %s", tm, got)
		}
	}
	// A stamp of 2040 has wrapped; the pivot picks the right era.
	late := time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)
	if TimeOf(late)>>32 > TimeOf(t0)>>32 {
		t.Fatal("2040 should have wrapped")
	}
	if !Time(0).Time(t0).IsZero() || !Time(0).IsZero() {
		t.Fatal("zero")
	}
}

func TestSubAndAdd(t *testing.T) {
	a := TimeOf(t0)
	b := a.Add(1500 * time.Millisecond)
	if d := b.Sub(a); d < 1499*time.Millisecond || d > 1501*time.Millisecond {
		t.Fatal(d)
	}
	if d := a.Sub(b); d > -1499*time.Millisecond || d < -1501*time.Millisecond {
		t.Fatal(d)
	}
	if d := a.Add(-3 * time.Hour).Sub(a); d < -3*time.Hour-time.Millisecond || d > -3*time.Hour+time.Millisecond {
		t.Fatal(d)
	}
}

func TestShort(t *testing.T) {
	s := ShortOf(250 * time.Millisecond)
	if s != 0x4000 || s.Duration() != 250*time.Millisecond {
		t.Fatal(s, s.Duration())
	}
	if ShortOf(-time.Second) != 0 || ShortOf(100000*time.Hour) != 0xffffffff {
		t.Fatal("saturation")
	}
}

func TestMessageRoundTrip(t *testing.T) {
	m := Message{
		Leap: LeapAdd, Version: 4, Mode: ModeServer, Stratum: 2, Poll: 6, Precision: -23,
		RootDelay: ShortOf(20 * time.Millisecond), RootDisp: ShortOf(5 * time.Millisecond),
		RefID: [4]byte{198, 51, 100, 10}, Ref: TimeOf(t0.Add(-time.Minute)), Orig: TimeOf(t0),
		Recv: TimeOf(t0.Add(time.Millisecond)), Xmit: TimeOf(t0.Add(2 * time.Millisecond)),
	}
	b := m.Marshal()
	if len(b) != 48 {
		t.Fatal(len(b))
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Leap != LeapAdd || got.Version != 4 || got.Mode != ModeServer || got.Stratum != 2 || got.Poll != 6 || got.Precision != -23 ||
		got.RefID != m.RefID || got.Xmit != m.Xmit || got.Orig != m.Orig || got.Recv != m.Recv || got.Ref != m.Ref || got.Auth() != "none" {
		t.Fatalf("%+v", got)
	}
	if rd := got.RootDistance(); got.RefString() != "198.51.100.10" || got.Kiss() != "" || rd < 14900*time.Microsecond || rd > 15100*time.Microsecond {
		t.Fatal(got.RefString(), got.RootDistance())
	}
	if v, mode, ok := ModeOf(b); !ok || v != 4 || mode != ModeServer || ModeName(mode) != "server" {
		t.Fatal(v, mode)
	}
	if _, _, ok := ModeOf(nil); ok {
		t.Fatal("empty")
	}
}

func TestAuthentication(t *testing.T) {
	sym := Message{Version: 4, Mode: ModeClient, HasMAC: true, KeyID: 7, Digest: bytes.Repeat([]byte{0xaa}, 20)}
	got, err := Parse(sym.Marshal())
	if err != nil || got.Auth() != "symmetric" || got.KeyID != 7 || len(got.Digest) != 20 {
		t.Fatalf("%+v %v", got, err)
	}
	md5mac := Message{Version: 3, Mode: ModeClient, HasMAC: true, KeyID: 1, Digest: make([]byte, 16)}
	if got, err := Parse(md5mac.Marshal()); err != nil || got.Auth() != "symmetric" {
		t.Fatal(err)
	}
	nak := Message{Version: 4, Mode: ModeServer, HasMAC: true}
	if got, err := Parse(nak.Marshal()); err != nil || got.Auth() != "crypto-nak" {
		t.Fatal(err, got.Auth())
	}
	nts := Message{Version: 4, Mode: ModeClient, Ext: []Extension{
		{Type: ExtUniqueID, Body: make([]byte, 32)},
		{Type: ExtCookie, Body: make([]byte, 100)},
		{Type: ExtAuthenticator, Body: make([]byte, 40)},
	}}
	got, err = Parse(nts.Marshal())
	if err != nil || got.Auth() != "nts" || len(got.Ext) != 3 || got.Ext[1].Type != ExtCookie || len(got.Ext[1].Body) != 100 {
		t.Fatalf("%+v %v", got, err)
	}
	// A short extension is padded to the 16-byte minimum.
	small := Message{Version: 4, Mode: ModeClient, Ext: []Extension{{Type: 0x0999, Body: []byte{1}}}}
	if b := small.Marshal(); len(b) != 48+16 {
		t.Fatal(len(b))
	}
}

func TestParseErrors(t *testing.T) {
	m := Message{Version: 4, Mode: ModeClient}.Marshal()
	for _, c := range []struct {
		b    []byte
		want error
	}{
		{m[:47], ErrShort},
		{append(append([]byte(nil), m...), 1, 2, 3), ErrExtension},
		{append(append([]byte(nil), m...), make([]byte, 30)...), ErrExtension},
		{append(append([]byte(nil), m...), 0, 1, 0, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0), ErrExtension},
		{Control{Opcode: OpReadVar}.Marshal(), ErrShort},
		{append(Control{Opcode: OpReadVar}.Marshal(), make([]byte, 40)...), ErrMode},
	} {
		if _, err := Parse(c.b); !errors.Is(err, c.want) {
			t.Errorf("%x: %v, want %v", c.b, err, c.want)
		}
	}
}

func TestKissAndRefIDs(t *testing.T) {
	kod := Message{Mode: ModeServer, Stratum: 0, RefID: [4]byte{'R', 'A', 'T', 'E'}}
	if kod.Kiss() != "RATE" || kod.RefString() != "RATE" {
		t.Fatal(kod.Kiss())
	}
	if (Message{Mode: ModeClient, RefID: [4]byte{'R', 'A', 'T', 'E'}}).Kiss() != "" {
		t.Fatal("a client sends no kiss")
	}
	gps := Message{Mode: ModeServer, Stratum: 1, RefID: [4]byte{'G', 'P', 'S', 0}}
	if gps.RefString() != "GPS" {
		t.Fatal(gps.RefString())
	}
	unsync := Message{Mode: ModeServer, Stratum: 16, RefID: [4]byte{'I', 'N', 'I', 'T'}}
	if unsync.RefString() != "INIT" {
		t.Fatal(unsync.RefString())
	}
	odd := Message{Mode: ModeServer, Stratum: 1, RefID: [4]byte{1, 2, 3, 4}}
	if odd.RefString() != "01020304" {
		t.Fatal(odd.RefString())
	}
	if RefIDOf(netip.MustParseAddr("192.0.2.1")) != [4]byte{192, 0, 2, 1} {
		t.Fatal("v4")
	}
	if RefIDOf(netip.MustParseAddr("::ffff:192.0.2.1")) != [4]byte{192, 0, 2, 1} {
		t.Fatal("mapped")
	}
	a, b := RefIDOf(netip.MustParseAddr("2001:db8::1")), RefIDOf(netip.MustParseAddr("2001:db8::2"))
	if a == b || a == [4]byte{} {
		t.Fatal("v6 hash", a, b)
	}
}

func TestPoll(t *testing.T) {
	if PollInterval(6) != 64*time.Second || PollInterval(-1) != 0 || PollInterval(18) != 0 {
		t.Fatal("poll")
	}
}

func TestControl(t *testing.T) {
	c := Control{Version: 2, Response: true, More: true, Error: true, Opcode: OpReadVar, Seq: 9, Status: 0x0615, Assoc: 3, Offset: 0, Data: []byte("version=\"ntpd\"")}
	b := c.Marshal()
	if len(b)%4 != 0 {
		t.Fatal(len(b))
	}
	got, err := ParseControl(b)
	if err != nil || !got.Response || !got.More || !got.Error || got.Opcode != OpReadVar || got.Seq != 9 || got.Assoc != 3 || got.Status != 0x0615 || string(got.Data) != string(c.Data) || got.Version != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if OpName(OpReadVar) != "readvar" || OpName(29) != "opcode 29" {
		t.Fatal(OpName(29))
	}
	if _, err := ParseControl(b[:8]); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := ParseControl(Message{Mode: ModeClient}.Marshal()); !errors.Is(err, ErrMode) {
		t.Fatal(err)
	}
}

func TestPrivate(t *testing.T) {
	p := Private{Version: 2, Response: true, More: true, Auth: true, Seq: 5, Impl: 3, Request: ReqMonGetList1, Err: 0, Items: 6, ItemSize: 72, Data: make([]byte, 432)}
	got, err := ParsePrivate(p.Marshal())
	if err != nil || !got.Response || !got.More || !got.Auth || got.Seq != 5 || got.Impl != 3 || !got.Monlist() || got.Items != 6 || got.ItemSize != 72 || len(got.Data) != 432 {
		t.Fatalf("%+v %v", got, err)
	}
	if RequestName(ReqMonGetList1) != "mon_getlist_1" || RequestName(99) != "request 99" {
		t.Fatal(RequestName(99))
	}
	if (Private{Request: ReqSysInfo}).Monlist() {
		t.Fatal("sys_info is no monlist")
	}
	if _, err := ParsePrivate(make([]byte, 4)); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := ParsePrivate(Control{}.Marshal()); !errors.Is(err, ErrMode) {
		t.Fatal(err)
	}
}
