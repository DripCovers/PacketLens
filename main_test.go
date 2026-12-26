package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

//go:embed testdata/fixture.pcap
var demo []byte

func TestDemo(t *testing.T) {
	var a []Frame
	if e := parse(demo, func(f Frame) { a = append(a, f) }); e != nil {
		t.Fatal(e)
	}
	if len(a) != 44 || a[0].Proto != "DNS" || !a[2].Syn || a[5].Info != "GET /atlas HTTP/1.1" || a[6].Info != "HTTP/1.1 200 OK" {
		t.Fatal("Unexpected decode")
	}
}
func TestBadInputs(t *testing.T) {
	for _, d := range [][]byte{nil, demo[:23], demo[:len(demo)-1], bytes.Repeat([]byte{0xff}, 48)} {
		if parse(d, func(Frame) {}) == nil {
			t.Error("Accepted invalid capture")
		}
	}
}
func FuzzParse(f *testing.F) {
	f.Add(demo)
	f.Fuzz(func(t *testing.T, d []byte) { parse(d, func(Frame) {}) })
}

// Larger than the old 16 MiB / 25k limits. Reuse a packet with Ethernet padding.
func TestLargeCapture(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(demo[:24])
	record := append([]byte(nil), demo[24:40]...)
	binary.LittleEndian.PutUint32(record[8:], 220)
	binary.LittleEndian.PutUint32(record[12:], 220)
	body := make([]byte, 220)
	copy(body, demo[40:40+73])
	for i := 0; i < 100000; i++ {
		buf.Write(record)
		buf.Write(body)
	}
	count := 0
	if err := parseReader(&buf, func(f Frame) error {
		count++
		if f.Size != 220 {
			return fmt.Errorf("Wrong frame size")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != 100000 {
		t.Fatalf("Expected 100000 frames, got %d", count)
	}
}

func TestLoopbackLinkTypes(t *testing.T) {
	// First TCP SYN in the fixture has a 14-byte Ethernet header and 40 bytes of IP+TCP.
	var syn []byte
	for p := 24; p+16 <= len(demo); {
		n := int(binary.LittleEndian.Uint32(demo[p+8:]))
		if n < 14 || p+16+n > len(demo) {
			break
		}
		b := demo[p+16 : p+16+n]
		f := decode(b, 1, 0)
		if f.Proto == "TCP" && f.Syn && !f.Ack {
			syn = append([]byte(nil), b[14:]...)
			break
		}
		p += 16 + n
	}
	if len(syn) != 40 {
		t.Fatalf("fixture SYN IP length %d", len(syn))
	}
	for _, v := range []struct {
		kind   int
		family []byte
	}{{0, []byte{2, 0, 0, 0}}, {0, []byte{0, 0, 0, 2}}, {108, []byte{0, 0, 0, 2}}} {
		packet := append(append([]byte{}, v.family...), syn...)
		f := decode(packet, v.kind, 1)
		if f.Size != 44 || f.Proto != "TCP" || !f.Syn || f.Src == "—" || !strings.HasPrefix(f.Details[0], "Loopback") {
			t.Fatalf("link %d decoded incorrectly: %+v", v.kind, f)
		}
		var file bytes.Buffer
		h := append([]byte(nil), demo[:24]...)
		binary.LittleEndian.PutUint32(h[20:], uint32(v.kind))
		file.Write(h)
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(packet)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(packet)))
		file.Write(rec)
		file.Write(packet)
		got := 0
		if err := parseReader(&file, func(f Frame) error {
			got++
			if f.Proto != "TCP" {
				return fmt.Errorf("Unexpected protocol %s", f.Proto)
			}
			return nil
		}); err != nil || got != 1 {
			t.Fatalf("PCAP decode %d %v", got, err)
		}
	}
	// IPv6 UDP loopback, Darwin AF_INET6 (30)
	ip := make([]byte, 48)
	ip[0] = 0x60
	ip[5] = 8
	ip[6] = 17
	ip[7] = 64
	ip[23] = 1
	ip[39] = 1
	ip[40] = 0x12
	ip[41] = 0x34
	ip[42] = 0x23
	ip[43] = 0x45
	ip[45] = 8
	f := decode(append([]byte{30, 0, 0, 0}, ip...), 0, 0)
	if f.Proto != "UDP" || f.Src != "::1" || f.Sport != 0x1234 {
		t.Fatalf("IPv6 loopback: %+v", f)
	}
	if f = decode([]byte{0}, 0, 0); f.Proto != "Undecoded" || !strings.Contains(f.Info, "Truncated") {
		t.Fatalf("malformed: %+v", f)
	}
	if f = decode([]byte{0}, 9999, 0); f.Proto != "Undecoded" || !strings.Contains(f.Info, "9999") {
		t.Fatalf("unknown: %+v", f)
	}
}
func TestAdapterMatching(t *testing.T) {
	list := adapterList("1. \\Device\\NPF_{VIRTUAL} (VMware Network Adapter VMnet8)\n2. \\Device\\NPF_{ETHERNET} (Ethernet)\n8. \\Device\\NPF_{WIFI} (WiFi)\n9. \\Device\\NPF_{WSL} (vEthernet (WSL (Hyper-V firewall)))", []localAdapter{{Name: "WiFi", IPs: []string{"192.0.2.12"}, Up: true}, {Name: "Ethernet"}, {Name: "VMware Network Adapter VMnet8", IPs: []string{"198.51.100.1"}, Up: true}}, []string{"192.0.2.12"})
	if len(list) != 4 || list[0].Name != "WiFi" || list[0].ID != 8 || !list[0].Default || list[0].Kind != "Wi-Fi" || list[0].IPs[0] != "192.0.2.12" {
		t.Fatalf("Wrong primary adapter: %+v", list)
	}
	if list[3].Status != "Disconnected" {
		t.Fatalf("Expected disconnected last: %+v", list)
	}
}
