package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

//go:embed index.html
var page string

type Frame struct {
	Src, Dst, Proto, Info, Raw, Payload string
	Sport, Dport                        int
	Seq                                 uint32
	Syn, Ack                            bool
	Time                                float64
	Size                                int
	Details                             []string
}

func decode(b []byte, link int, t float64) (f Frame) {
	f = Frame{Raw: hex.EncodeToString(b), Time: t, Size: len(b), Proto: "Undecoded", Src: "—", Dst: "—"}
	defer func() {
		if recover() != nil {
			f.Info = "Malformed packet"
		}
	}()
	var next gopacket.LayerType
	add := func(s string, a ...any) { f.Details = append(f.Details, fmt.Sprintf(s, a...)) }
	switch link {
	case 0, 108:
		if len(b) < 4 {
			f.Info = "Truncated loopback header"
			return
		}
		af := binary.BigEndian.Uint32(b)
		if link == 0 && af > 255 {
			af = binary.LittleEndian.Uint32(b)
		}
		b = b[4:]
		add("Loopback\nAddress family %d", af)
		if len(b) == 0 {
			f.Info = "Missing IP packet"
			return
		}
		switch {
		case af == 2 && b[0]>>4 == 4:
			next = layers.LayerTypeIPv4
		case (af == 10 || af == 23 || af == 24 || af == 28 || af == 30) && b[0]>>4 == 6:
			next = layers.LayerTypeIPv6
		default:
			f.Info = fmt.Sprintf("Unrecognized loopback address family %d", af)
			return
		}
	case 1:
		next = layers.LayerTypeEthernet
	case 113:
		next = layers.LayerTypeLinuxSLL
	case 101, 228, 229:
		if len(b) > 0 && b[0]>>4 == 6 {
			next = layers.LayerTypeIPv6
		} else {
			next = layers.LayerTypeIPv4
		}
	case 276:
		if len(b) < 20 {
			return
		}
		next = layers.EthernetType(binary.BigEndian.Uint16(b)).LayerType()
		b = b[20:]
	default:
		f.Info = fmt.Sprintf("Unsupported link type %d", link)
		return
	}
	for depth := 0; depth < 8; depth++ {
		var l gopacket.DecodingLayer
		switch next {
		case layers.LayerTypeEthernet:
			l = &layers.Ethernet{}
		case layers.LayerTypeLinuxSLL:
			l = &layers.LinuxSLL{}
		case layers.LayerTypeDot1Q:
			l = &layers.Dot1Q{}
		case layers.LayerTypeIPv4:
			l = &layers.IPv4{}
		case layers.LayerTypeIPv6:
			l = &layers.IPv6{}
		case layers.LayerTypeTCP:
			l = &layers.TCP{}
		case layers.LayerTypeUDP:
			l = &layers.UDP{}
		case layers.LayerTypeARP:
			l = &layers.ARP{}
		case layers.LayerTypeICMPv4:
			l = &layers.ICMPv4{}
		case layers.LayerTypeICMPv6:
			l = &layers.ICMPv6{}
		default:
			return
		}
		if err := l.DecodeFromBytes(b, gopacket.NilDecodeFeedback); err != nil {
			f.Info = err.Error()
			return
		}
		b = l.LayerPayload()
		next = l.NextLayerType()
		switch x := l.(type) {
		case *layers.Ethernet:
			f.Proto = "Ethernet"
			f.Info = x.EthernetType.String()
			f.Src = x.SrcMAC.String()
			f.Dst = x.DstMAC.String()
			add("Ethernet II\n%s → %s\nType %s", f.Src, f.Dst, x.EthernetType)
		case *layers.ARP:
			f.Proto = "ARP"
			f.Info = fmt.Sprintf("Operation %d · %s → %s", x.Operation, net.IP(x.SourceProtAddress), net.IP(x.DstProtAddress))
			add("ARP\n%s", f.Info)
			return
		case *layers.IPv4:
			f.Src = x.SrcIP.String()
			f.Dst = x.DstIP.String()
			f.Proto = x.Protocol.String()
			add("IPv4\n%s → %s\nTTL %d · ID %d · Length %d\nFlags %s · Offset %d · Checksum 0x%04x", f.Src, f.Dst, x.TTL, x.Id, x.Length, x.Flags, x.FragOffset, x.Checksum)
			if x.FragOffset != 0 || x.Flags&layers.IPv4MoreFragments != 0 {
				f.Info = "IP fragment"
				return
			}
		case *layers.IPv6:
			f.Src = x.SrcIP.String()
			f.Dst = x.DstIP.String()
			f.Proto = x.NextHeader.String()
			add("IPv6\n%s → %s\nHop limit %d · Flow label %d", f.Src, f.Dst, x.HopLimit, x.FlowLabel)
		case *layers.ICMPv6:
			f.Proto = "ICMPv6"
			f.Info = x.TypeCode.String()
			add("ICMPv6\n%s", f.Info)
			return
		case *layers.ICMPv4:
			f.Proto = "ICMP"
			f.Info = x.TypeCode.String()
			add("ICMP\n%s · ID %d · Sequence %d", f.Info, x.Id, x.Seq)
			return
		case *layers.TCP:
			f.Proto = "TCP"
			f.Sport = int(x.SrcPort)
			f.Dport = int(x.DstPort)
			f.Seq = x.Seq
			f.Syn = x.SYN
			f.Ack = x.ACK
			flags := ""
			for i, on := range []bool{x.SYN, x.ACK, x.PSH, x.FIN, x.RST, x.URG, x.ECE, x.CWR} {
				if on {
					flags += strings.Fields("SYN ACK PSH FIN RST URG ECE CWR")[i] + " "
				}
			}
			f.Info = fmt.Sprintf("%d → %d  [%s]  Len=%d", f.Sport, f.Dport, strings.TrimSpace(flags), len(b))
			add("TCP\n%s\nSequence %d · Ack %d\nWindow %d · Header %d bytes · Checksum 0x%04x", f.Info, x.Seq, x.Ack, x.Window, x.DataOffset*4, x.Checksum)
			f.Payload = hex.EncodeToString(b)
			line := string(bytes.SplitN(b[:min(200, len(b))], []byte("\r\n"), 2)[0])
			if strings.HasPrefix(line, "HTTP/1.") || strings.Contains(line, " HTTP/1.") {
				f.Proto = "HTTP"
				f.Info = line
				add("HTTP\n%s", line)
			}
			return
		case *layers.UDP:
			f.Proto = "UDP"
			f.Sport = int(x.SrcPort)
			f.Dport = int(x.DstPort)
			f.Info = fmt.Sprintf("%d → %d  Len=%d", f.Sport, f.Dport, len(b))
			add("UDP\n%s · Checksum 0x%04x", f.Info, x.Checksum)
			if (f.Sport == 53 || f.Dport == 53) && len(b) >= 12 {
				f.Proto = "DNS"
				kind := "Query"
				if b[2]&128 != 0 {
					kind = "Response"
				}
				var parts []string
				for p := 12; p < len(b) && p < 267; {
					n := int(b[p])
					p++
					if n == 0 || n > 63 || p+n > len(b) {
						break
					}
					parts = append(parts, string(b[p:p+n]))
					p += n
				}
				f.Info = kind + "  " + strings.Join(parts, ".")
				add("DNS\n%s\nID %d · Answers %d · RCODE %d", f.Info, binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[6:]), b[3]&15)
			}
			return
		}
	}
	return
}

const limit = 256 << 20
const maxFrames = 500000
const maxFrameSize = 1 << 20

// The capture is decoded one record at a time. Only the current block is buffered.
func parse(data []byte, emit func(Frame)) error {
	return parseReader(bytes.NewReader(data), func(f Frame) error { emit(f); return nil })
}

type pcapHeader struct {
	order binary.ByteOrder
	scale float64
	link  int
}

func readPcapHeader(h []byte) (v pcapHeader, err error) {
	if len(h) != 24 {
		return v, fmt.Errorf("Invalid PCAP header")
	}
	v.order = binary.LittleEndian
	if h[0] == 0xa1 {
		v.order = binary.BigEndian
	}
	switch v.order.Uint32(h) {
	case 0xa1b2c3d4:
		v.scale = 1e6
	case 0xa1b23c4d:
		v.scale = 1e9
	default:
		return v, fmt.Errorf("Invalid PCAP magic")
	}
	v.link = int(v.order.Uint32(h[20:]) & 0xffff)
	return v, nil
}
func readPcapFrame(r io.Reader, h pcapHeader) (f Frame, record []byte, err error) {
	record = make([]byte, 16)
	if _, err = io.ReadFull(r, record); err != nil {
		return
	}
	n := h.order.Uint32(record[8:])
	if n > maxFrameSize {
		return f, nil, fmt.Errorf("Packet exceeds 1 MiB")
	}
	b := make([]byte, int(n))
	if _, err = io.ReadFull(r, b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return
	}
	f = decode(b, h.link, float64(h.order.Uint32(record))+float64(h.order.Uint32(record[4:]))/h.scale)
	return
}
func parseReader(src io.Reader, emit func(Frame) error) error {
	r := bufio.NewReaderSize(src, 64<<10)
	magic, err := r.Peek(4)
	if err != nil {
		return fmt.Errorf("Invalid or truncated capture")
	}
	count := 0
	push := func(f Frame) error {
		count++
		if count > maxFrames {
			return fmt.Errorf("Capture exceeds 500,000 packets")
		}
		return emit(f)
	}
	if string(magic) != "\x0a\x0d\x0d\x0a" {
		b := make([]byte, 24)
		if _, err = io.ReadFull(r, b); err != nil {
			return err
		}
		h, err := readPcapHeader(b)
		if err != nil {
			return err
		}
		for {
			f, _, err := readPcapFrame(r, h)
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if err = push(f); err != nil {
				return err
			}
		}
	}
	var order binary.ByteOrder = binary.LittleEndian
	var links []int
	var scales []float64
	var offsets []float64
	for {
		head := make([]byte, 8)
		_, err := io.ReadFull(r, head)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		prefix := []byte{}
		if string(head[:4]) == "\x0a\x0d\x0d\x0a" {
			prefix = make([]byte, 4)
			if _, err = io.ReadFull(r, prefix); err != nil {
				return err
			}
			if prefix[0] == 0x1a {
				order = binary.BigEndian
			} else {
				order = binary.LittleEndian
			}
			if order.Uint32(prefix) != 0x1a2b3c4d {
				return fmt.Errorf("Invalid PCAPNG byte order")
			}
			links = nil
			scales = nil
			offsets = nil
		}
		n := int(order.Uint32(head[4:]))
		if n < 12+len(prefix) || n%4 != 0 || n > 16<<20 {
			return fmt.Errorf("Invalid or oversized PCAPNG block")
		}
		rest := make([]byte, n-8-len(prefix))
		if _, err = io.ReadFull(r, rest); err != nil {
			return err
		}
		if int(order.Uint32(rest[len(rest)-4:])) != n {
			return fmt.Errorf("Invalid PCAPNG block length")
		}
		b := append(prefix, rest[:len(rest)-4]...)
		switch order.Uint32(head) {
		case 0x0a0d0d0a:
			if len(b) < 16 {
				return fmt.Errorf("Truncated section")
			}
		case 1:
			if len(b) < 8 {
				return fmt.Errorf("Truncated interface")
			}
			links = append(links, int(order.Uint16(b)))
			scale := 1e6
			offset := 0.
			for v := b[8:]; len(v) >= 4; {
				k, m := order.Uint16(v), int(order.Uint16(v[2:]))
				end := 4 + ((m + 3) &^ 3)
				if end > len(v) {
					return fmt.Errorf("Invalid interface option")
				}
				if k == 0 {
					break
				}
				if k == 9 && m == 1 {
					scale = 1.
					base := 10.
					if v[4] > 127 {
						base = 2
					}
					for i := byte(0); i < v[4]&127; i++ {
						scale *= base
					}
				}
				if k == 14 && m == 8 {
					offset = float64(int64(order.Uint64(v[4:])))
				}
				v = v[end:]
			}
			scales = append(scales, scale)
			offsets = append(offsets, offset)
		case 6:
			if len(b) < 20 {
				return fmt.Errorf("Truncated packet")
			}
			i, m := int(order.Uint32(b)), int(order.Uint32(b[12:]))
			if i >= len(links) || m > len(b)-20 || m > maxFrameSize {
				return fmt.Errorf("Invalid packet")
			}
			t := (float64(order.Uint32(b[4:]))*4294967296+float64(order.Uint32(b[8:])))/scales[i] + offsets[i]
			if err = push(decode(b[20:20+m], links[i], t)); err != nil {
				return err
			}
		case 3:
			if len(b) < 4 || len(links) == 0 {
				return fmt.Errorf("Invalid simple packet")
			}
			m := min(int(order.Uint32(b)), len(b)-4)
			if m > maxFrameSize {
				return fmt.Errorf("Packet exceeds 1 MiB")
			}
			if err = push(decode(b[4:4+m], links[0], 0)); err != nil {
				return err
			}
		case 2:
			return fmt.Errorf("Obsolete packet blocks are unsupported")
		}
	}
}
func dump() string {
	if runtime.GOOS == "windows" {
		p := filepath.Join(os.Getenv("ProgramFiles"), "Wireshark", "dumpcap.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "dumpcap"
}
func live(w http.ResponseWriter, r *http.Request) error {
	i, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil || i < 1 {
		return fmt.Errorf("Choose an interface")
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	c := captureCommand(ctx, dump(), "-i", strconv.Itoa(i), "-P", "-w", "-", "-q", "-c", strconv.Itoa(maxFrames), "-a", "filesize:262144")
	pipe, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err = c.Start(); err != nil {
		return fmt.Errorf("Cannot launch dumpcap: %w", err)
	}
	waited := false
	defer func() {
		cancel()
		if !waited {
			c.Wait()
		}
	}()
	finish := func() error {
		e := c.Wait()
		waited = true
		if e != nil && ctx.Err() == nil {
			return fmt.Errorf("Capture failed: %s", strings.TrimSpace(stderr.String()))
		}
		return nil
	}
	h := make([]byte, 24)
	if _, err = io.ReadFull(pipe, h); err != nil {
		if e := finish(); e != nil {
			return e
		}
		return fmt.Errorf("No capture header received")
	}
	info, err := readPcapHeader(h)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	if err = enc.Encode(map[string]string{"header": hex.EncodeToString(h)}); err != nil {
		return err
	}
	w.(http.Flusher).Flush()
	size, count := 24, 0
	for {
		f, record, err := readPcapFrame(pipe, info)
		if err == io.EOF {
			if e := finish(); e != nil {
				return e
			}
			reason := "Capture ended"
			if count >= maxFrames || size >= limit-262144 {
				reason = "Session safety limit reached"
			}
			return enc.Encode(map[string]string{"end": reason})
		}
		if err != nil {
			return err
		}
		if count >= maxFrames || size+16+f.Size > limit {
			return enc.Encode(map[string]string{"end": "Session safety limit reached"})
		}
		if err = enc.Encode(struct {
			Frame  Frame  `json:"frame"`
			Record string `json:"record"`
		}{f, hex.EncodeToString(record)}); err != nil {
			return err
		}
		size += 16 + f.Size
		count++
		w.(http.Flusher).Flush()
	}
}
func main() {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	key := make([]byte, 24)
	if _, err = rand.Read(key); err != nil {
		log.Fatal(err)
	}
	root := "/" + hex.EncodeToString(key) + "/"
	url := "http://" + ln.Addr().String() + root
	http.HandleFunc(root, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'")
		if r.Host != ln.Addr().String() {
			http.Error(w, "Forbidden", 403)
			return
		}
		if r.URL.Path == root {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, page)
			return
		}
		if r.Method != "POST" || r.Header.Get("X-Local") != "1" {
			http.Error(w, "Forbidden", 403)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, root) {
		case "interfaces":
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			out, e := captureCommand(ctx, dump(), "-D").Output()
			if e != nil {
				http.Error(w, "Live capture needs Wireshark dumpcap and capture permissions.", 400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(adapterList(string(out), localInterfaces(), defaultRouteIPs()))
		case "save":
			saveNative(w, r)
		case "live":
			if e := live(w, r); e != nil {
				json.NewEncoder(w).Encode(map[string]string{"error": e.Error()})
			}
		case "read":
			// Spool the upload to disk so Go does not retain the entire capture.
			tmp, e := os.CreateTemp("", "packetlens-*.capture")
			if e != nil {
				http.Error(w, "Cannot open temporary file", 500)
				return
			}
			defer os.Remove(tmp.Name())
			defer tmp.Close()
			if _, e = io.Copy(tmp, http.MaxBytesReader(w, r.Body, limit)); e != nil {
				http.Error(w, "Upload failed (maximum 256 MiB)", 400)
				return
			}
			if _, e = tmp.Seek(0, 0); e != nil {
				http.Error(w, "Cannot read temporary file", 500)
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			enc := json.NewEncoder(w)
			count := 0
			e = parseReader(tmp, func(f Frame) error {
				if r.Context().Err() != nil {
					return r.Context().Err()
				}
				if e := enc.Encode(f); e != nil {
					return e
				}
				count++
				if count%256 == 0 {
					w.(http.Flusher).Flush()
				}
				return nil
			})
			if e != nil {
				enc.Encode(map[string]string{"error": e.Error()})
			} else {
				enc.Encode(map[string]bool{"done": true})
			}

		default:
			http.NotFound(w, r)
		}
	})
	// Browser mode is retained for development and testing.
	if len(os.Args) > 1 && os.Args[1] == "--browser" {
		fmt.Println("PacketLens • Open", url, "\nKeep this window open. Ctrl+C to quit.")
		if runtime.GOOS == "windows" {
			exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		} else {
			exec.Command("xdg-open", url).Start()
		}
		log.Fatal(http.Serve(ln, nil))
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &http.Server{BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		if e := server.Serve(ln); e != nil && e != http.ErrServerClosed {
			log.Print(e)
		}
	}()
	err = runDesktop(url + "?desktop=1")
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	server.Shutdown(shutdown)
	if err != nil {
		desktopError(err)
	}
}
