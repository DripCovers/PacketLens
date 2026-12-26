package main

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

type localAdapter struct {
	Name     string
	IPs      []string
	Up       bool
	Loopback bool
}
type captureAdapter struct {
	ID           int
	Device, Name string
	IPs          []string
	Status, Kind string
	Default      bool
}

func localInterfaces() []localAdapter {
	all, _ := net.Interfaces()
	var result []localAdapter
	for _, iface := range all {
		a := localAdapter{Name: iface.Name, Up: iface.Flags&net.FlagUp != 0, Loopback: iface.Flags&net.FlagLoopback != 0}
		addresses, _ := iface.Addrs()
		for _, addr := range addresses {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil {
				a.IPs = append(a.IPs, ip.String())
			}
		}
		result = append(result, a)
	}
	return result
}

// Connect selects a source address using the local route table. No data is sent.
func defaultRouteIPs() []string {
	var ips []string
	for _, addr := range []string{"192.0.2.1:9", "[2001:db8::1]:9"} {
		c, e := net.Dial("udp", addr)
		if e == nil {
			ips = append(ips, c.LocalAddr().(*net.UDPAddr).IP.String())
			c.Close()
		}
	}
	return ips
}
func adapterList(output string, local []localAdapter, defaults []string) []captureAdapter {
	result := []captureAdapter{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		num, rest, ok := strings.Cut(line, ". ")
		if !ok {
			continue
		}
		id, e := strconv.Atoi(num)
		if e != nil || id < 1 {
			continue
		}
		device := rest
		name := rest
		if pos := strings.Index(rest, " ("); pos >= 0 && strings.HasSuffix(rest, ")") {
			device = rest[:pos]
			name = rest[pos+2 : len(rest)-1]
		}
		a := captureAdapter{ID: id, Device: device, Name: name, Status: "Status unavailable", Kind: "Adapter", IPs: []string{}}
		low := strings.ToLower(name + " " + device)
		switch {
		case strings.Contains(low, "loopback") || device == "lo":
			a.Kind = "Loopback"
		case strings.Contains(low, "vmware") || strings.Contains(low, "virtual") || strings.Contains(low, "vethernet") || strings.Contains(low, "openvpn") || strings.Contains(low, "tap") || strings.Contains(low, "tun"):
			a.Kind = "Virtual / VPN"
		case strings.Contains(low, "wi-fi") || strings.Contains(low, "wifi") || strings.Contains(low, "wireless") || strings.HasPrefix(device, "wl"):
			a.Kind = "Wi-Fi"
		case strings.Contains(low, "ethernet") || strings.HasPrefix(device, "en") || strings.HasPrefix(device, "eth"):
			a.Kind = "Ethernet"
		}
		for _, v := range local {
			if !strings.EqualFold(v.Name, name) && !strings.EqualFold(v.Name, device) {
				continue
			}
			a.IPs = v.IPs
			if v.Loopback {
				a.Kind = "Loopback"
			}
			if v.Up && len(v.IPs) > 0 {
				a.Status = "Connected"
			} else if v.Up {
				a.Status = "Up · no IP"
			} else {
				a.Status = "Disconnected"
			}
			if v.Up && !v.Loopback {
				for _, ip := range v.IPs {
					for _, d := range defaults {
						if ip == d {
							a.Default = true
						}
					}
				}
			}
			break
		}
		result = append(result, a)
	}
	sort.SliceStable(result, func(i, j int) bool {
		score := func(a captureAdapter) int {
			if a.Default {
				return 0
			}
			if a.Status == "Connected" && a.Kind == "Wi-Fi" {
				return 1
			}
			if a.Status == "Connected" && a.Kind == "Ethernet" {
				return 2
			}
			if a.Status == "Connected" {
				return 3
			}
			if a.Status == "Disconnected" {
				return 5
			}
			return 4
		}
		return score(result[i]) < score(result[j])
	})
	return result
}
