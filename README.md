# PacketLens

PacketLens is a modern, local-first desktop packet analyzer built in Go for Windows and Linux. It makes network traffic easier to read, explore, and understand without the complexity of a full Wireshark replacement.

## Features

- Open and analyze PCAP and PCAPNG files.
- Capture live traffic from local network adapters.
- Filter packets by protocol, IP address, port, or text.
- Inspect protocol headers and packet bytes in hexadecimal and ASCII.
- Follow TCP streams with directional text and hex views.
- Save captures and export TCP stream views.
- Supports captures up to 256 MiB or 500,000 packets.
- Runs locally without sending captures or telemetry to remote servers.

## Installation

Install [Go 1.22 or newer](https://go.dev/dl/) and [Git](https://git-scm.com/downloads), then clone the repository:

```bash
git clone https://github.com/DripCovers/PacketLens.git
cd PacketLens
```

### Windows (64-bit)

Build using PowerShell or Command Prompt:

```powershell
go build -ldflags="-s -w -H=windowsgui" -o PacketLens.exe .
.\PacketLens.exe
```

The Microsoft Edge WebView2 Runtime is required and is usually already installed on Windows 10/11.

For live capture, install [Wireshark](https://www.wireshark.org/download.html) with Npcap. PacketLens uses its `dumpcap` capture utility.

### Linux (64-bit)

Install GTK 3 and WebKitGTK 4.1 or 4.0 runtime libraries. For recent Debian/Ubuntu releases:

```bash
sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0
CGO_ENABLED=0 go build -ldflags="-s -w" -o packetlens .
./packetlens
```

Some distributions use `libgtk-3-0t64` instead. For live capture, install `dumpcap` (usually provided by `wireshark-common`) and configure capture permissions according to your distribution. Offline analysis does not need dumpcap.

## Getting started

1. Launch PacketLens and open a PCAP/PCAPNG file, or select **Start capture**.
2. For live capture, choose your connected Wi-Fi or Ethernet adapter, generate some traffic, then stop the capture.
3. Select a packet to inspect its headers and bytes, or follow a TCP stream.
4. Try a filter such as `tcp.port == 443` or `ip.addr == 192.0.2.1`.
5. Save the capture before closing the app.

Normal Wi-Fi capture shows traffic visible to your own adapter, not all devices on the network. Capture only traffic you are authorized to inspect.

## Project status

PacketLens is a v3 release candidate. It supports common Ethernet, IP, loopback and Linux cooked link headers and basic TCP, UDP, DNS, ARP, ICMP and HTTP/1 decoding. TCP stream reconstruction is best effort; unsupported packets retain their raw bytes. It is not a full Wireshark replacement and does not decrypt TLS.

Run tests with `go test ./...`.

Third-party license notices are included. A project-wide license has not yet been selected.
