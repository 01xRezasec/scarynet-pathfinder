//go:build linux

package discovery

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func collect() (Inventory, error) {
	host, err := os.Hostname()
	if err != nil {
		return Inventory{}, fmt.Errorf("read hostname: %w", err)
	}
	inv := Inventory{
		SchemaVersion: "1",
		Collector:     "linux-local-read-only",
		CollectedAt:   time.Now().UTC(),
		Hostname:      host,
		Platform:      readOSRelease(),
		Architecture:  runtime.GOARCH,
		Interfaces:    []Interface{},
		Routes:        []Route{},
		Listeners:     []Listener{},
		Processes:     []Process{},
		Limitations: []string{
			"Only the local Linux host is inspected; this is not an organization-wide inventory.",
			"Process and socket visibility is limited by the current user's permissions and namespaces.",
			"Container, cloud control-plane, directory-service, and remote-host assets are not queried.",
			"Network discovery, port scanning, authentication attempts, and exploitation are not performed.",
		},
	}
	if data, readErr := os.ReadFile("/proc/sys/kernel/osrelease"); readErr == nil {
		inv.Kernel = strings.TrimSpace(string(data))
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return Inventory{}, fmt.Errorf("enumerate interfaces: %w", err)
	}
	for _, iface := range ifaces {
		item := Interface{
			Name:      iface.Name,
			MAC:       iface.HardwareAddr.String(),
			Flags:     strings.Split(iface.Flags.String(), "|"),
			Addresses: []string{},
		}
		addrs, addrErr := iface.Addrs()
		if addrErr == nil {
			for _, addr := range addrs {
				item.Addresses = append(item.Addresses, addr.String())
			}
		}
		inv.Interfaces = append(inv.Interfaces, item)
	}
	inv.Routes = readRoutes()
	inv.Listeners = readListeners()
	inv.Processes = readProcesses()
	return inv, nil
}

func readOSRelease() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	return runtime.GOOS
}

func readRoutes() []Route {
	file, err := os.Open("/proc/net/route")
	if err != nil {
		return []Route{}
	}
	defer file.Close()
	routes := []Route{}
	scanner := bufio.NewScanner(file)
	if scanner.Scan() { /* header */
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 {
			continue
		}
		dest, dErr := decodeIPv4Hex(fields[1])
		gateway, gErr := decodeIPv4Hex(fields[2])
		mask, mErr := decodeIPv4Hex(fields[7])
		if dErr != nil || gErr != nil || mErr != nil {
			continue
		}
		maskIP := net.ParseIP(mask).To4()
		if maskIP == nil {
			continue
		}
		prefix, _ := net.IPMask(maskIP).Size()
		routes = append(routes, Route{Destination: dest + "/" + strconv.Itoa(prefix), Gateway: gateway, Interface: fields[0]})
	}
	return routes
}

func decodeIPv4Hex(value string) (string, error) {
	if len(value) != 8 {
		return "", fmt.Errorf("invalid IPv4 route value")
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return "", err
	}
	return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), nil
}

func readListeners() []Listener {
	out := []Listener{}
	for _, spec := range []struct{ file, protocol string }{
		{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"},
	} {
		file, err := os.Open(spec.file)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(file)
		if scanner.Scan() { /* header */
		}
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			if spec.protocol == "tcp" || spec.protocol == "tcp6" {
				if fields[3] != "0A" {
					continue
				}
			}
			hostPort := strings.Split(fields[1], ":")
			if len(hostPort) != 2 {
				continue
			}
			portValue, err := strconv.ParseUint(hostPort[1], 16, 16)
			if err != nil {
				continue
			}
			address := decodeProcAddress(hostPort[0], spec.protocol == "tcp6" || spec.protocol == "udp6")
			state := "bound"
			if spec.protocol == "tcp" || spec.protocol == "tcp6" {
				state = "LISTEN"
			}
			out = append(out, Listener{Protocol: spec.protocol, Address: address, Port: uint16(portValue), State: state})
		}
		_ = file.Close()
	}
	return out
}

func decodeProcAddress(value string, ipv6 bool) string {
	raw, err := hex.DecodeString(value)
	if err != nil {
		return value
	}
	if !ipv6 && len(raw) == 4 {
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String()
	}
	if ipv6 && len(raw) == 16 {
		// Linux procfs stores each 32-bit word in host byte order.
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		return net.IP(raw).String()
	}
	return value
}

func readProcesses() []Process {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []Process{}
	}
	out := []Process{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || !entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(data))
		if name != "" {
			out = append(out, Process{PID: pid, Name: name})
		}
	}
	return out
}
