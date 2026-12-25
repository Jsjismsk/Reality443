package agent

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Jsjismsk/Reality443/internal/protocol"
)

// CollectMetrics gathers lightweight system metrics using /proc on Linux and safe fallbacks elsewhere.
func CollectMetrics(serviceChecker func(string) string) protocol.SystemMetrics {
	host, _ := os.Hostname()
	m := protocol.SystemMetrics{
		Hostname:     host,
		OS:           readOSName(),
		Kernel:       readKernel(),
		Arch:         runtime.GOARCH,
		AgentVersion: protocol.Version,
		Services:     map[string]string{},
		CollectedAt:  time.Now().UTC(),
	}
	if memTotal, memUsed, memPct, ok := readMemInfo(); ok {
		m.MemTotalMB = memTotal
		m.MemUsedMB = memUsed
		m.MemPercent = memPct
	}
	if cpuPct, ok := readCPUPercent(); ok {
		m.CPUPercent = cpuPct
	}
	if dTotal, dUsed, dPct, ok := readDisk("/"); ok {
		m.DiskTotalGB = dTotal
		m.DiskUsedGB = dUsed
		m.DiskPercent = dPct
	}
	if rx, tx, ok := readNetBytes(); ok {
		m.NetRxBytes = rx
		m.NetTxBytes = tx
	}
	if up, ok := readUptime(); ok {
		m.UptimeSeconds = up
	}
	if load, ok := readLoadAvg(); ok {
		m.LoadAvg1 = load
	}
	if serviceChecker != nil {
		for svc := range protocol.AllowedServices {
			m.Services[svc] = serviceChecker(svc)
		}
	}
	return m
}

func readOSName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
			}
		}
	}
	return runtime.GOOS + " " + runtime.GOARCH
}

func readKernel() string {
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return runtime.GOOS
}

func readMemInfo() (totalMB, usedMB int64, pct float64, ok bool) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, false
	}
	var totalKB, availKB int64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseInt(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseInt(fields[1], 10, 64)
		}
	}
	if totalKB <= 0 {
		return 0, 0, 0, false
	}
	usedKB := totalKB - availKB
	return totalKB / 1024, usedKB / 1024, float64(usedKB) * 100.0 / float64(totalKB), true
}

func readCPUPercent() (float64, bool) {
	sample := func() (idle, total uint64, ok bool) {
		b, err := os.ReadFile("/proc/stat")
		if err != nil {
			return 0, 0, false
		}
		lines := strings.Split(string(b), "\n")
		if len(lines) == 0 || !strings.HasPrefix(lines[0], "cpu ") {
			return 0, 0, false
		}
		fields := strings.Fields(lines[0])[1:]
		for i, f := range fields {
			v, _ := strconv.ParseUint(f, 10, 64)
			total += v
			if i == 3 || i == 4 {
				idle += v
			}
		}
		return idle, total, total > 0
	}
	i1, t1, ok := sample()
	if !ok {
		return 0, false
	}
	time.Sleep(100 * time.Millisecond)
	i2, t2, ok := sample()
	if !ok || t2 <= t1 {
		return 0, false
	}
	dt := float64(t2 - t1)
	di := float64(i2 - i1)
	return (dt - di) * 100.0 / dt, true
}

func readDisk(path string) (totalGB, usedGB, pct float64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, false
	}
	total := float64(st.Blocks) * float64(st.Bsize)
	free := float64(st.Bavail) * float64(st.Bsize)
	if total <= 0 {
		return 0, 0, 0, false
	}
	used := total - free
	return total / (1 << 30), used / (1 << 30), used * 100.0 / total, true
}

func readNetBytes() (rx, tx int64, ok bool) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n")[2:] {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		r, _ := strconv.ParseInt(fields[0], 10, 64)
		t, _ := strconv.ParseInt(fields[8], 10, 64)
		rx += r
		tx += t
	}
	return rx, tx, true
}

func readUptime() (int64, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, false
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, false
	}
	return int64(f), true
}

func readLoadAvg() (float64, bool) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, false
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	return f, err == nil
}
