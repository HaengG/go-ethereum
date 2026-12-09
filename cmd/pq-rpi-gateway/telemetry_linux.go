//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

func readHardware() hardwareSnapshot {
	s := hardwareSnapshot{at: time.Now(), rssMB: -1, tempC: -1}
	if data, err := os.ReadFile("/proc/stat"); err == nil {
		s.total, s.idle, s.cpuOK = parseCPUStat(string(data))
	}
	if data, err := os.ReadFile("/proc/self/stat"); err == nil {
		s.process, s.processOK = parseProcessStat(string(data))
	}
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "VmRSS:" {
				if kb, err := strconv.ParseFloat(fields[1], 64); err == nil {
					s.rssMB = kb / 1024
				}
			}
		}
	}
	if data, err := os.ReadFile("/sys/class/thermal/thermal_zone0/temp"); err == nil {
		if milli, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64); err == nil {
			s.tempC = milli / 1000
		}
	}
	return s
}

func parseCPUStat(data string) (total, idle uint64, ok bool) {
	fields := strings.Fields(strings.SplitN(data, "\n", 2)[0])
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	// guest/guest_nice are already included in user/nice; exclude them.
	for i := 1; i < min(len(fields), 9); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += v
		if i == 4 || i == 5 {
			idle += v
		} // idle + iowait
	}
	return total, idle, true
}

func parseProcessStat(data string) (uint64, bool) {
	// comm (field 2) may contain spaces and parentheses. Start after its last ')'.
	end := strings.LastIndexByte(data, ')')
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(data[end+1:])
	if len(fields) < 13 {
		return 0, false
	}
	user, e1 := strconv.ParseUint(fields[11], 10, 64)   // field 14: utime
	system, e2 := strconv.ParseUint(fields[12], 10, 64) // field 15: stime
	return user + system, e1 == nil && e2 == nil
}
