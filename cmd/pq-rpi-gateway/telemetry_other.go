//go:build !linux

package main

import "time"

func readHardware() hardwareSnapshot {
	return hardwareSnapshot{at: time.Now(), rssMB: -1, tempC: -1}
}
