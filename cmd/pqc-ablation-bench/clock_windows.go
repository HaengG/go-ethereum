package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

func init() {
	// QPC is the Windows interval timer recommended for microsecond measurements:
	// https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps
	dll := syscall.NewLazyDLL("kernel32.dll")
	counter := dll.NewProc("QueryPerformanceCounter")
	frequency := dll.NewProc("QueryPerformanceFrequency")
	var hz int64
	if ok, _, err := frequency.Call(uintptr(unsafe.Pointer(&hz))); ok == 0 || hz <= 0 {
		panic(fmt.Sprintf("QueryPerformanceFrequency: %v", err))
	}
	clockHz = float64(hz)
	clockName = fmt.Sprintf("Windows QueryPerformanceCounter (%d Hz)", hz)
	clockNow = func() int64 {
		var ticks int64
		if ok, _, err := counter.Call(uintptr(unsafe.Pointer(&ticks))); ok == 0 {
			panic(fmt.Sprintf("QueryPerformanceCounter: %v", err))
		}
		return ticks
	}
}
