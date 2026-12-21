//go:build windows

package worker

import (
	"errors"
	"runtime/metrics"
	"unsafe"

	"golang.org/x/sys/windows"
)

// memoryJob is the job object that limits the process's memory. Its handle
// stays open for the life of the process.
var memoryJob windows.Handle

// setHardMemoryLimit puts the process in a job object that lets it commit at
// most extra bytes more memory than the Go runtime holds now. Windows counts
// every commit there, C code's included. Above the limit VirtualAlloc fails,
// and the Go runtime stops with "runtime: VirtualAlloc of ... failed" and
// "fatal error: out of memory". Processes the worker starts join the job and
// get the same limit each.
func setHardMemoryLimit(extra uint64) error {
	used := memoryInUse([]metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	})
	limit := used + extra
	if limit < used || uint64(uintptr(limit)) != limit {
		return errors.New("the limit is out of range")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	info.ProcessMemoryLimit = uintptr(limit)
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	memoryJob = job
	return nil
}
