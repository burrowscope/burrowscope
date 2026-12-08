// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package app

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// Windows release builds are GUI programs (-H windowsgui), so double-
// clicking burrowscope.exe opens no terminal window. kernel32 and user32
// are KnownDLLs: they always load from System32.
var (
	procAttachConsole = syscall.NewLazyDLL("kernel32.dll").NewProc("AttachConsole")
	procMessageBox    = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
)

// attachConsole reports whether output can be seen. Started from cmd or
// PowerShell, a GUI build reattaches to that console and prints there; a
// console build (go build without -H windowsgui) already has one. Output
// redirected to a file or pipe (burrowscope.exe -version > out.txt) keeps
// going there: only a stream with no handle of its own is pointed at the
// console.
func attachConsole() bool {
	outOK, errOK := usable(syscall.Stdout), usable(syscall.Stderr)
	if outOK && errOK {
		return true
	}
	const attachParentProcess = ^uintptr(0) // ATTACH_PARENT_PROCESS, (DWORD)-1
	r, _, err := procAttachConsole.Call(attachParentProcess)
	if r == 0 {
		// ERROR_ACCESS_DENIED: this process already has a console.
		return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || outOK || errOK
	}
	// Standard input too, so `user add` can ask for a password and
	// `license install -` can read a pasted key. A GUI program started
	// from a console gets no input handle unless it is redirected.
	if !usable(syscall.Stdin) {
		if in, err := os.OpenFile("CONIN$", os.O_RDWR, 0); err == nil {
			os.Stdin = in
		}
	}
	f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return outOK || errOK
	}
	if !outOK {
		os.Stdout = f
	}
	if !errOK {
		os.Stderr = f
	}
	return true
}

// usable reports whether h is a real file, pipe or console the process was
// given. A GUI program started without redirection gets none.
func usable(h syscall.Handle) bool {
	if h == 0 || h == syscall.InvalidHandle {
		return false
	}
	t, err := syscall.GetFileType(h)
	return err == nil && t != syscall.FILE_TYPE_UNKNOWN
}

// showMessage pops up a message box: without a console, this is the only
// way to tell the user something went wrong.
func showMessage(title, text string) {
	t, err1 := syscall.UTF16PtrFromString(title)
	m, err2 := syscall.UTF16PtrFromString(text)
	if err1 != nil || err2 != nil {
		return
	}
	const mbOK, mbIconInformation = 0x0, 0x40
	// #nosec G103 -- passing UTF-16 strings to a Win32 API is what unsafe.Pointer is for here
	_, _, _ = procMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), mbOK|mbIconInformation)
}
