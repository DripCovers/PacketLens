//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

func captureCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

var user32 = windows.NewLazySystemDLL("user32.dll")
var messageBox = user32.NewProc("MessageBoxW")

func desktopError(err error) {
	t, _ := windows.UTF16PtrFromString(err.Error())
	title, _ := windows.UTF16PtrFromString("PacketLens")
	messageBox.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(title)), 0x10)
}
func runDesktop(url string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	version, e := webviewloader.GetInstalledVersion()
	if e != nil || version == "" {
		return fmt.Errorf("Microsoft Edge WebView2 Runtime is required. Install it, then relaunch PacketLens.")
	}
	cache, e := os.UserCacheDir()
	if e != nil {
		return e
	}
	width, height := uint(1280), uint(760)
	var work struct{ Left, Top, Right, Bottom int32 }
	if ok, _, _ := user32.NewProc("SystemParametersInfoW").Call(0x30, 0, uintptr(unsafe.Pointer(&work)), 0); ok != 0 {
		width = uint(max(900, min(1440, int(work.Right-work.Left)-50)))
		height = uint(max(600, min(900, int(work.Bottom-work.Top)-50)))
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{Debug: false, AutoFocus: true, DataPath: filepath.Join(cache, "PacketLens", "WebView2"), WindowOptions: webview2.WindowOptions{Title: "PacketLens", Width: width, Height: height, Center: true, IconId: 1}})
	if w == nil {
		return fmt.Errorf("Could not initialize the desktop window. Install Microsoft Edge WebView2 Runtime and try again.")
	}
	defer w.Destroy()
	w.SetSize(900, 600, webview2.HintMin)
	registerChooser(func(name string) (string, error) {
		type response struct {
			path string
			err  error
		}
		done := make(chan response, 1)
		w.Dispatch(func() { p, e := windowsSaveDialog(uintptr(w.Window()), name); done <- response{p, e} })
		v := <-done
		return v.path, v.err
	})
	w.Navigate(url)
	w.Run()
	return nil
}

type openFileName struct {
	Size                         uint32
	Owner, Instance              uintptr
	Filter, CustomFilter         *uint16
	MaxCustomFilter, FilterIndex uint32
	File                         *uint16
	MaxFile                      uint32
	FileTitle                    *uint16
	MaxFileTitle                 uint32
	InitialDir, Title            *uint16
	Flags                        uint32
	FileOffset, FileExtension    uint16
	DefaultExt                   *uint16
	CustomData, Hook             uintptr
	TemplateName                 *uint16
	Reserved                     uintptr
	Reserved2, FlagsEx           uint32
}

func windowsSaveDialog(owner uintptr, name string) (string, error) {
	// Native Save As includes overwrite confirmation and keeps the active directory unchanged.
	buf := make([]uint16, 32768)
	copy(buf, windows.StringToUTF16(name))
	filter := windows.StringToUTF16("All files")
	filter = append(filter, '*', '.', '*', 0, 0)
	title, _ := windows.UTF16PtrFromString("Save capture or stream")
	ext, _ := windows.UTF16PtrFromString(filepath.Ext(name))
	if filepath.Ext(name) != "" {
		ext, _ = windows.UTF16PtrFromString(filepath.Ext(name)[1:])
	}
	dlg := openFileName{Owner: owner, Filter: &filter[0], FilterIndex: 1, File: &buf[0], MaxFile: uint32(len(buf)), Title: title, Flags: 0x80000 | 0x800 | 0x2 | 0x8 | 0x4, DefaultExt: ext}
	dlg.Size = uint32(unsafe.Sizeof(dlg))
	dll := windows.NewLazySystemDLL("comdlg32.dll")
	ok, _, _ := dll.NewProc("GetSaveFileNameW").Call(uintptr(unsafe.Pointer(&dlg)))
	if ok == 0 {
		code, _, _ := dll.NewProc("CommDlgExtendedError").Call()
		if code != 0 {
			return "", fmt.Errorf("Save dialog failed (0x%x)", code)
		}
		return "", nil
	}
	return windows.UTF16ToString(buf), nil
}
