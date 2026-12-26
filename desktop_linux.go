//go:build linux

package main

import (
	"context"
	_ "embed"
	"fmt"
	"github.com/ebitengine/purego"
	"os"
	"os/exec"
	"runtime"
	"unsafe"
)

func captureCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}

//go:embed assets/packetlens.png
var appIcon []byte

func desktopError(err error) { fmt.Fprintln(os.Stderr, "PacketLens:", err) }
func runDesktop(url string) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("Desktop initialization failed: %v", p)
		}
	}()
	gtk, e := purego.Dlopen("libgtk-3.so.0", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if e != nil {
		return fmt.Errorf("GTK 3 runtime required: %w", e)
	}
	var webkit uintptr
	for _, name := range []string{"libwebkit2gtk-4.1.so.0", "libwebkit2gtk-4.0.so.37"} {
		webkit, e = purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if e == nil {
			break
		}
	}
	if e != nil {
		return fmt.Errorf("WebKitGTK runtime required: %w", e)
	}
	var initCheck func(uintptr, uintptr) int32
	var newWindow func(int32) uintptr
	var title func(uintptr, string)
	var iconFromFile func(uintptr, string, uintptr) int32
	var size func(uintptr, int32, int32)
	var minSize func(uintptr, int32, int32)
	var add func(uintptr, uintptr)
	var show func(uintptr)
	var mainLoop, quit func()
	var newWebView func() uintptr
	var loadURI func(uintptr, string)
	var connect func(uintptr, string, uintptr, uintptr, uintptr, int32) uint64
	var idleAdd func(uintptr, uintptr) uint32
	// Native GTK file chooser and event loop are accessed on the UI thread.
	var dialogNew func(string, uintptr, int32, string, int32, string, int32, uintptr) uintptr
	var setName func(uintptr, string)
	var overwrite func(uintptr, int32)
	var dialogRun func(uintptr) int32
	var getFile func(uintptr) unsafe.Pointer
	var destroy func(uintptr)
	var free func(unsafe.Pointer)
	var strlen func(unsafe.Pointer) uintptr
	for _, b := range []struct {
		p any
		n string
	}{
		{&initCheck, "gtk_init_check"}, {&newWindow, "gtk_window_new"}, {&title, "gtk_window_set_title"}, {&iconFromFile, "gtk_window_set_icon_from_file"},
		{&size, "gtk_window_set_default_size"}, {&minSize, "gtk_widget_set_size_request"}, {&add, "gtk_container_add"}, {&show, "gtk_widget_show_all"},
		{&mainLoop, "gtk_main"}, {&quit, "gtk_main_quit"}, {&connect, "g_signal_connect_data"}, {&idleAdd, "g_idle_add"},
		{&dialogNew, "gtk_file_chooser_dialog_new"}, {&setName, "gtk_file_chooser_set_current_name"}, {&overwrite, "gtk_file_chooser_set_do_overwrite_confirmation"}, {&dialogRun, "gtk_dialog_run"}, {&getFile, "gtk_file_chooser_get_filename"}, {&destroy, "gtk_widget_destroy"}, {&free, "g_free"},
	} {
		purego.RegisterLibFunc(b.p, gtk, b.n)
	}
	purego.RegisterLibFunc(&newWebView, webkit, "webkit_web_view_new")
	purego.RegisterLibFunc(&loadURI, webkit, "webkit_web_view_load_uri")
	libc, e := purego.Dlopen("libc.so.6", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if e != nil {
		return e
	}
	purego.RegisterLibFunc(&strlen, libc, "strlen")
	if initCheck(0, 0) == 0 {
		return fmt.Errorf("No graphical desktop session found. Launch PacketLens from your Linux desktop.")
	}
	window := newWindow(0)
	view := newWebView()
	if window == 0 || view == 0 {
		return fmt.Errorf("Unable to create GTK/WebKit window")
	}
	title(window, "PacketLens")
	if f, e := os.CreateTemp("", "packetlens-icon-*.png"); e == nil {
		_, writeErr := f.Write(appIcon)
		f.Close()
		if writeErr == nil {
			iconFromFile(window, f.Name(), 0)
		}
		os.Remove(f.Name())
	}
	size(window, 1280, 760)
	minSize(window, 900, 600)
	add(window, view)
	connect(window, "destroy", purego.NewCallback(func(uintptr, uintptr) { quit() }), 0, 0, 0)
	type request struct {
		name string
		done chan string
	}
	pending := make(chan request, 1)
	idle := purego.NewCallback(func(uintptr) int32 {
		q := <-pending
		dlg := dialogNew("Save capture or stream", window, 1, "Cancel", -6, "Save", -3, 0)
		result := ""
		if dlg != 0 {
			setName(dlg, q.name)
			overwrite(dlg, 1)
			if dialogRun(dlg) == -3 {
				p := getFile(dlg)
				if p != nil {
					result = string(unsafe.Slice((*byte)(p), int(strlen(p))))
					free(p)
				}
			}
			destroy(dlg)
		}
		q.done <- result
		return 0
	})
	registerChooser(func(name string) (string, error) {
		q := request{name, make(chan string, 1)}
		pending <- q
		idleAdd(idle, 0)
		return <-q.done, nil
	})
	loadURI(view, url)
	show(window)
	mainLoop()
	return nil
}
