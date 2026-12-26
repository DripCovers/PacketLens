package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

var saveMu sync.Mutex
var saving atomic.Bool
var nativeChooser func(string) (string, error)

func registerChooser(f func(string) (string, error)) {
	saveMu.Lock()
	nativeChooser = f
	saveMu.Unlock()
}
func saveNative(w http.ResponseWriter, r *http.Request) {
	if !saving.CompareAndSwap(false, true) {
		http.Error(w, "Another save is already open", 409)
		return
	}
	defer saving.Store(false)
	saveMu.Lock()
	chooser := nativeChooser
	saveMu.Unlock()
	if chooser == nil {
		http.Error(w, "Native file chooser is unavailable", 400)
		return
	}
	name := filepath.Base(r.URL.Query().Get("name"))
	name = strings.Map(func(c rune) rune {
		if c < 32 || strings.ContainsRune("/\\:*?\"<>|", c) {
			return '_'
		}
		return c
	}, name)
	if name == "." || name == "" {
		name = "capture.pcap"
	}
	tmp, err := os.CreateTemp("", "packetlens-save-*")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err = io.Copy(tmp, http.MaxBytesReader(w, r.Body, limit*2)); err != nil {
		http.Error(w, "Unable to prepare export", 400)
		return
	}
	target, err := chooser(name)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if target == "" {
		json.NewEncoder(w).Encode(map[string]bool{"saved": false})
		return
	}
	if _, err = tmp.Seek(0, 0); err == nil {
		err = writeExport(target, tmp)
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"saved": true, "name": filepath.Base(target)})
}
func writeExport(target string, src io.Reader) error {
	f, e := os.CreateTemp(filepath.Dir(target), ".packetlens-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = io.Copy(f, src); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), target); e != nil {
		return fmt.Errorf("Cannot save file: %w", e)
	}
	return nil
}
