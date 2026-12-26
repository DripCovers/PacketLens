package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeSave(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "export.pcap")
	if e := os.WriteFile(dest, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	registerChooser(func(name string) (string, error) {
		if name != "export.pcap" {
			t.Errorf("unexpected name %q", name)
		}
		return dest, nil
	})
	defer registerChooser(nil)
	r := httptest.NewRequest("POST", "/save?name=export.pcap", bytes.NewReader(demo))
	w := httptest.NewRecorder()
	saveNative(w, r)
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"saved":true`)) {
		t.Fatalf("Save failed %d %s", w.Code, w.Body.String())
	}
	saved, e := os.ReadFile(dest)
	if e != nil || !bytes.Equal(saved, demo) {
		t.Fatal("Incorrect exported bytes", e)
	}
	registerChooser(func(name string) (string, error) { return "", nil })
	r = httptest.NewRequest("POST", "/save?name=export.pcap", bytes.NewReader([]byte("cancelled")))
	w = httptest.NewRecorder()
	saveNative(w, r)
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"saved":false`)) {
		t.Fatal("Expected cancelled save")
	}
	saved, e = os.ReadFile(dest)
	if e != nil || !bytes.Equal(saved, demo) {
		t.Fatal("Cancel changed original file")
	}
}
