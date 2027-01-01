package web

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The static text files go out gzip-compressed when the browser accepts it.
func TestStaticGzip(t *testing.T) {
	h := gzipStatic(os.DirFS("static"), http.FileServer(http.Dir("static")))
	r := httptest.NewRequest("GET", "/devices/index.json", nil)
	r.Header.Set("Accept-Encoding", "gzip, deflate")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Content-Encoding") != "gzip" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("headers %v", w.Header())
	}
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("body: %v", err)
	}
	// without gzip the file server answers as before
	r = httptest.NewRequest("GET", "/devices/index.json", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Content-Encoding") != "" || !json.Valid(w.Body.Bytes()) {
		t.Fatal("plain request was compressed")
	}
}

func TestVLANRanges(t *testing.T) {
	if got := vlanRanges([]int{1, 2, 3, 4, 10, 20, 21, 22, 30}); got != "1-4, 10, 20-22, 30" {
		t.Fatal(got)
	}
	if vlanRanges(nil) != "" {
		t.Fatal("empty")
	}
}

// openCounter counts how often files are opened.
type openCounter struct {
	fs.FS
	n int
}

func (c *openCounter) Open(name string) (fs.File, error) { c.n++; return c.FS.Open(name) }

// Names that do not exist are not remembered; files are.
func TestStaticGzipUnknownNames(t *testing.T) {
	files := &openCounter{FS: os.DirFS("static")}
	h := gzipStatic(files, http.NotFoundHandler())
	for name, want := range map[string]int{"/made-up-" + strings.Repeat("x", 5000) + ".js": 3, "/devices/index.json": 1} {
		files.n = 0
		for range 3 {
			r := httptest.NewRequest("GET", name, nil)
			r.Header.Set("Accept-Encoding", "gzip")
			h.ServeHTTP(httptest.NewRecorder(), r)
		}
		if files.n != want {
			t.Errorf("%.20s: looked for %d times, want %d", name, files.n, want)
		}
	}
}
