package api

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// staticFiles serves the dashboards from apps/ with path-traversal protection.
type staticFiles struct {
	root string
}

var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "application/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".ico":   "image/x-icon",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".woff2": "font/woff2",
}

func (sf *staticFiles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + r.URL.Path) // forces leading slash, removes ..
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" {
		rel = "index.html"
	}
	full := filepath.Join(sf.root, filepath.FromSlash(rel))

	// defense in depth: resolved path must stay under root
	rootAbs, _ := filepath.Abs(sf.root)
	fullAbs, _ := filepath.Abs(full)
	if !strings.HasPrefix(fullAbs, rootAbs+string(os.PathSeparator)) && fullAbs != rootAbs {
		http.Error(w, "404 not found", http.StatusNotFound)
		return
	}

	info, err := os.Stat(full)
	if err == nil && info.IsDir() {
		full = filepath.Join(full, "index.html")
		info, err = os.Stat(full)
	}
	if err != nil || info.IsDir() {
		http.Error(w, "404 not found: "+r.URL.Path, http.StatusNotFound)
		return
	}

	ext := strings.ToLower(filepath.Ext(full))
	ct, ok := contentTypes[ext]
	if !ok {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if ext == ".html" {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("Cache-Control", "max-age=300")
	}
	data, err := os.ReadFile(full)
	if err != nil {
		http.Error(w, "500 read error", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(data)
}
