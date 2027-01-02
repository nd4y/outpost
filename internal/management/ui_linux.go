package management

import (
	"embed"
	"net/http"
)

// Static files are part of the reviewed binary. No directory serving, remote
// dependencies or unauthenticated fallback is allowed.
//
//go:embed ui/index.html ui/app.js ui/locales.js ui/app.css ui/journal.js ui/recovery-list.js ui/retention.js ui/retention-panel.js
var interfaceFiles embed.FS

func uiAsset(route string) (path, media string) {
	switch route {
	case "/":
		path, media = "ui/index.html", "text/html; charset=utf-8"
	case "/ui/app.js":
		path, media = "ui/app.js", "text/javascript; charset=utf-8"
	case "/ui/locales.js":
		path, media = "ui/locales.js", "text/javascript; charset=utf-8"
	case "/ui/journal.js":
		path, media = "ui/journal.js", "text/javascript; charset=utf-8"
	case "/ui/recovery-list.js":
		path, media = "ui/recovery-list.js", "text/javascript; charset=utf-8"
	case "/ui/retention.js":
		path, media = "ui/retention.js", "text/javascript; charset=utf-8"
	case "/ui/retention-panel.js":
		path, media = "ui/retention-panel.js", "text/javascript; charset=utf-8"
	case "/ui/app.css":
		path, media = "ui/app.css", "text/css; charset=utf-8"
	}
	return path, media
}

func (h *httpService) serveUI(w http.ResponseWriter, r *http.Request, p Principal) bool {
	path, media := uiAsset(r.URL.Path)
	if path == "" {
		return false
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" {
		failHTTP(w, ErrInvalid)
		return true
	}
	if !oneOfRole(p, "owner", "operator", "viewer", "recovery") {
		failHTTP(w, ErrDenied)
		return true
	}
	raw, err := interfaceFiles.ReadFile(path)
	if err != nil {
		failHTTP(w, ErrUnavailable)
		return true
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
	return true
}
