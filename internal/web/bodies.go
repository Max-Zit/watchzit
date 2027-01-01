package web

import (
	"net/http"
)

// maxForm is the largest body of an ordinary form or JSON request. What
// people who are not signed in may send is smaller (guest in Handler), as is
// what most JSON handlers read.
const maxForm = 10 << 20

// ownBodyLimit are the uploads: their handlers set a limit of their own.
var ownBodyLimit = map[string]bool{
	"/assets":                  true, // a picture
	"/pictures/upload":         true,
	"/discovery/capture":       true, // a packet capture
	"/settings/version/upload": true, // a release
}

// limitBodies stands in front of everything a listener serves. GET and HEAD
// have no body: Go reads a form sent with one all the same (FormValue), into
// memory and temporary files, also before the sign-in. Others get at most
// max bytes.
func limitBodies(max int64, own map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			r.Body = http.NoBody
		case r.Method == http.MethodPost && own[r.URL.Path]:
		case r.ContentLength > max:
			// said here: a handler would take a form it cannot read for an
			// empty one
			http.Error(w, "the request is too large", http.StatusRequestEntityTooLarge)
			return
		default:
			r.Body = http.MaxBytesReader(w, r.Body, max)
		}
		next.ServeHTTP(w, r)
	})
}
