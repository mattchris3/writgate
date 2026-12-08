package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// relay sits between writgate and the payments API so the console can
// stage two failures that are hard to cause by hand: a reply that never
// arrives, and an API that can't be reached. In its normal state it passes
// everything through untouched.
type relay struct {
	url string // what writgate is given as --upstream
	key string

	mu       sync.Mutex
	down     bool
	hold     chan struct{} // non-nil: the next write's reply is held, and this is closed when the API has answered
	release  chan struct{} // closed to let held replies go
	sawKey   bool
	requests int
	log      []string // every request writgate sent, as "METHOD /path"
}

func newRelay(api, key string) (*relay, error) {
	target, err := url.Parse(api)
	if err != nil {
		return nil, err
	}
	r := &relay{key: key, release: make(chan struct{})}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request.Method == http.MethodGet {
			return nil
		}
		r.mu.Lock()
		hold, release := r.hold, r.release
		r.hold = nil
		r.mu.Unlock()
		if hold != nil {
			close(hold) // the API has acted
			<-release   // and the reply waits here
		}
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r.url = "http://" + ln.Addr().String()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.mu.Lock()
			down := r.down
			r.requests++
			r.log = append(r.log, req.Method+" "+req.URL.RequestURI())
			if strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ") == r.key {
				r.sawKey = true
			}
			r.mu.Unlock()
			if down {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"detail": "the API is unreachable"})
				return
			}
			proxy.ServeHTTP(w, req)
		}))
	}()
	return r, nil
}

// holdNextWrite makes the next write reach the API and its reply wait. The
// returned channel is closed once the API has answered.
func (r *relay) holdNextWrite() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hold = make(chan struct{})
	return r.hold
}

// reset lets any held reply go and returns to passing everything through.
func (r *relay) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	close(r.release)
	r.release = make(chan struct{})
	r.hold, r.down = nil, false
}

// forget clears what the relay has counted, for a new demo.
func (r *relay) forget() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sawKey, r.requests, r.log = false, 0, nil
}

// mark returns a place in the list of requests, for since.
func (r *relay) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.log)
}

// since lists the requests writgate has sent after a mark.
func (r *relay) since(mark int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if mark > len(r.log) {
		return nil
	}
	return slices.Clone(r.log[mark:])
}

func (r *relay) setDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
}

func (r *relay) isDown() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.down
}

// seen reports whether the API's requests carried the key, and how many
// requests there have been.
func (r *relay) seen() (bool, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sawKey, r.requests
}
