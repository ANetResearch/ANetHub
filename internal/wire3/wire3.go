// Package wire3 is the hub side of hub wire 3 that every route shares:
// the X-ANet-Wire negotiation (Contract), the one error body every refusal
// is written with (Refusal, Write), the hub reason codes (reasons.go), the
// strict JSON request decoding (DecodeStrict, ReadStrict), the one decoder
// of the binary values in it (DecodeB64URL) and the U+0000 check of the
// text fields that reach a signature or a hash (CheckText).
//
// It sits apart from internal/aghub so that the kernel, the federation
// module and the hub identity endpoint use one implementation without
// importing each other (K207). It imports nothing of this repository.
//
// The contract, in one place:
//
//   - A hub request carries X-ANet-Wire: 3 or 4 (core CORE-V1; connectivity
//     v2, 7.4), and every hub response carries a wire back: 4 to a caller
//     that declared 4 (or a newer wire), 3 to every other caller. A wire-3
//     caller (the ANet Card, a 0.3.x daemon) therefore reads exactly the
//     answers of a wire-3 hub.
//   - A caller that declares a newer wire than 4 is refused everywhere (400
//     wire_too_new): it may send members this hub would not understand.
//   - A caller that declares an older wire than 3, or none, is refused (426
//     wire_too_old, with required_wire and required_anet) on every route
//     that writes (any method but GET, HEAD and OPTIONS) and on every
//     /relay/* and /fed/* route. Read-only GET routes stay open to browsers
//     and people, and a CORS preflight (OPTIONS) is not asked for it.
//   - The routes of wire 4 (/v4/* and /fed/v4/*, whatever the method) take
//     wire 4 only: any other caller is refused with 426 wire_too_old naming
//     wire 4 and anet 0.4.0. Wire 3 keeps every route it had, with wire-3
//     semantics; a route that takes a wire-4 member refuses it from a
//     wire-3 caller as an unknown member.
//   - An error body is {"reason": <code>, "error": <one English sentence>,
//     …more members}; a refusal that asks the caller to wait carries
//     Retry-After. A daemon branches on reason only; error is shown only
//     for a code it does not know.
//   - A JSON request body is decoded strictly: a member the route does not
//     take, a member given twice, U+0000 in any text, invalid UTF-8,
//     nesting deeper than MaxDepth or anything after the one JSON value is
//     400 bad_request.
//   - A binary value is base64url without padding in its one spelling
//     (DecodeB64URL); any other spelling is 400 bad_request.
package wire3

import (
	"net/http"
	"path"
	"strconv"
	"strings"
)

const (
	// Version is hub wire 3, the oldest wire this hub speaks: the wire of
	// the light-node route set (the ANet Card, ANet Local) and of every
	// route that existed before wire 4.
	Version = 3
	// Version4 is hub wire 4 (anet 0.4.0): the push and watch channels,
	// the /v4 and /fed/v4 routes and the wire-4 members of older routes.
	Version4 = 4
	// Newest is the newest wire this hub speaks.
	Newest = Version4
	// Header carries the wire version on every request and response.
	Header = "X-ANet-Wire"
	// RequiredAnet is the first anet release that speaks Version. A 426
	// names it, so the node's operator knows what to install.
	RequiredAnet = "0.3.0"
	// RequiredAnet4 is the first anet release that speaks Version4; the 426
	// of a wire-4 route names it.
	RequiredAnet4 = "0.4.0"
)

// versionText and version4Text are the header values of the two wires.
var (
	versionText  = strconv.Itoa(Version)
	version4Text = strconv.Itoa(Version4)
)

// declared is what a request says about its wire version.
type declared int

const (
	declaredCurrent declared = iota // exactly Version
	declaredOlder                   // a smaller number, nothing, or nothing readable
	declaredNewer                   // a larger number than Newest
	declaredTwice                   // the header more than once
	declared4                       // exactly Version4
)

// declaredWire reads X-ANet-Wire. A value that is not a decimal number is
// read as "does not speak this wire", like a missing header: the caller
// is told which wire to speak rather than that its header is malformed.
func declaredWire(r *http.Request) declared {
	vs := r.Header.Values(Header)
	switch {
	case len(vs) == 0:
		return declaredOlder
	case len(vs) > 1:
		return declaredTwice
	}
	v := vs[0]
	if v == "" {
		return declaredOlder
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return declaredOlder
		}
	}
	v = strings.TrimLeft(v, "0")
	if len(v) > 9 { // larger than any int this hub could compare against
		return declaredNewer
	}
	n, _ := strconv.Atoi(v) // "" (all zeros) is 0
	switch {
	case n == Version:
		return declaredCurrent
	case n == Version4:
		return declared4
	case n > Newest:
		return declaredNewer
	}
	return declaredOlder
}

// Declared is the hub wire a request speaks: Version4 or Version when its
// X-ANet-Wire says exactly that, once; 0 for any other request (none, an
// older wire, a newer one, the header twice). A handler that serves both
// wires branches on it; one that serves wire 4 only refuses anything else.
func Declared(r *http.Request) int {
	switch declaredWire(r) {
	case declared4:
		return Version4
	case declaredCurrent:
		return Version
	}
	return 0
}

// AnswerWire is the wire a response to r states: Version4 to a caller that
// declared wire 4 or a newer one, Version to every other caller, so that a
// wire-3 caller, or one that declares nothing, reads what a wire-3 hub
// answered.
func AnswerWire(r *http.Request) int {
	switch declaredWire(r) {
	case declared4, declaredNewer:
		return Version4
	}
	return Version
}

// StampAnswer sets X-ANet-Wire on w to the wire a response to r states
// (AnswerWire).
func StampAnswer(w http.ResponseWriter, r *http.Request) {
	if AnswerWire(r) == Version4 {
		w.Header().Set(Header, version4Text)
		return
	}
	w.Header().Set(Header, versionText)
}

// V4Plane reports whether r is for a route of wire 4 only: /v4/* or
// /fed/v4/*.
func V4Plane(r *http.Request) bool {
	p := path.Clean("/" + r.URL.Path)
	for _, plane := range []string{"/v4", "/fed/v4"} {
		if p == plane || strings.HasPrefix(p, plane+"/") {
			return true
		}
	}
	return false
}

// sentenceWire4Required is the error of a 426 on a wire-4 route.
const sentenceWire4Required = "This route is part of hub wire 4 and needs anet 0.4.0 or later; update anet (anet update) and send again."

// RefuseNotWire4 is the refusal of a wire-4 route to a caller of another
// wire: 426 wire_too_old naming wire 4 and anet 0.4.0, or 400 wire_too_new
// to a caller of a newer wire.
func RefuseNotWire4(w http.ResponseWriter, r *http.Request) {
	StampAnswer(w, r)
	if declaredWire(r) == declaredNewer {
		Write(w, Refusal{Reason: ReasonWireTooNew})
		return
	}
	Write(w, Refusal{Reason: ReasonWireTooOld, Error: sentenceWire4Required,
		Extra: map[string]any{"required_wire": Version4, "required_anet": RequiredAnet4}})
}

// gated reports whether a caller of an older wire is refused here: every
// route that can change something, and the relay and federation planes
// whatever the method.
func gated(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	default:
		return true
	}
	p := path.Clean("/" + r.URL.Path)
	for _, plane := range []string{"/relay", "/fed"} {
		if p == plane || strings.HasPrefix(p, plane+"/") {
			return true
		}
	}
	return false
}

// Contract enforces the hub wire contract in front of next: it stamps
// X-ANet-Wire on every response (StampAnswer), refuses a caller of another
// wire as the package comment describes, and refuses U+0000 in the request
// path, the query and the X-ANet-* headers before any handler parses them
// (CheckRequest).
//
// A CORS preflight (OPTIONS) is not asked for the header: a browser sends
// it without custom headers, and it carries no body. It is refused like
// any other request when it declares a newer wire, the header twice, or
// U+0000.
//
// Applying Contract twice is harmless: the second application sees a
// request the first one let through and decides the same way.
func Contract(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		StampAnswer(w, r)
		d := declaredWire(r)
		switch d {
		case declaredNewer:
			Write(w, Refusal{Reason: ReasonWireTooNew})
			return
		case declaredTwice:
			Write(w, Refusal{Reason: ReasonBadRequest,
				Error: Header + " appears more than once; send it once, with the value " + versionText + "."})
			return
		case declaredOlder:
			if r.Method != http.MethodOptions && gated(r) {
				if V4Plane(r) {
					RefuseNotWire4(w, r)
					return
				}
				Write(w, Refusal{Reason: ReasonWireTooOld})
				return
			}
		}
		if d != declared4 && r.Method != http.MethodOptions && V4Plane(r) {
			RefuseNotWire4(w, r)
			return
		}
		if err := CheckRequest(r); err != nil {
			RefuseDecode(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Transport returns a RoundTripper that adds X-ANet-Wire: 3 to every
// request that does not carry the header, for the requests this hub makes
// to other hubs (federation): a hub's own requests are hub requests too.
// base nil means http.DefaultTransport.
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return stamping{base}
}

type stamping struct{ base http.RoundTripper }

func (s stamping) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get(Header) != "" {
		return s.base.RoundTrip(req)
	}
	// A RoundTripper must not modify the request it is given.
	r2 := req.Clone(req.Context())
	r2.Header.Set(Header, versionText)
	return s.base.RoundTrip(r2)
}
