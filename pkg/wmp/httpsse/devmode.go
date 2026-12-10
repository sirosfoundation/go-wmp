package httpsse

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// DevMode is the no-authorization-server development mode of WMP Core
// 8.2.1: a deployment MAY accept an unverified bearer string as the
// subject, only while every one of its constraints holds. It is
// development ONLY — a deployment in this mode does not claim conformance.
//
// The constraints, all of which this type enforces:
//
//   - enabled by explicit configuration whose default is off: NewDevMode is
//     the opt-in, nothing reaches it silently;
//   - it logs a warning when it starts (at NewDevMode) and for every
//     session it creates (the profile's create hook);
//   - it is never advertised in the well-known configuration — the
//     deployment's own document to write; go-wmp's discovery helpers know
//     nothing of this mode;
//   - it is never used with the mls or mls-optional security mode,
//     evidence, signing or any capability whose guarantees rest on
//     authentication: the profile's create gate refuses those.
type DevMode struct {
	logger *slog.Logger
}

// devModeBanner is the warning a dev-mode deployment logs, at start and per
// session (WMP Core 8.2.1).
const devModeBanner = "WMP development mode: an unverified bearer string is accepted as the subject; this deployment does not claim conformance and must not be reachable in production"

// NewDevMode enables the development mode of WMP Core 8.2.1: it returns the
// ServerConfig's Authenticate (a raw bearer string accepted as the subject
// verbatim, distinct bearers distinct principals) and the profile that
// gates what the mode may never serve and warns per session. Register the
// profile on the peers the handler builds:
//
//	auth, dev := httpsse.NewDevMode(nil)
//	cfg := httpsse.ServerConfig{Authenticate: auth, NewHandler: func(...) {
//	    h := wmp.NewSessionHandler(svc)
//	    peer := wmp.NewPeer(nil, h, opts...)   // or: let the handler build it
//	    _ = peer.Use(dev.Profile())            // the gate, per 8.2.1
//	    ...
//	}}
//
// An explicit opt-in with no default: leaving it unconfigured leaves the
// ServerConfig's Authenticate to the deployment, whose missing verifier
// refuses every bearer (8.2.1: no verifier configured for a type means
// refuse).
func NewDevMode(logger *slog.Logger) (authenticate func(r *http.Request) (wmp.Principal, error), dev *DevMode) {
	if logger == nil {
		logger = slog.Default()
	}
	d := &DevMode{logger: logger}
	// The mode's start warning (WMP Core 8.2.1).
	logger.Warn(devModeBanner)
	return d.authenticate, d
}

// authenticate accepts any bearer string as the subject verbatim (WMP Core
// 8.2.1's development mode): distinct bearers are distinct principals. A
// request without an Authorization header is refused — the mode accepts
// unverified bearers, it does not accept none.
func (d *DevMode) authenticate(r *http.Request) (wmp.Principal, error) {
	raw := r.Header.Get("Authorization")
	if raw == "" {
		return wmp.Principal{}, fmt.Errorf("no credential")
	}
	subject := strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
	if subject == "" {
		return wmp.Principal{}, fmt.Errorf("no credential")
	}
	return wmp.Principal{Subject: subject}, nil
}

// devModeForbidden are the capabilities whose guarantees rest on
// authentication (WMP Core 8.2.1): the development mode never serves them.
var devModeForbidden = map[string]bool{
	"evidence": true,
	"sign":     true,
	"signing":  true,
}

// Profile returns the gate of the development mode as a WMP profile: a
// create of the mls or mls-optional security mode is refused, and so is one
// that negotiates a capability whose guarantees rest on authentication;
// every session it admits is warned about in the log (8.2.1). Register it
// with Peer.Use on every peer that serves sessions of this deployment.
func (d *DevMode) Profile() wmp.Profile {
	return devModeProfile{d}
}

type devModeProfile struct {
	mode *DevMode
}

func (devModeProfile) Name() string               { return "dev-mode" }
func (devModeProfile) Capabilities() []string     { return nil }
func (devModeProfile) Init(wmp.PeerContext) error { return nil }

func (p devModeProfile) OnSessionCreate(_ context.Context, session *wmp.Session, _ *wmp.SessionCreateParams) error {
	if mode := session.Security.Mode; strings.HasPrefix(mode, "mls") {
		// 8.2.1: never with the mls or mls-optional security mode.
		return wmp.NewRPCError(wmp.ErrNotAuthorized, map[string]string{
			"reason": "the development mode never serves mls sessions",
		})
	}
	for name := range session.Capabilities {
		if devModeForbidden[name] {
			return wmp.NewRPCError(wmp.ErrNotAuthorized, map[string]string{
				"reason": "the development mode never serves capabilities that rest on authentication",
			})
		}
	}
	// The per-session warning (WMP Core 8.2.1).
	p.mode.logger.Warn(devModeBanner, "session_id", session.ID)
	return nil
}

func (devModeProfile) OnSessionClose(context.Context, *wmp.Session, *wmp.SessionCloseParams) {}
