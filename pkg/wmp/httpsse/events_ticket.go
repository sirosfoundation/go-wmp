package httpsse

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/sirosfoundation/go-wmp/pkg/wmp"
)

// The event-stream ticket of wmp-transport 4.3.1: a browser EventSource
// cannot set an Authorization header, so a client that cannot obtain one
// authenticates its stream with a single-use ticket, minted by an
// authenticated POST and redeemed by the GET that opens the stream.
//
// A ticket carries at least 128 bits from a cryptographically secure
// source, is single-use, valid for at most 60 seconds, and is bound to one
// session, one principal and the cursor it was issued for. The server
// redeems it when the stream opens and refuses one that is expired, used,
// or bound to another session or principal with 401. A ticket is accepted
// only on the event-stream GET; it is not a credential for any other
// request. The ticket is never logged, and the URL carrying it must not
// be passed on in a Referer.
const (
	// eventsTicketPath is the authenticated POST that mints a ticket
	// (wmp-transport 4.3.1).
	eventsTicketPath = "/wmp/events/ticket"
	// eventsStreamPath is the ticket-authenticated GET that opens the
	// stream (wmp-transport 4.3.1).
	eventsStreamPath = "/wmp/events"
	// maxTicketTTL is the most a ticket may live (wmp-transport 4.3.1: at
	// most 60 seconds).
	maxTicketTTL = 60 * time.Second
)

// ticketRecord is one issued ticket: what it is bound to and until when.
type ticketRecord struct {
	sessionID   string
	principalID string // the owner key of the principal it was minted for
	cursor      string // the last_event_id it was issued for ("" = from now)
	expiresAt   time.Time
}

// ticketBox holds the issued tickets of a secured handler.
type ticketBox struct {
	mu      sync.Mutex
	tickets map[string]ticketRecord
}

func newTicketBox() *ticketBox {
	return &ticketBox{tickets: map[string]ticketRecord{}}
}

// issue mints a ticket bound to session, principal and cursor, expiring at
// most maxTicketTTL from now (wmp-transport 4.3.1).
func (b *ticketBox) issue(sessionID, principalID, cursor string, now time.Time) (string, time.Duration) {
	raw := make([]byte, 16) // 128 bits
	if _, err := rand.Read(raw); err != nil {
		// crypto/rand unavailable: no ticket, rather than a guessable one.
		return "", 0
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw)
	ttl := maxTicketTTL
	expires := now.Add(ttl)
	b.mu.Lock()
	// Drop what expired while issuing.
	for k, rec := range b.tickets {
		if now.After(rec.expiresAt) {
			delete(b.tickets, k)
		}
	}
	b.tickets[ticket] = ticketRecord{sessionID: sessionID, principalID: principalID, cursor: cursor, expiresAt: expires}
	b.mu.Unlock()
	return ticket, ttl
}

// redeem takes a ticket for session and principal: single-use, at most
// maxTicketTTL old, and bound to exactly that session and principal
// (wmp-transport 4.3.1). The cursor it was issued for comes with it.
func (b *ticketBox) redeem(ticket, sessionID, principalID string, now time.Time) (cursor string, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, held := b.tickets[ticket]
	delete(b.tickets, ticket) // single-use: redeemed or not, it is spent
	if !held || now.After(rec.expiresAt) {
		return "", false
	}
	if rec.sessionID != sessionID || rec.principalID != principalID {
		return "", false
	}
	return rec.cursor, true
}

// issueTicket is the authenticated POST /wmp/events/ticket of
// wmp-transport 4.3.1. The session is named in the Wmp-Session-Id header;
// the optional body {"last_event_id": "<cursor>"} is validated here, a gap
// answered with 410 — the page can observe a POST's status, which is the
// point of validating there. The response is {"ticket": ..., "expires_in": ...}.
func (h *ServerHandler) issueTicket(w http.ResponseWriter, r *http.Request, p wmp.Principal) {
	id := r.Header.Get(headerSessionID)
	if id == "" {
		http.Error(w, "missing session id", http.StatusBadRequest)
		return
	}
	// The session must exist and be this principal's, indistinguishably
	// (transport 4.3.1's posture: unknown, someone else's and expired
	// sessions answer alike).
	sess, code := h.liveSession(r.Context(), p, id)
	if code == lookupClosing {
		http.Error(w, msgClosing, http.StatusServiceUnavailable)
		return
	}
	if sess == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(wmp.NewErrorResponse(nil, wmp.NewRPCError(wmp.ErrSessionNotFound, nil)))
		return
	}
	defer sess.release()

	// The cursor is validated here (transport 4.3.1): an invented cursor
	// is a gap, answered 410 — the page discards the cursor and recovers
	// as 4.3.4 says.
	cursor := ""
	if r.Body != nil {
		var body struct {
			LastEventID string `json:"last_event_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err == nil {
			cursor = body.LastEventID
		}
	}
	if cursor != "" {
		if _, found, err := sess.log.After(sess.sid, cursor); err != nil || !found {
			w.WriteHeader(http.StatusGone)
			return
		}
	}

	ticket, ttl := h.secured.tickets.issue(id, p.Key(), cursor, time.Now())
	if ticket == "" {
		http.Error(w, "ticket source unavailable", http.StatusServiceUnavailable)
		return
	}
	// The ticket is never logged (transport 4.3.1).
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ticket": ticket, "expires_in": int(ttl.Seconds())})
}

// streamByTicket is the GET /wmp/events?session_id=...&ticket=... of
// wmp-transport 4.3.1: the ticket is the stream's credential — a browser
// EventSource cannot set an Authorization header, and no long-lived query
// token is accepted on the stream. Redeemed once, bound to one session and
// principal, the stream replays from the cursor the ticket was issued for.
func (h *ServerHandler) streamByTicket(w http.ResponseWriter, r *http.Request) {
	if !h.beginRequest() {
		http.Error(w, msgClosing, http.StatusServiceUnavailable)
		return
	}
	defer h.secured.inflight.Done()

	q := r.URL.Query()
	ticket, id := q.Get("ticket"), q.Get("session_id")
	if ticket == "" || id == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// The session must exist, indistinguishably (transport 4.3.1): unknown,
	// someone else's and expired sessions answer alike. The ownership is
	// the ticket's binding, checked at the redeem.
	if rec, ok := h.secured.store.Get(id); !ok || rec.IsExpired() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(wmp.NewErrorResponse(nil, wmp.NewRPCError(wmp.ErrSessionNotFound, nil)))
		return
	}
	sess, code := h.liveSession(r.Context(), wmp.Principal{Subject: id}, id)
	if code == lookupClosing {
		http.Error(w, msgClosing, http.StatusServiceUnavailable)
		return
	}
	if sess == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(wmp.NewErrorResponse(nil, wmp.NewRPCError(wmp.ErrSessionNotFound, nil)))
		return
	}
	defer sess.release()
	cursor, ok := h.secured.tickets.redeem(ticket, id, sess.owner, time.Now())
	if !ok {
		// Expired, used, or bound to another session or principal
		// (transport 4.3.1: refused with 401).
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	h.serveStream(w, r, sess, cursor)
}
