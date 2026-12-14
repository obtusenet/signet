// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/obtusenet/signet/internal/backend/csv"
	"github.com/obtusenet/signet/internal/session"
)

// accountAPIServer is lockoutServer with two clients: "reader", with no
// rights, and "members", with the ones given.
func accountAPIServer(t *testing.T, rights ...string) (s *Server, reader, members string) {
	t.Helper()
	s = lockoutServer(t)
	ctx := context.Background()
	var err error
	if reader, err = s.apiClients.Create(ctx, "reader", nil, nil); err != nil {
		t.Fatal(err)
	}
	if members, err = s.apiClients.Create(ctx, "members", nil, rights); err != nil {
		t.Fatal(err)
	}
	return s, reader, members
}

func accountAPI(t *testing.T, s *Server, path, key, body string) (int, map[string]interface{}) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://signet.example"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if key != "" {
		r.Header.Set("X-API-Key", key)
	}
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: not JSON (%q): %v", path, w.Body.String(), err)
	}
	return w.Code, out
}

func addSession(t *testing.T, s *Server, account, token string) {
	t.Helper()
	now := time.Now()
	if err := s.sessionStore.Create(context.Background(), &session.Session{
		Token: token, UserEmail: account, AuthMethod: "password", Claims: "{}",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

func sessionAlive(s *Server, token string) bool {
	_, err := s.sessionStore.Get(context.Background(), token)
	return err == nil
}

func accountLocked(t *testing.T, s *Server) bool {
	t.Helper()
	u, err := s.backend.GetUser(recoveryUser)
	if err != nil {
		t.Fatal(err)
	}
	return u.HasFlag(csv.FlagLocked)
}

const lockBody = `{"email":"` + recoveryUser + `"}`

func TestAccountLock(t *testing.T) {
	s, reader, members := accountAPIServer(t, "lock")
	addSession(t, s, recoveryUser, "tok-1")
	addSession(t, s, recoveryUser, "tok-2")
	addSession(t, s, "other@example.com", "tok-other")

	// Validation needs no right; locking does.
	if code, body := accountAPI(t, s, "/api/v1/account/lock", reader, lockBody); code != http.StatusForbidden || body["success"] != false {
		t.Errorf("a client without the right: %d %v", code, body)
	}
	if accountLocked(t, s) || !sessionAlive(s, "tok-1") {
		t.Fatal("a refused call changed the account")
	}

	// Another case of the address reaches the same account.
	code, body := accountAPI(t, s, "/api/v1/account/lock", members, `{"email":"USER@example.com"}`)
	if code != http.StatusOK || body["success"] != true || body["email"] != recoveryUser || body["sessions"] != float64(2) {
		t.Fatalf("lock: %d %v", code, body)
	}
	if !accountLocked(t, s) {
		t.Error("the locked flag is not set")
	}
	if sessionAlive(s, "tok-1") || sessionAlive(s, "tok-2") {
		t.Error("a session of the locked account survived")
	}
	if !sessionAlive(s, "tok-other") {
		t.Error("another account's session ended")
	}
	if got := passwordLogin(s, recoveryOldPass); got != http.StatusUnauthorized {
		t.Errorf("a locked account signed in: %d", got)
	}

	// Repeating is harmless.
	if code, body := accountAPI(t, s, "/api/v1/account/lock", members, lockBody); code != http.StatusOK || body["sessions"] != float64(0) {
		t.Errorf("second lock: %d %v", code, body)
	}

	if code, _ := accountAPI(t, s, "/api/v1/account/lock", members, `{"email":"nobody@example.com"}`); code != http.StatusNotFound {
		t.Errorf("unknown account: %d", code)
	}
}

func TestAccountAPIRefusals(t *testing.T) {
	s, _, members := accountAPIServer(t, "lock", "unlock", "revoke")
	for _, path := range []string{"/api/v1/account/lock", "/api/v1/account/unlock", "/api/v1/account/sessions/revoke"} {
		for name, c := range map[string]struct {
			key, body string
			want      int
		}{
			"no key":        {"", lockBody, http.StatusUnauthorized},
			"bad key":       {"sk_wrong", lockBody, http.StatusUnauthorized},
			"not JSON":      {members, "email=" + recoveryUser, http.StatusBadRequest},
			"no email":      {members, `{}`, http.StatusBadRequest},
			"unknown field": {members, `{"email":"` + recoveryUser + `","delete":true}`, http.StatusBadRequest},
			"two objects":   {members, lockBody + lockBody, http.StatusBadRequest},
			"line break":    {members, `{"email":"a@example.com\nb"}`, http.StatusBadRequest},
		} {
			if code, body := accountAPI(t, s, path, c.key, c.body); code != c.want || body["success"] != false {
				t.Errorf("%s, %s: %d %v, want %d", path, name, code, body, c.want)
			}
		}

		r := httptest.NewRequest(http.MethodGet, "https://signet.example"+path, nil)
		r.Header.Set("X-API-Key", members)
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, w.Code)
		}

		// A browser on another site is refused, key or not, and given no CORS.
		r = httptest.NewRequest(http.MethodPost, "https://signet.example"+path, strings.NewReader(lockBody))
		r.Header.Set("X-API-Key", members)
		r.Header.Set("Origin", "https://evil.example")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		w = httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("cross-site %s: %d %v", path, w.Code, w.Header())
		}
	}
	if accountLocked(t, s) {
		t.Error("a refused call locked the account")
	}
}

func TestAccountUnlock(t *testing.T) {
	s, _, members := accountAPIServer(t, "lock")
	ctx := context.Background()
	unlocker, err := s.apiClients.Create(ctx, "admin-panel", nil, []string{"unlock"})
	if err != nil {
		t.Fatal(err)
	}

	if code, _ := accountAPI(t, s, "/api/v1/account/unlock", members, lockBody); code != http.StatusForbidden {
		t.Errorf("unlock with only the lock right: %d", code)
	}
	if code, _ := accountAPI(t, s, "/api/v1/account/lock", unlocker, lockBody); code != http.StatusForbidden {
		t.Errorf("lock with only the unlock right: %d", code)
	}

	accountAPI(t, s, "/api/v1/account/lock", members, lockBody)
	passwordLogin(s, "wrong-password-1")
	passwordLogin(s, "wrong-password-2")

	code, body := accountAPI(t, s, "/api/v1/account/unlock", unlocker, lockBody)
	if code != http.StatusOK || body["success"] != true || body["locked"] != false {
		t.Fatalf("unlock: %d %v", code, body)
	}
	if accountLocked(t, s) {
		t.Error("still locked")
	}
	if failures(t, s) != 0 {
		t.Errorf("%d failed sign-ins left", failures(t, s))
	}
	if got := passwordLogin(s, recoveryOldPass); got != http.StatusFound {
		t.Errorf("sign-in after unlock: %d", got)
	}
	if code, _ := accountAPI(t, s, "/api/v1/account/unlock", unlocker, lockBody); code != http.StatusOK {
		t.Errorf("second unlock: %d", code)
	}
	if code, _ := accountAPI(t, s, "/api/v1/account/unlock", unlocker, `{"email":"nobody@example.com"}`); code != http.StatusNotFound {
		t.Errorf("unknown account: %d", code)
	}
}

func TestAccountSessionsRevoke(t *testing.T) {
	s, reader, members := accountAPIServer(t, "revoke")
	addSession(t, s, recoveryUser, "tok-1")
	addSession(t, s, "radius-name", "tok-radius")

	if code, _ := accountAPI(t, s, "/api/v1/account/sessions/revoke", reader, lockBody); code != http.StatusForbidden {
		t.Errorf("without the right: %d", code)
	}
	code, body := accountAPI(t, s, "/api/v1/account/sessions/revoke", members, lockBody)
	if code != http.StatusOK || body["sessions"] != float64(1) {
		t.Fatalf("revoke: %d %v", code, body)
	}
	if sessionAlive(s, "tok-1") {
		t.Error("the session survived")
	}
	if accountLocked(t, s) {
		t.Error("revoke locked the account")
	}
	// An account of users.csv with no sessions is still found.
	if code, body := accountAPI(t, s, "/api/v1/account/sessions/revoke", members, lockBody); code != http.StatusOK || body["sessions"] != float64(0) {
		t.Errorf("again: %d %v", code, body)
	}

	// A name users.csv lacks: a RADIUS account's sessions end; otherwise 404.
	if code, body := accountAPI(t, s, "/api/v1/account/sessions/revoke", members, `{"email":"radius-name"}`); code != http.StatusOK || body["sessions"] != float64(1) {
		t.Errorf("RADIUS name: %d %v", code, body)
	}
	if code, _ := accountAPI(t, s, "/api/v1/account/sessions/revoke", members, `{"email":"nobody@example.com"}`); code != http.StatusNotFound {
		t.Errorf("unknown name: %d", code)
	}
}
