// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/obtusenet/signet/internal/claims"
	"github.com/obtusenet/signet/internal/config"
)

func TestParseClaimCheck(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  *claimCheck // nil with ok: no check
		ok    bool
	}{
		{"", nil, true},
		{"claims=refresh", nil, true},
		{"claim=tier&in=basic", &claimCheck{"tier", []string{"basic"}}, true},
		{"claim=tier&in=basic,advanced,vip", &claimCheck{"tier", []string{"basic", "advanced", "vip"}}, true},
		{"in=basic&claim=tier&claims=refresh", &claimCheck{"tier", []string{"basic"}}, true},
		{"claim=tier&in=a%2Cb", &claimCheck{"tier", []string{"a", "b"}}, true},
		{"cl%61im=tier&in=x", &claimCheck{"tier", []string{"x"}}, true},
		{"claim=tier", nil, false},
		{"in=basic", nil, false},
		{"claim=&in=basic", nil, false},
		{"claim=tier&in=", nil, false},
		{"claim=tier&in=basic,,vip", nil, false},
		{"claim=tier&in=basic,", nil, false},
		{"claim=tier&in=basic&in=vip", nil, false},
		{"claim=tier&in=basic&claim=groups", nil, false},
		{"claim=%zz&in=%zz", nil, false},
		{"claim=tier&in=%zz", nil, false},
		{"claim=tier;in=basic", nil, false},
		{"x=1;claim=tier&in=basic", nil, false},
		{"other=%zz", nil, true}, // an unparsable pair that is not the check
	} {
		got, err := parseClaimCheck(tc.query)
		if (err == nil) != tc.ok {
			t.Errorf("%q: err = %v, want ok %v", tc.query, err, tc.ok)
			continue
		}
		if tc.want == nil {
			if got != nil {
				t.Errorf("%q: check = %+v, want none", tc.query, got)
			}
			continue
		}
		if got == nil || got.key != tc.want.key || strings.Join(got.values, "|") != strings.Join(tc.want.values, "|") {
			t.Errorf("%q: check = %+v, want %+v", tc.query, got, tc.want)
		}
	}
}

func TestClaimCheckAdmits(t *testing.T) {
	c := &claimCheck{key: "tier", values: []string{"advanced", "vip"}}
	g := &claimCheck{key: "groups", values: []string{"wiki-admins"}}
	for _, tc := range []struct {
		check  *claimCheck
		claims string
		want   bool
	}{
		{c, `{"tier":"advanced"}`, true},
		{c, `{"tier":"vip"}`, true},
		{c, `{"tier":"basic"}`, false},
		{c, `{"tier":"Advanced"}`, false}, // exact, case-sensitive
		{c, `{"tier":" advanced"}`, false},
		{c, `{"tier":["basic","vip"]}`, true},
		{c, `{"tier":["basic"]}`, false},
		{c, `{"tier":[1,"vip"]}`, true},
		{c, `{"tier":[]}`, false},
		{c, `{"tier":2}`, false},
		{c, `{"tier":true}`, false},
		{c, `{"tier":null}`, false},
		{c, `{"tier":{"name":"vip"}}`, false},
		{c, `{"other":"vip"}`, false},
		{c, `{}`, false},
		{c, `[]`, false},
		{c, `"vip"`, false},
		{g, `{"groups":["staff","wiki-admins"]}`, true},
		{g, `{"groups":"wiki-admins"}`, true},
		{g, `{"groups":["staff"]}`, false},
	} {
		if got := tc.check.admits(json.RawMessage(tc.claims)); got != tc.want {
			t.Errorf("%s in %v, claims %s: admits = %v, want %v", tc.check.key, tc.check.values, tc.claims, got, tc.want)
		}
	}
}

// sessionCheck asks /session with a query and an optional cookie.
func sessionCheck(t *testing.T, s *Server, method, query string, ck *http.Cookie) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	r := httptest.NewRequest(method, "/session?"+query, nil)
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	s.handleSession(w, r)
	var body map[string]interface{}
	if method != http.MethodHead {
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("decoding %q: %v", w.Body.String(), err)
		}
	}
	return w, body
}

func TestSessionClaimCheckAnswers(t *testing.T) {
	s, cm, ss := newSessionTestServer(t)
	createTestSession(t, ss, "tok-tier", `{"tier":"advanced","secret":"x"}`)
	ck := cm.CreateAuthCookie("tok-tier")

	// Admitted: 200 as without a check, plus "allowed": true.
	w, body := sessionCheck(t, s, "GET", "claim=tier&in=basic,advanced,vip", ck)
	if w.Code != http.StatusOK {
		t.Fatalf("admitted: status = %d, want 200", w.Code)
	}
	if body["allowed"] != true || body["valid"] != true || body["user"] != "test@localhost" {
		t.Errorf("admitted: body = %v", body)
	}
	if w.Header().Get("Remote-User") != "test@localhost" {
		t.Errorf("admitted: Remote-User = %q", w.Header().Get("Remote-User"))
	}

	// Not admitted: 403, same headers, and a body that names no values.
	w, body = sessionCheck(t, s, "GET", "claim=tier&in=vip", ck)
	if w.Code != http.StatusForbidden {
		t.Fatalf("not admitted: status = %d, want 403", w.Code)
	}
	if body["valid"] != true || body["allowed"] != false || body["error"] == nil {
		t.Errorf("not admitted: body = %v", body)
	}
	for _, leak := range []string{"advanced", "vip", "secret", "tier"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Errorf("403 body %q names %q", w.Body.String(), leak)
		}
	}
	if w.Header().Get("Remote-User") != "test@localhost" || w.Header().Get("Remote-Email") != "test@localhost" {
		t.Errorf("403 headers: Remote-User %q, Remote-Email %q", w.Header().Get("Remote-User"), w.Header().Get("Remote-Email"))
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("403 Cache-Control = %q", w.Header().Get("Cache-Control"))
	}

	// A missing key does not match.
	if w, _ := sessionCheck(t, s, "GET", "claim=groups&in=advanced", ck); w.Code != http.StatusForbidden {
		t.Errorf("missing key: status = %d, want 403", w.Code)
	}

	// No check: unchanged, and no "allowed" key.
	w, body = sessionCheck(t, s, "GET", "", ck)
	if w.Code != http.StatusOK {
		t.Fatalf("no check: status = %d", w.Code)
	}
	if _, ok := body["allowed"]; ok {
		t.Errorf("no check: body has allowed: %v", body)
	}

	// HEAD answers the same status.
	if w, _ := sessionCheck(t, s, "HEAD", "claim=tier&in=vip", ck); w.Code != http.StatusForbidden {
		t.Errorf("HEAD: status = %d, want 403", w.Code)
	}
	if w, _ := sessionCheck(t, s, "HEAD", "claim=tier&in=advanced", ck); w.Code != http.StatusOK {
		t.Errorf("HEAD: status = %d, want 200", w.Code)
	}
}

func TestSessionClaimCheckWithoutSession(t *testing.T) {
	s, cm, _ := newSessionTestServer(t)

	// No cookie, or a cookie for no session: 401 as without a check.
	w, body := sessionCheck(t, s, "GET", "claim=tier&in=basic", nil)
	if w.Code != http.StatusUnauthorized || body["valid"] != false {
		t.Errorf("no cookie: %d %v, want 401", w.Code, body)
	}
	if w, _ := sessionCheck(t, s, "GET", "claim=tier&in=basic", cm.CreateAuthCookie("gone")); w.Code != http.StatusUnauthorized {
		t.Errorf("no session: status = %d, want 401", w.Code)
	}
}

// A malformed check is answered 400 before the session is looked at, signed in
// or not, so a mistyped proxy rule shows at once and admits nobody.
func TestSessionClaimCheckMalformed(t *testing.T) {
	s, cm, ss := newSessionTestServer(t)
	createTestSession(t, ss, "tok-bad", `{"tier":"advanced"}`)
	ck := cm.CreateAuthCookie("tok-bad")
	for _, q := range []string{
		"claim=tier",
		"in=advanced",
		"claim=tier&in=advanced,",
		"claim=tier&in=advanced&in=vip",
		"claim=tier&in=vip&claim=tier&in=advanced",
		"claim=%zz&in=%zz",
	} {
		for _, c := range []*http.Cookie{ck, nil} {
			w, body := sessionCheck(t, s, "GET", q, c)
			if w.Code != http.StatusBadRequest {
				t.Errorf("%q (cookie %v): status = %d, want 400", q, c != nil, w.Code)
				continue
			}
			if body["valid"] != false || !strings.HasPrefix(body["error"].(string), "bad claim check") {
				t.Errorf("%q: body = %v", q, body)
			}
			if w.Header().Get("Remote-User") != "" {
				t.Errorf("%q: 400 set Remote-User", q)
			}
		}
	}
}

// With claims=refresh the hook runs first and the check uses its answer.
func TestSessionClaimCheckAfterRefresh(t *testing.T) {
	s, cm, ss := newSessionTestServer(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "hook.sh")
	body := "#!/bin/sh\nread line\n" +
		"echo '{\"type\":\"claim_response\",\"claims\":{\"tier\":\"vip\"}}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	s.claimsHook = claims.NewClaimsHook(config.ClaimsHookConfig{Enabled: true, Program: script, TimeoutSec: 5}, s.logger)
	createTestSession(t, ss, "tok-up", `{"tier":"basic"}`)
	ck := cm.CreateAuthCookie("tok-up")

	if w, _ := sessionCheck(t, s, "GET", "claim=tier&in=vip", ck); w.Code != http.StatusForbidden {
		t.Fatalf("before refresh: status = %d, want 403", w.Code)
	}
	w, b := sessionCheck(t, s, "GET", "claims=refresh&claim=tier&in=vip", ck)
	if w.Code != http.StatusOK || b["claims_refreshed"] != true || b["allowed"] != true {
		t.Fatalf("with refresh: %d %v, want 200, refreshed and allowed", w.Code, b)
	}
	if w, _ := sessionCheck(t, s, "GET", "claim=tier&in=vip", ck); w.Code != http.StatusOK {
		t.Errorf("after refresh: status = %d, want 200", w.Code)
	}
}

// cookie_samesite reaches the cookie a sign-in sets and the one sign-out clears.
func TestCookieSameSiteFromConfig(t *testing.T) {
	for _, tc := range []struct{ setting, want string }{{"strict", "SameSite=Strict"}, {"lax", "SameSite=Lax"}} {
		s := recoveryServer(t, func(c *config.Config) { c.CookieSameSite = tc.setting })
		w := loginForm(s, passwordForm())
		set := w.Header().Get("Set-Cookie")
		if !hasSession(s, w) || !strings.Contains(set, tc.want) {
			t.Errorf("%s: sign-in Set-Cookie = %q, want %s", tc.setting, set, tc.want)
		}
		out := httptest.NewRecorder()
		s.handler().ServeHTTP(out, httptest.NewRequest(http.MethodGet, "https://signet.example/logout", nil))
		if got := out.Header().Get("Set-Cookie"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: sign-out Set-Cookie = %q, want %s", tc.setting, got, tc.want)
		}
	}
}
