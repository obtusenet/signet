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
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/obtusenet/signet/internal/config"
	"github.com/obtusenet/signet/internal/ldapdir/ldaptest"
)

const (
	ldapServiceDN = "cn=signet,ou=services,dc=example,dc=com"
	ldapJdoeDN    = "uid=jdoe,ou=people,dc=example,dc=com"
)

// fakeLDAP is a directory that knows jdoe (password ldap-pw, mail
// jdoe@example.com) in the groups the test sets, and "shadow", whose entry
// names it user@example.com, the local account of recoveryServer.
type fakeLDAP struct {
	*ldaptest.Server
	groups atomic.Value // []string: jdoe's memberOf, as group DNs
	gone   atomic.Bool  // jdoe's entry has been removed
}

func newFakeLDAP(t *testing.T) *fakeLDAP {
	t.Helper()
	f := &fakeLDAP{Server: ldaptest.New(t)}
	f.groups.Store([]string{"cn=wiki-admins,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com"})
	f.SetPassword(ldapServiceDN, "service-secret")
	f.SetPassword(ldapJdoeDN, "ldap-pw")
	f.SetPassword("uid=shadow,ou=people,dc=example,dc=com", "ldap-pw")
	f.SetSearch(func(base string, scope int, filter string) ([]ldaptest.Entry, uint16) {
		// mail matches without regard to case, as caseIgnoreIA5Match does.
		lower := strings.ToLower(filter)
		jdoe := strings.Contains(filter, "(uid=jdoe)") || strings.Contains(lower, "(mail=jdoe@example.com)")
		switch {
		case jdoe && f.gone.Load():
			if scope == ldap.ScopeBaseObject {
				return nil, ldap.LDAPResultNoSuchObject
			}
			return nil, 0
		case jdoe:
			return []ldaptest.Entry{{DN: ldapJdoeDN, Attrs: map[string][]string{
				"uid": {"jdoe"}, "mail": {"jdoe@example.com"}, "memberOf": f.groups.Load().([]string),
				"title": {"Engineer"},
			}}}, 0
		case strings.Contains(filter, "(uid=shadow)"):
			return []ldaptest.Entry{{DN: "uid=shadow,ou=people,dc=example,dc=com", Attrs: map[string][]string{
				"uid": {recoveryUser},
			}}}, 0
		}
		return nil, 0
	})
	return f
}

// ldapServer is recoveryServer (a local user@example.com) with LDAP on.
func ldapServer(t *testing.T, f *fakeLDAP, change ...func(*config.Config)) *Server {
	t.Helper()
	return recoveryServer(t, append([]func(*config.Config){func(c *config.Config) {
		c.LDAP = config.DefaultConfig().LDAP
		c.LDAP.Enabled = true
		c.LDAP.Servers = []string{f.URL()}
		c.LDAP.TimeoutSec = 2
		c.LDAP.BindDN = ldapServiceDN
		c.LDAP.BindPassword = "service-secret"
		c.LDAP.BaseDN = "ou=people,dc=example,dc=com"
		c.LDAP.HookAttributes = []string{"title"}
	}}, change...)...)
}

func TestLDAPSignIn(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f)
	// By name or by mail: the session is the entry's uid either way.
	for _, login := range []string{"jdoe", "JDOE@example.com"} {
		w := radiusLogin(s, login, "ldap-pw")
		if w.Code != http.StatusFound || !hasSession(s, w) {
			t.Fatalf("%s: %d: %s", login, w.Code, w.Body)
		}
		body, h := sessionJSON(t, s, w, "")
		if body["user"] != "jdoe" || body["email"] != "jdoe@example.com" || body["method"] != "ldap" {
			t.Errorf("%s: session %v", login, body)
		}
		if h.Get("Remote-User") != "jdoe" || h.Get("Remote-Email") != "jdoe@example.com" {
			t.Errorf("%s: headers user %q, email %q", login, h.Get("Remote-User"), h.Get("Remote-Email"))
		}
		if mustJSON(body["claims"]) != `{"groups":["wiki-admins","staff"]}` {
			t.Errorf("claims %v", body["claims"])
		}
	}
}

func TestLDAPWrongPassword(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f)
	for _, c := range [][2]string{{"jdoe", "wrong"}, {"nobody", "ldap-pw"}} {
		if w := radiusLogin(s, c[0], c[1], "Accept", "application/json"); w.Code != http.StatusUnauthorized || hasSession(s, w) {
			t.Errorf("%s: %d: %s", c[0], w.Code, w.Body)
		}
	}
}

// An address users.csv has never goes to LDAP.
func TestLocalAccountsNeverReachLDAP(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f)
	if w := radiusLogin(s, recoveryUser, recoveryOldPass); w.Code != http.StatusFound {
		t.Fatalf("right password: %d: %s", w.Code, w.Body)
	}
	if w := radiusLogin(s, recoveryUser, "wrong"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", w.Code)
	}
	if n := len(f.Binds()); n != 0 {
		t.Errorf("LDAP was asked %d times about a local account", n)
	}
}

// An entry whose name is a local account's is refused: it would sign into
// that account's sessions.
func TestLDAPNameOfALocalAccountIsRefused(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f)
	if w := radiusLogin(s, "shadow", "ldap-pw", "Accept", "application/json"); w.Code != http.StatusUnauthorized || hasSession(s, w) {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}
}

func TestLDAPUnavailableFailsClosed(t *testing.T) {
	f := newFakeLDAP(t)
	f.SetDown(true)
	s := ldapServer(t, f)
	w := radiusLogin(s, "jdoe", "ldap-pw", "Accept", "application/json")
	if w.Code != http.StatusServiceUnavailable || hasSession(s, w) {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), radiusUnavailableMessage) {
		t.Errorf("body: %s", w.Body)
	}
	// Not counted against the account: it signs in once the directory is back.
	f.SetDown(false)
	if w := radiusLogin(s, "jdoe", "ldap-pw"); !hasSession(s, w) {
		t.Fatalf("after the outage: %d", w.Code)
	}
}

func TestLDAPBrokenSourceFailsClosed(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f, func(c *config.Config) {
		c.LDAP.BindPassword = ""
		c.LDAP.BindPasswordFile = filepath.Join(t.TempDir(), "missing")
	})
	if w := radiusLogin(s, "jdoe", "ldap-pw", "Accept", "application/json"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}
}

// A refresh reads the groups again; an outage keeps the claims the session
// has; an entry gone from the directory leaves no groups, and the session.
func TestLDAPRefresh(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f)
	w := radiusLogin(s, "jdoe", "ldap-pw")
	if !hasSession(s, w) {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}

	f.groups.Store([]string{"cn=editors,ou=groups,dc=example,dc=com"})
	body, _ := sessionJSON(t, s, w, "?claims=refresh")
	if body["claims_refreshed"] != true || mustJSON(body["claims"]) != `{"groups":["editors"]}` {
		t.Errorf("refresh: %v", body)
	}
	// Stored: a plain read sees the new groups.
	if body, _ := sessionJSON(t, s, w, ""); mustJSON(body["claims"]) != `{"groups":["editors"]}` {
		t.Errorf("stored claims %v", body["claims"])
	}

	f.SetDown(true)
	f.groups.Store([]string{"cn=other,ou=groups,dc=example,dc=com"})
	body, _ = sessionJSON(t, s, w, "?claims=refresh")
	if body["valid"] != true || body["claims_refreshed"] != false || mustJSON(body["claims"]) != `{"groups":["editors"]}` {
		t.Errorf("refresh during an outage: %v", body)
	}
	f.SetDown(false)

	f.gone.Store(true)
	body, h := sessionJSON(t, s, w, "?claims=refresh")
	if body["valid"] != true || body["claims_refreshed"] != true || mustJSON(body["claims"]) != `{"groups":[]}` {
		t.Errorf("refresh of a removed entry: %v", body)
	}
	if h.Get("Remote-Email") != "jdoe@example.com" {
		t.Errorf("Remote-Email after removal %q", h.Get("Remote-Email"))
	}
}

// The hook sees the entry: its DN, what was typed, mail, groups and the
// attributes asked for.
func TestLDAPFactsReachTheHook(t *testing.T) {
	f := newFakeLDAP(t)
	dir := t.TempDir()
	got := filepath.Join(dir, "request")
	hook := filepath.Join(dir, "hook.sh")
	script := "#!/bin/sh\ncat > '" + got + "'\necho '{\"type\":\"claim_response\",\"claims\":{\"role\":\"editor\"}}'\n"
	if err := os.WriteFile(hook, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := ldapServer(t, f, func(c *config.Config) {
		c.ClaimsHook = config.ClaimsHookConfig{Enabled: true, Program: hook, TimeoutSec: 5, OnFailure: "fail-closed", RefreshRateLimit: 6, RefreshRateWindow: 60}
	})
	w := radiusLogin(s, "jdoe@example.com", "ldap-pw")
	if !hasSession(s, w) {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}
	read, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		Source, Email string
		LDAP          struct {
			DN, Login, Name, Mail string
			Groups                []string
			Attributes            map[string][]string
		}
	}
	if err := json.Unmarshal(read, &req); err != nil {
		t.Fatalf("%s: %v", read, err)
	}
	if req.Source != "ldap" || req.Email != "jdoe" || req.LDAP.DN != ldapJdoeDN || req.LDAP.Login != "jdoe@example.com" ||
		req.LDAP.Mail != "jdoe@example.com" || strings.Join(req.LDAP.Groups, ",") != "wiki-admins,staff" ||
		req.LDAP.Attributes["title"][0] != "Engineer" {
		t.Errorf("hook read %s", read)
	}
	if body, _ := sessionJSON(t, s, w, ""); mustJSON(body["claims"]) != `{"role":"editor"}` {
		t.Errorf("claims %v", body["claims"])
	}
}

// An authenticator app follows the LDAP password.
func TestLDAPThenCode(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f, func(c *config.Config) {
		c.AuthMethods = map[string]string{"password": "enabled", "totp": "enabled"}
	})
	w := radiusLogin(s, "jdoe", "ldap-pw")
	if !hasSession(s, w) {
		t.Fatalf("%d: %s", w.Code, w.Body)
	}
	secret, _ := enrollTOTP(t, s, sessionCookie(t, s, w), "phone")

	match := pendingField.FindStringSubmatch(radiusLogin(s, "jdoe@example.com", "ldap-pw").Body.String())
	if match == nil {
		t.Fatal("no code step after the LDAP password")
	}
	w = secondStep(s, match[1], nextCode(t, secret))
	if w.Code != http.StatusFound || !hasSession(s, w) {
		t.Fatalf("code: %d: %s", w.Code, w.Body)
	}
	body, _ := sessionJSON(t, s, w, "")
	if body["user"] != "jdoe" || body["method"] != "ldap+totp" || !strings.Contains(mustJSON(body["claims"]), "wiki-admins") {
		t.Errorf("session: %v", body)
	}
}

// Required second factor: an LDAP account adds an app, never a key or a PIN.
func TestLDAPRequiredSecondFactorOffersOnlyAnApp(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f, func(c *config.Config) {
		c.SecondFactor = "required"
		c.SecondFactorMethods = []string{"totp", "webauthn", "email_pin"}
		c.AuthMethods = map[string]string{"password": "enabled", "email_pin": "enabled", "totp": "enabled", "webauthn": "enabled"}
		c.RPID = "signet.example"
		c.WebAuthnOrigins = []string{"https://signet.example"}
	})
	w := radiusLogin(s, "jdoe", "ldap-pw")
	if hasSession(s, w) || w.Code != http.StatusOK {
		t.Fatalf("%d, session %v", w.Code, hasSession(s, w))
	}
	page := w.Body.String()
	if !strings.Contains(page, `value="totp-begin"`) || strings.Contains(page, `value="key"`) {
		t.Errorf("enrol step offers: %s", page)
	}
	if len(sentMail(t, s)) != 0 {
		t.Error("a PIN was mailed to an LDAP account")
	}
}

func TestLDAPAccountPage(t *testing.T) {
	f := newFakeLDAP(t)
	s := ldapServer(t, f, func(c *config.Config) {
		c.AuthMethods = map[string]string{"password": "enabled", "totp": "enabled"}
	})
	w := radiusLogin(s, "jdoe", "ldap-pw")
	r := httptest.NewRequest(http.MethodGet, "https://signet.example/account", nil)
	r.AddCookie(sessionCookie(t, s, w))
	rw := httptest.NewRecorder()
	s.handler().ServeHTTP(rw, r)
	page := rw.Body.String()
	if rw.Code != http.StatusOK || !strings.Contains(page, "sign-in server (LDAP)") || strings.Contains(page, `id="current-password"`) {
		t.Errorf("%d: %s", rw.Code, page)
	}
	body, _ := json.Marshal(map[string]string{"action": "password", "current": "x", "new": "a-new-password-1"})
	if w := accountPost(s, sessionCookie(t, s, w), string(body)); w.Code != http.StatusForbidden {
		t.Errorf("password change: %d: %s", w.Code, w.Body)
	}
}

func TestLDAPLoginPageTakesNames(t *testing.T) {
	f := newFakeLDAP(t)
	if !strings.Contains(renderLogin(t, ldapServer(t, f)), `autocomplete="username"`) {
		t.Error("the login page does not take user names with LDAP")
	}
}
