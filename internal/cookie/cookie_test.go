// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package cookie

import (
	"net/http"
	"strings"
	"testing"
)

func TestCookieSecureDefaultsToTrue(t *testing.T) {
	cm := NewCookieManager("signetid", "", 3600, []byte("secret"))
	c := cm.CreateAuthCookie("token")
	if !c.Secure {
		t.Error("cookies must be Secure by default")
	}
	if !c.HttpOnly {
		t.Error("cookies must be HttpOnly")
	}
	if c.SameSite != http.SameSiteStrictMode {
		t.Errorf("SameSite = %v, want Strict", c.SameSite)
	}
}

func TestCookieSecureCanBeDisabled(t *testing.T) {
	cm := NewCookieManager("signetid", "", 3600, []byte("secret"))
	cm.Secure = false
	if c := cm.CreateAuthCookie("token"); c.Secure {
		t.Error("Secure flag was not cleared for a plain-HTTP deployment")
	}
}

// cookie_samesite: lax applies to the session cookie and to the one that
// clears it, so the browser replaces the cookie it holds.
func TestCookieSameSiteLax(t *testing.T) {
	cm := NewCookieManager("signetid", "", 3600, []byte("secret"))
	if c := cm.ExpiredAuthCookie(); c.SameSite != http.SameSiteStrictMode {
		t.Errorf("expired cookie SameSite = %v, want Strict by default", c.SameSite)
	}
	cm.SameSite = http.SameSiteLaxMode
	for _, c := range []*http.Cookie{cm.CreateAuthCookie("token"), cm.CreateAuthCookieFor("token", 60), cm.ExpiredAuthCookie()} {
		if c.SameSite != http.SameSiteLaxMode {
			t.Errorf("SameSite = %v, want Lax", c.SameSite)
		}
		if !c.HttpOnly || !c.Secure {
			t.Error("lax changed HttpOnly or Secure")
		}
		if s := c.String(); !strings.Contains(s, "SameSite=Lax") {
			t.Errorf("Set-Cookie %q has no SameSite=Lax", s)
		}
	}
}
