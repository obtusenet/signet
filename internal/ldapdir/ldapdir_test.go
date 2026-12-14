// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package ldapdir

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/obtusenet/signet/internal/ldapdir/ldaptest"
)

const (
	serviceDN = "cn=signet,ou=services,dc=example,dc=com"
	jdoeDN    = "uid=jdoe,ou=people,dc=example,dc=com"
)

var jdoe = ldaptest.Entry{DN: jdoeDN, Attrs: map[string][]string{
	"uid":      {"jdoe"},
	"mail":     {"jdoe@example.com"},
	"memberOf": {"cn=wiki-admins,ou=groups,dc=example,dc=com", "cn=staff,ou=groups,dc=example,dc=com"},
	"title":    {"Engineer"},
}}

// directory answers jdoe for uid=jdoe or mail=jdoe@example.com, and the
// groups search for jdoe's DN.
func directory(d *ldaptest.Server) {
	d.SetPassword(serviceDN, "service-secret")
	d.SetPassword(jdoeDN, "right-password")
	d.SetSearch(func(base string, scope int, filter string) ([]ldaptest.Entry, uint16) {
		switch {
		case strings.Contains(filter, "(member="+jdoeDN+")"):
			return []ldaptest.Entry{
				{DN: "cn=wiki-admins,ou=groups,dc=example,dc=com", Attrs: map[string][]string{"cn": {"wiki-admins"}}},
				{DN: "cn=staff,ou=groups,dc=example,dc=com", Attrs: map[string][]string{}},
			}, 0
		case strings.Contains(filter, "(uid=jdoe)") || strings.Contains(filter, "(mail=jdoe@example.com)"):
			if scope == ldap.ScopeBaseObject && base != jdoeDN {
				return nil, ldap.LDAPResultNoSuchObject
			}
			return []ldaptest.Entry{jdoe}, 0
		case strings.Contains(filter, "(uid=twin)"):
			return []ldaptest.Entry{jdoe, {DN: "uid=twin,dc=example,dc=com", Attrs: map[string][]string{"uid": {"twin"}}}}, 0
		}
		return nil, 0
	})
}

func testConfig(d *ldaptest.Server) Config {
	return Config{
		Servers:        []string{d.URL()},
		VerifyCert:     true,
		Timeout:        2 * time.Second,
		BindDN:         serviceDN,
		BindPassword:   "service-secret",
		BaseDN:         "ou=people,dc=example,dc=com",
		UserFilter:     "(&(objectClass=inetOrgPerson)(|(uid={name})(mail={name})))",
		NameAttribute:  "uid",
		MailAttribute:  "mail",
		GroupSource:    GroupsMemberOf,
		GroupAttribute: "memberOf",
		HookAttributes: []string{"title"},
	}
}

func newClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuthenticate(t *testing.T) {
	d := ldaptest.New(t)
	directory(d)
	c := newClient(t, testConfig(d))
	ctx := context.Background()

	for _, login := range []string{"jdoe", "jdoe@example.com"} {
		e, err := c.Authenticate(ctx, login, "right-password")
		if err != nil {
			t.Fatalf("%s: %v", login, err)
		}
		if e.DN != jdoeDN || e.Name != "jdoe" || e.Mail != "jdoe@example.com" {
			t.Errorf("%s: entry %+v", login, e)
		}
		if strings.Join(e.Groups, ",") != "wiki-admins,staff" {
			t.Errorf("groups = %v", e.Groups)
		}
		if e.Attributes["title"][0] != "Engineer" || e.Attributes["uid"][0] != "jdoe" {
			t.Errorf("attributes = %v", e.Attributes)
		}
		if _, ok := e.Attributes["memberOf"]; ok {
			t.Error("the group attribute is given as groups, not again as an attribute")
		}
	}

	// The search account binds first; the entry itself binds last.
	binds := d.Binds()
	if len(binds) != 4 || binds[0] != serviceDN || binds[1] != jdoeDN {
		t.Errorf("binds = %v", binds)
	}
}

func TestAuthenticateRefusals(t *testing.T) {
	d := ldaptest.New(t)
	directory(d)
	c := newClient(t, testConfig(d))
	ctx := context.Background()

	for name, tc := range map[string]struct{ login, password string }{
		"wrong password": {"jdoe", "wrong"},
		"unknown name":   {"nobody", "right-password"},
		"two entries":    {"twin", "right-password"},
		"empty password": {"jdoe", ""},
	} {
		_, err := c.Authenticate(ctx, tc.login, tc.password)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: %v, want ErrInvalidCredentials", name, err)
		}
	}
	// An empty password never reaches the server, not even the search.
	n := len(d.Binds())
	if _, err := c.Authenticate(ctx, "jdoe", ""); err == nil {
		t.Fatal("empty password accepted")
	}
	if len(d.Binds()) != n {
		t.Error("an empty password reached the server")
	}
}

func TestFilterEscaping(t *testing.T) {
	d := ldaptest.New(t)
	directory(d)
	c := newClient(t, testConfig(d))
	c.Authenticate(context.Background(), "*)(uid=*", "x")
	filters := d.Filters()
	if len(filters) == 0 {
		t.Fatal("no search")
	}
	// RFC 4515 §3: * ( ) are \2a \28 \29, so the filter keeps its shape.
	f := filters[len(filters)-1]
	if !strings.Contains(f, `(uid=\2a\29\28uid=\2a)`) {
		t.Errorf("filter %q is not escaped", f)
	}
}

func TestGroupSearch(t *testing.T) {
	d := ldaptest.New(t)
	directory(d)
	cfg := testConfig(d)
	cfg.GroupSource = GroupsSearch
	cfg.GroupBaseDN = "ou=groups,dc=example,dc=com"
	cfg.GroupFilter = "(&(objectClass=groupOfNames)(member={dn}))"
	c := newClient(t, cfg)

	e, err := c.Authenticate(context.Background(), "jdoe", "right-password")
	if err != nil {
		t.Fatal(err)
	}
	// One group names itself by cn; the other has no cn, so its RDN names it.
	if strings.Join(e.Groups, ",") != "wiki-admins,staff" {
		t.Errorf("groups = %v", e.Groups)
	}
}

func TestLookup(t *testing.T) {
	d := ldaptest.New(t)
	directory(d)
	c := newClient(t, testConfig(d))
	ctx := context.Background()

	e, err := c.Lookup(ctx, "jdoe", jdoeDN)
	if err != nil || e.Name != "jdoe" || len(e.Groups) != 2 {
		t.Fatalf("lookup: %+v %v", e, err)
	}
	if _, err := c.Lookup(ctx, "jdoe", "uid=gone,ou=people,dc=example,dc=com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a gone entry: %v", err)
	}
	if _, err := c.Lookup(ctx, "renamed", jdoeDN); !errors.Is(err, ErrNotFound) {
		t.Errorf("an entry that no longer matches: %v", err)
	}
}

func TestUnavailable(t *testing.T) {
	// A port nothing listens on: refused at once.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "ldap://" + ln.Addr().String()
	ln.Close()

	d := ldaptest.New(t)
	directory(d)
	cfg := testConfig(d)
	cfg.Servers = []string{dead}
	c := newClient(t, cfg)
	ctx := context.Background()
	if _, err := c.Authenticate(ctx, "jdoe", "right-password"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("authenticate: %v", err)
	}
	if _, err := c.Lookup(ctx, "jdoe", jdoeDN); !errors.Is(err, ErrUnavailable) {
		t.Errorf("lookup: %v", err)
	}

	// The next server answers.
	cfg.Servers = []string{dead, d.URL()}
	c = newClient(t, cfg)
	if _, err := c.Authenticate(ctx, "jdoe", "right-password"); err != nil {
		t.Errorf("second server: %v", err)
	}

	// A search account the directory refuses is the server failing, not the user.
	cfg.Servers = []string{d.URL()}
	cfg.BindPassword = "stale"
	c = newClient(t, cfg)
	if _, err := c.Authenticate(ctx, "jdoe", "right-password"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("bad search account: %v", err)
	}
}

func TestConfigChecks(t *testing.T) {
	good := Config{Servers: []string{"ldaps://ldap.example.com"}, Timeout: time.Second,
		UserFilter: "(uid={name})", NameAttribute: "uid", VerifyCert: true}
	if _, err := New(good); err != nil {
		t.Fatalf("good config: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"no servers":        func(c *Config) { c.Servers = nil },
		"http":              func(c *Config) { c.Servers = []string{"http://ldap.example.com"} },
		"a path":            func(c *Config) { c.Servers = []string{"ldap://ldap.example.com/dc=x"} },
		"credentials":       func(c *Config) { c.Servers = []string{"ldap://u:p@ldap.example.com"} },
		"no {name}":         func(c *Config) { c.UserFilter = "(uid=jdoe)" },
		"no name attribute": func(c *Config) { c.NameAttribute = "" },
		"bad group source":  func(c *Config) { c.GroupSource = "nis" },
		"search sans {dn}":  func(c *Config) { c.GroupSource = GroupsSearch; c.GroupFilter = "(member=x)" },
		"missing ca_file":   func(c *Config) { c.CAFile = "/nonexistent/ca.pem" },
	} {
		c := good
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlaintext(t *testing.T) {
	servers := []string{"ldaps://a.example.com", "ldap://b.example.com:389"}
	if got := Plaintext(servers, false); len(got) != 1 || got[0] != servers[1] {
		t.Errorf("plaintext = %v", got)
	}
	if got := Plaintext(servers, true); got != nil {
		t.Errorf("with StartTLS = %v", got)
	}
}

func TestGroupName(t *testing.T) {
	for dn, want := range map[string]string{
		"cn=wiki-admins,ou=groups,dc=example,dc=com": "wiki-admins",
		"CN=Domain Users,CN=Users,DC=corp,DC=local":  "Domain Users",
		"ou=only,dc=example,dc=com":                  "ou=only,dc=example,dc=com",
		"not a dn":                                   "not a dn",
	} {
		if got := GroupName(dn, "cn"); got != want {
			t.Errorf("GroupName(%q) = %q, want %q", dn, got, want)
		}
	}
}
