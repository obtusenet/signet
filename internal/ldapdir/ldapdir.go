// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

// Package ldapdir checks passwords against an LDAP directory and reads an
// account's name, mail address and groups from it.
//
// A sign-in searches for the account as the search account (or anonymously),
// requires exactly one entry, reads its groups, and only then binds as the
// entry with the password.  A refresh reads the same entry again, as the search
// account, without the password.
//
// Every value placed in a filter is escaped (RFC 4515 §3), and an empty
// password is refused before any bind: a simple bind with a name and no
// password is an unauthenticated bind (RFC 4513 §5.1.2), which many servers
// answer with success.
package ldapdir

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Errors a caller tells apart.
var (
	// ErrInvalidCredentials: the directory answered, and the password is
	// wrong, or no single entry matches the name.
	ErrInvalidCredentials = errors.New("invalid name or password")
	// ErrNotFound: the directory answered, and the entry is gone or no
	// longer matches the filter (refresh).
	ErrNotFound = errors.New("no such entry")
	// ErrUnavailable: no server gave an answer.
	ErrUnavailable = errors.New("no LDAP server answered")
)

// Group sources.
const (
	GroupsMemberOf = "member_of"
	GroupsSearch   = "search"
)

// Config is what the client needs; config.LDAPConfig is read into it.
type Config struct {
	Servers    []string // ldap:// or ldaps:// URLs, tried in order
	StartTLS   bool     // upgrade ldap:// before binding
	CAFile     string   // PEM roots; empty: the system's
	VerifyCert bool     // false accepts any certificate
	Timeout    time.Duration

	BindDN       string // the search account; empty searches anonymously
	BindPassword string

	BaseDN        string
	UserFilter    string // holds {name}
	NameAttribute string
	MailAttribute string

	GroupSource        string // GroupsMemberOf or GroupsSearch
	GroupAttribute     string // member_of: the attribute holding group DNs
	GroupBaseDN        string // search
	GroupFilter        string // search: holds {dn}
	GroupNameAttribute string // a group's name: this attribute, or this RDN of its DN

	HookAttributes []string // more attributes for the claims hook
}

// Entry is what the directory says of an account.
type Entry struct {
	DN     string
	Name   string // NameAttribute's value: the account's name in Signet
	Mail   string // MailAttribute's value, or ""
	Groups []string
	// Attributes are the name, mail and hook attributes, by the names the
	// configuration gives them.
	Attributes map[string][]string
}

// Client asks the servers.  It holds no connection between calls.
type Client struct {
	cfg Config
	tls *tls.Config // nil: no TLS at all (ldap:// without StartTLS)
}

// New checks cfg and reads its CA file.  It contacts no server.
func New(cfg Config) (*Client, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("no LDAP servers")
	}
	for _, s := range cfg.Servers {
		if _, err := ParseServer(s); err != nil {
			return nil, err
		}
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("the LDAP timeout must be positive")
	}
	if !strings.Contains(cfg.UserFilter, "{name}") {
		return nil, errors.New("the user filter must hold {name}")
	}
	if cfg.NameAttribute == "" {
		return nil, errors.New("the name attribute is empty")
	}
	switch cfg.GroupSource {
	case GroupsMemberOf, "":
		if cfg.GroupAttribute == "" {
			cfg.GroupAttribute = "memberOf"
		}
	case GroupsSearch:
		if !strings.Contains(cfg.GroupFilter, "{dn}") {
			return nil, errors.New("the group filter must hold {dn}")
		}
	default:
		return nil, fmt.Errorf("unknown group source %q", cfg.GroupSource)
	}
	if cfg.GroupNameAttribute == "" {
		cfg.GroupNameAttribute = "cn"
	}

	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !cfg.VerifyCert}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s holds no PEM certificate", cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	return &Client{cfg: cfg, tls: tc}, nil
}

// ParseServer checks one server URL: ldap:// or ldaps://, a host, and no path,
// query or credentials.
func ParseServer(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("LDAP server %q: %w", s, err)
	}
	if u.Scheme != "ldap" && u.Scheme != "ldaps" {
		return nil, fmt.Errorf("LDAP server %q must start ldap:// or ldaps://", s)
	}
	if u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("LDAP server %q must be ldap[s]://host[:port] and nothing more", s)
	}
	return u, nil
}

// Plaintext lists the servers a password would reach in clear: ldap://
// without StartTLS.
func Plaintext(servers []string, startTLS bool) []string {
	if startTLS {
		return nil
	}
	var out []string
	for _, s := range servers {
		if u, err := ParseServer(s); err == nil && u.Scheme == "ldap" {
			out = append(out, s)
		}
	}
	return out
}

// Authenticate checks name's password.  It answers the entry, or
// ErrInvalidCredentials when a server answered no, or an error wrapping
// ErrUnavailable when none answered.  Servers are tried in order until one
// answers.
func (c *Client) Authenticate(ctx context.Context, name, password string) (*Entry, error) {
	if password == "" {
		return nil, fmt.Errorf("%w: empty password", ErrInvalidCredentials)
	}
	var failures []string
	for _, server := range c.cfg.Servers {
		entry, err := c.authenticateAt(ctx, server, name, password)
		if err == nil || errors.Is(err, ErrInvalidCredentials) {
			return entry, err
		}
		failures = append(failures, fmt.Sprintf("%s: %v", server, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrUnavailable, strings.Join(failures, "; "))
}

func (c *Client) authenticateAt(ctx context.Context, server, name, password string) (*Entry, error) {
	conn, err := c.open(ctx, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	entry, err := c.findUser(conn, name, "")
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCredentials, err)
	}
	if err != nil {
		return nil, err
	}
	// The password is checked last, as the entry itself.
	if err := conn.Bind(entry.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return nil, fmt.Errorf("%w: the directory refused the password for %s", ErrInvalidCredentials, entry.DN)
		}
		return nil, fmt.Errorf("binding as %s: %w", entry.DN, err)
	}
	return entry, nil
}

// Lookup reads an account again, without its password: the entry at dn must
// still match the user filter for login, the name the account signed in
// with.  It answers ErrNotFound when the directory says the entry is gone or no
// longer matches, and an error wrapping ErrUnavailable when no server answered.
func (c *Client) Lookup(ctx context.Context, login, dn string) (*Entry, error) {
	var failures []string
	for _, server := range c.cfg.Servers {
		entry, err := c.lookupAt(ctx, server, login, dn)
		if err == nil || errors.Is(err, ErrNotFound) {
			return entry, err
		}
		failures = append(failures, fmt.Sprintf("%s: %v", server, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrUnavailable, strings.Join(failures, "; "))
}

func (c *Client) lookupAt(ctx context.Context, server, login, dn string) (*Entry, error) {
	conn, err := c.open(ctx, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return c.findUser(conn, login, dn)
}

// open connects to server, sets up TLS as configured, and binds as the search
// account (or not at all, for an anonymous search).
func (c *Client) open(ctx context.Context, server string) (*ldap.Conn, error) {
	u, err := ParseServer(server)
	if err != nil {
		return nil, err
	}
	timeout := c.cfg.Timeout
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < timeout {
			timeout = left
		}
	}
	if timeout <= 0 {
		return nil, ctx.Err()
	}
	dialer := &net.Dialer{Timeout: timeout}
	tc := c.tls.Clone()
	tc.ServerName = u.Hostname()
	conn, err := ldap.DialURL(server, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, fmt.Errorf("connecting: %w", err)
	}
	conn.SetTimeout(timeout)
	if u.Scheme == "ldap" && c.cfg.StartTLS {
		if err := conn.StartTLS(tc); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	if c.cfg.BindDN != "" {
		if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
			conn.Close()
			return nil, fmt.Errorf("binding as the search account %s: %w", c.cfg.BindDN, err)
		}
	}
	return conn, nil
}

// findUser searches for the one entry the user filter gives for login, with
// its groups.  With dn set, the search is of that entry alone (a refresh).
// ErrNotFound means the directory answered and no single entry matched.
func (c *Client) findUser(conn *ldap.Conn, login, dn string) (*Entry, error) {
	filter := strings.ReplaceAll(c.cfg.UserFilter, "{name}", ldap.EscapeFilter(login))
	base, scope := c.cfg.BaseDN, ldap.ScopeWholeSubtree
	if dn != "" {
		base, scope = dn, ldap.ScopeBaseObject
	}
	attrs := c.userAttributes()
	res, err := conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases,
		2, 0, false, filter, attrs, nil))
	if err != nil {
		switch {
		case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
			return nil, fmt.Errorf("%w: %s does not exist", ErrNotFound, base)
		case ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded):
			return nil, fmt.Errorf("%w: more than one entry matches %s", ErrNotFound, filter)
		}
		return nil, fmt.Errorf("searching for the account: %w", err)
	}
	switch len(res.Entries) {
	case 0:
		return nil, fmt.Errorf("%w: no entry matches %s", ErrNotFound, filter)
	case 1:
	default:
		return nil, fmt.Errorf("%w: %d entries match %s", ErrNotFound, len(res.Entries), filter)
	}
	e := res.Entries[0]

	entry := &Entry{DN: e.DN, Attributes: map[string][]string{}}
	for _, a := range attrs {
		if a == c.cfg.GroupAttribute && c.cfg.GroupSource != GroupsSearch {
			continue
		}
		if v := e.GetEqualFoldAttributeValues(a); len(v) > 0 {
			entry.Attributes[a] = v
		}
	}
	entry.Name = e.GetEqualFoldAttributeValue(c.cfg.NameAttribute)
	if entry.Name == "" {
		return nil, fmt.Errorf("the entry %s has no %s, the account's name", e.DN, c.cfg.NameAttribute)
	}
	if c.cfg.MailAttribute != "" {
		entry.Mail = e.GetEqualFoldAttributeValue(c.cfg.MailAttribute)
	}

	switch c.cfg.GroupSource {
	case GroupsSearch:
		entry.Groups, err = c.searchGroups(conn, e.DN)
		if err != nil {
			return nil, err
		}
	default:
		for _, g := range e.GetEqualFoldAttributeValues(c.cfg.GroupAttribute) {
			entry.Groups = append(entry.Groups, GroupName(g, c.cfg.GroupNameAttribute))
		}
	}
	if entry.Groups == nil {
		entry.Groups = []string{}
	}
	return entry, nil
}

// userAttributes are the attributes a user search asks for.
func (c *Client) userAttributes() []string {
	attrs := []string{c.cfg.NameAttribute}
	add := func(a string) {
		if a == "" {
			return
		}
		for _, have := range attrs {
			if strings.EqualFold(have, a) {
				return
			}
		}
		attrs = append(attrs, a)
	}
	add(c.cfg.MailAttribute)
	if c.cfg.GroupSource != GroupsSearch {
		add(c.cfg.GroupAttribute)
	}
	for _, a := range c.cfg.HookAttributes {
		add(a)
	}
	return attrs
}

// searchGroups answers the names of the groups the group filter finds for dn.
func (c *Client) searchGroups(conn *ldap.Conn, dn string) ([]string, error) {
	filter := strings.ReplaceAll(c.cfg.GroupFilter, "{dn}", ldap.EscapeFilter(dn))
	res, err := conn.Search(ldap.NewSearchRequest(c.cfg.GroupBaseDN, ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 0, false, filter, []string{c.cfg.GroupNameAttribute}, nil))
	if err != nil {
		return nil, fmt.Errorf("searching for groups: %w", err)
	}
	groups := []string{}
	for _, g := range res.Entries {
		name := g.GetEqualFoldAttributeValue(c.cfg.GroupNameAttribute)
		if name == "" {
			name = GroupName(g.DN, c.cfg.GroupNameAttribute)
		}
		groups = append(groups, name)
	}
	return groups, nil
}

// GroupName is a group's name in the claims: the value of the first RDN of dn
// whose type is attr (case-insensitive), or dn unchanged when it has none or
// does not parse.
func GroupName(dn, attr string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return dn
	}
	for _, rdn := range parsed.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, attr) {
				return a.Value
			}
		}
	}
	return dn
}
