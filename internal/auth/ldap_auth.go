// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/obtusenet/signet/internal/backend/csv"
	"github.com/obtusenet/signet/internal/claims"
	"github.com/obtusenet/signet/internal/config"
	"github.com/obtusenet/signet/internal/ldapdir"
)

// MethodLDAP is how a session records a sign-in an LDAP directory accepted.
const MethodLDAP = "ldap"

// ErrLDAPUnavailable reports that no LDAP server gave an answer, so the
// password could not be checked.  The sign-in fails closed.
var ErrLDAPUnavailable = errors.New("the LDAP servers could not check the password")

// IsDirectoryMethod reports whether a first step's method is a directory's
// (RADIUS or LDAP): an account whose password is not Signet's.
func IsDirectoryMethod(method string) bool {
	return method == MethodRadius || method == MethodLDAP
}

// LDAPSource checks the passwords of names users.csv does not have.
type LDAPSource struct {
	client *ldapdir.Client
	broken error // why it cannot be used; every sign-in fails closed
}

// BrokenLDAPSource is LDAP switched on but unusable: every sign-in through it
// fails closed with ErrLDAPUnavailable and err.
func BrokenLDAPSource(err error) *LDAPSource {
	return &LDAPSource{broken: err}
}

// NewLDAPSource makes the client from the ldap settings, reading the bind
// password file and the CA file.  It contacts no server.
func NewLDAPSource(cfg config.LDAPConfig) (*LDAPSource, error) {
	password := cfg.BindPassword
	if cfg.BindPasswordFile != "" {
		p, err := config.ReadSecretFile(cfg.BindPasswordFile)
		if err != nil {
			return nil, fmt.Errorf("ldap.bind_password_file: %w", err)
		}
		password = p
	}
	client, err := ldapdir.New(ldapdir.Config{
		Servers:            cfg.Servers,
		StartTLS:           cfg.StartTLS,
		CAFile:             cfg.CAFile,
		VerifyCert:         cfg.VerifyCert,
		Timeout:            time.Duration(cfg.TimeoutSec) * time.Second,
		BindDN:             cfg.BindDN,
		BindPassword:       password,
		BaseDN:             cfg.BaseDN,
		UserFilter:         cfg.UserFilter,
		NameAttribute:      cfg.NameAttribute,
		MailAttribute:      cfg.MailAttribute,
		GroupSource:        cfg.Groups.Source,
		GroupAttribute:     cfg.Groups.Attribute,
		GroupBaseDN:        cfg.Groups.BaseDN,
		GroupFilter:        cfg.Groups.Filter,
		GroupNameAttribute: cfg.Groups.NameAttribute,
		HookAttributes:     cfg.HookAttributes,
	})
	if err != nil {
		return nil, err
	}
	return &LDAPSource{client: client}, nil
}

// SetLDAP turns LDAP on for names users.csv does not have, or off with nil.
func (pa *PasswordAuth) SetLDAP(src *LDAPSource) {
	pa.ldap = src
}

// LDAPEnabled reports whether LDAP checks unknown names.
func (pa *PasswordAuth) LDAPEnabled() bool {
	return pa.ldap != nil
}

// DirectoryEnabled reports whether RADIUS or LDAP checks unknown names.
func (pa *PasswordAuth) DirectoryEnabled() bool {
	return pa.radius != nil || pa.ldap != nil
}

// validDirectoryName accepts a name a directory gives an account: 1 to 253
// bytes of text, without control characters or spaces at either end.
func validDirectoryName(name string) bool {
	return len(name) > 0 && len(name) <= 253 && utf8.ValidString(name) &&
		!strings.ContainsFunc(name, unicode.IsControl) && strings.TrimSpace(name) == name
}

// ldapSignIn asks the directory and acts on the answer.  done ends the attempt
// admit began.  login is what was typed; the session is the entry's name.
//
// A wrong password, or a name no single entry matches, counts as a failed
// sign-in of login.  No answer counts as nothing: an outage is not the person's
// failure.
func (pa *PasswordAuth) ldapSignIn(ctx context.Context, done func(bool), login, password string) (*http.Cookie, error) {
	if pa.ldap.broken != nil {
		done(true)
		return nil, fmt.Errorf("%w: %v", ErrLDAPUnavailable, pa.ldap.broken)
	}
	entry, err := pa.ldap.client.Authenticate(ctx, login, password)
	switch {
	case errors.Is(err, ldapdir.ErrInvalidCredentials):
		pa.countFailure(ctx, login)
		done(false)
		return nil, fmt.Errorf("invalid email or password: %w", err)
	case err != nil:
		done(true)
		return nil, fmt.Errorf("%w: %v", ErrLDAPUnavailable, err)
	}

	name := entry.Name
	if !validDirectoryName(name) {
		done(true)
		return nil, fmt.Errorf("%w: the entry %s has the name %q, which Signet cannot use", ErrLDAPUnavailable, entry.DN, name)
	}
	// The entry's name may differ from what was typed.  One that users.csv
	// has would sign into that local account's sessions: refused.
	if _, err := pa.accounts.Check(name); !errors.Is(err, csv.ErrUserNotFound) {
		done(true)
		if pa.logger != nil {
			pa.logger.Warn(fmt.Sprintf("LDAP accepted %s as %s, which users.csv also has: refused; keep the names apart", login, name))
		}
		return nil, fmt.Errorf("invalid email or password: the directory's name %s is a users.csv account", name)
	}

	done(true)
	if pa.rateLimiter != nil {
		pa.rateLimiter.Reset(login)
	}
	facts := LDAPFacts(login, entry)
	if pa.secondStep != nil {
		pending, step, err := pa.secondStep(ctx, name, MethodLDAP, facts)
		if err != nil {
			return nil, err
		}
		if pending != "" {
			return nil, &SecondStepRequired{Pending: pending, Step: step}
		}
	}
	return pa.CreateSessionFacts(ctx, name, MethodLDAP, facts)
}

// LDAPFacts are the facts a session keeps of an entry.
func LDAPFacts(login string, e *ldapdir.Entry) claims.Facts {
	mail := e.Mail
	if csv.ValidateEmail(mail) != nil {
		mail = ""
	}
	groups := e.Groups
	if groups == nil {
		groups = []string{}
	}
	return claims.Facts{Source: claims.SourceLDAP, LDAP: &claims.LDAPFacts{
		DN: e.DN, Login: login, Name: e.Name, Mail: mail, Groups: groups, Attributes: e.Attributes,
	}}
}

// RefreshLDAP reads an LDAP account's entry again for a claims refresh, and
// answers the facts to make the claims from.  When the directory says the
// entry is gone or no longer matches, the facts keep everything but the
// groups, which are none.  When no server answers, it answers an error, and
// the caller keeps the claims it has.
func (pa *PasswordAuth) RefreshLDAP(ctx context.Context, facts claims.Facts) (claims.Facts, error) {
	if pa.ldap == nil || facts.LDAP == nil {
		return facts, errors.New("not an LDAP account, or LDAP is off")
	}
	if pa.ldap.broken != nil {
		return facts, fmt.Errorf("%w: %v", ErrLDAPUnavailable, pa.ldap.broken)
	}
	entry, err := pa.ldap.client.Lookup(ctx, facts.LDAP.Login, facts.LDAP.DN)
	switch {
	case errors.Is(err, ldapdir.ErrNotFound):
		gone := *facts.LDAP
		gone.Groups = []string{}
		return claims.Facts{Source: claims.SourceLDAP, LDAP: &gone}, err
	case err != nil:
		return facts, fmt.Errorf("%w: %v", ErrLDAPUnavailable, err)
	}
	fresh := LDAPFacts(facts.LDAP.Login, entry)
	// The session keeps its name; a renamed entry is a matter for a new sign-in.
	fresh.LDAP.Name = facts.LDAP.Name
	return fresh, nil
}
