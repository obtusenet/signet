// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

// Package ldaptest is a small LDAP server for tests, over plain TCP on
// loopback: simple binds against passwords, and searches answered by a
// function of base, scope and filter.  It records every bind and filter, so a
// test sees what reached the directory.  It is not used outside tests.
package ldaptest

import (
	"net"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Entry is one directory entry.
type Entry struct {
	DN    string
	Attrs map[string][]string
}

// SearchFunc answers a search: the entries, and the result code (0 is success).
type SearchFunc func(base string, scope int, filter string) ([]Entry, uint16)

// Server is the directory.  Set Passwords and Search before the first
// request; Down makes every connection fail at once.
type Server struct {
	t  testing.TB
	ln net.Listener

	mu        sync.Mutex
	passwords map[string]string
	search    SearchFunc
	down      bool
	binds     []string
	filters   []string
}

// New starts a server, stopped when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &Server{t: t, ln: ln, passwords: map[string]string{},
		search: func(string, int, string) ([]Entry, uint16) { return nil, 0 }}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
	return d
}

// URL is the server's ldap:// URL.
func (d *Server) URL() string { return "ldap://" + d.ln.Addr().String() }

// SetPassword lets dn bind with password.
func (d *Server) SetPassword(dn, password string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.passwords[dn] = password
}

// SetSearch replaces how searches are answered.
func (d *Server) SetSearch(f SearchFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.search = f
}

// SetDown makes the server drop every connection (true) or answer again.
func (d *Server) SetDown(down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = down
}

// Binds are the DNs that tried to bind, in order.
func (d *Server) Binds() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.binds...)
}

// Filters are the search filters received, in order.
func (d *Server) Filters() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.filters...)
}

func (d *Server) serve(c net.Conn) {
	defer c.Close()
	for {
		d.mu.Lock()
		down := d.down
		d.mu.Unlock()
		if down {
			return
		}
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			dn := op.Children[1].Data.String()
			pw := op.Children[2].Data.String()
			d.mu.Lock()
			d.binds = append(d.binds, dn)
			want, ok := d.passwords[dn]
			d.mu.Unlock()
			code := uint16(ldap.LDAPResultSuccess)
			if !ok || want != pw || pw == "" {
				code = ldap.LDAPResultInvalidCredentials
			}
			reply(c, id, ldap.ApplicationBindResponse, code)
		case ldap.ApplicationSearchRequest:
			base := op.Children[0].Data.String()
			scope64, _ := op.Children[1].Value.(int64)
			filter, err := ldap.DecompileFilter(op.Children[6])
			if err != nil {
				d.t.Errorf("ldaptest: filter: %v", err)
			}
			d.mu.Lock()
			d.filters = append(d.filters, filter)
			search := d.search
			d.mu.Unlock()
			entries, code := search(base, int(scope64), filter)
			for _, e := range entries {
				entry(c, id, e)
			}
			reply(c, id, ldap.ApplicationSearchResultDone, code)
		case ldap.ApplicationUnbindRequest:
			return
		default:
			d.t.Errorf("ldaptest: unexpected LDAP operation %d", op.Tag)
			return
		}
	}
}

func envelope(id int64) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	return p
}

func reply(c net.Conn, id int64, tag ber.Tag, code uint16) {
	p := envelope(id)
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	p.AppendChild(op)
	c.Write(p.Bytes())
}

func entry(c net.Conn, id int64, e Entry) {
	p := envelope(id)
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, ""))
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for name, values := range e.Attrs {
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, v := range values {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
		}
		a.AppendChild(set)
		attrs.AppendChild(a)
	}
	op.AppendChild(attrs)
	p.AppendChild(op)
	c.Write(p.Bytes())
}
