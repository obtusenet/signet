// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

// Command ldapload applies a small LDIF file to a directory, for the LDAP box
// test (tests/ldap_box_test.sh), where the base system has no LDAP client that
// writes.  It knows records of changetype add (the default), delete, and
// modify with add, delete and replace; no continuation lines, base64 or URLs.
//
// Usage: ldapload -H ldap://127.0.0.1:389 -D binddn -w password file.ldif
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

type line struct{ attr, value string }

func main() {
	url := flag.String("H", "", "server URL")
	dn := flag.String("D", "", "bind DN")
	pw := flag.String("w", "", "bind password")
	flag.Parse()
	if *url == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: ldapload -H url -D dn -w password file.ldif")
		os.Exit(2)
	}
	records, err := read(flag.Arg(0))
	if err != nil {
		fail(err)
	}
	conn, err := ldap.DialURL(*url)
	if err != nil {
		fail(err)
	}
	defer conn.Close()
	if err := conn.Bind(*dn, *pw); err != nil {
		fail(err)
	}
	for _, r := range records {
		if err := apply(conn, r); err != nil {
			fail(fmt.Errorf("%s: %w", r[0].value, err))
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ldapload:", err)
	os.Exit(1)
}

// read splits the file into records of attr: value lines; each starts with dn.
func read(path string) ([][]line, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var records [][]line
	var cur []line
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		t := sc.Text()
		switch {
		case strings.HasPrefix(t, "#"):
		case strings.TrimSpace(t) == "":
			if len(cur) > 0 {
				records = append(records, cur)
				cur = nil
			}
		case t == "-":
			cur = append(cur, line{attr: "-"})
		default:
			attr, value, ok := strings.Cut(t, ":")
			if !ok {
				return nil, fmt.Errorf("not attr: value: %q", t)
			}
			cur = append(cur, line{attr: strings.TrimSpace(attr), value: strings.TrimSpace(value)})
		}
	}
	if len(cur) > 0 {
		records = append(records, cur)
	}
	for _, r := range records {
		if !strings.EqualFold(r[0].attr, "dn") {
			return nil, fmt.Errorf("a record starts with %q, not dn", r[0].attr)
		}
	}
	return records, sc.Err()
}

func apply(conn *ldap.Conn, r []line) error {
	dn, rest := r[0].value, r[1:]
	kind := "add"
	if len(rest) > 0 && strings.EqualFold(rest[0].attr, "changetype") {
		kind, rest = rest[0].value, rest[1:]
	}
	switch kind {
	case "add":
		req := ldap.NewAddRequest(dn, nil)
		values := map[string][]string{}
		var order []string
		for _, l := range rest {
			if _, ok := values[l.attr]; !ok {
				order = append(order, l.attr)
			}
			values[l.attr] = append(values[l.attr], l.value)
		}
		for _, a := range order {
			req.Attribute(a, values[a])
		}
		return conn.Add(req)
	case "delete":
		return conn.Del(ldap.NewDelRequest(dn, nil))
	case "modify":
		req := ldap.NewModifyRequest(dn, nil)
		for i := 0; i < len(rest); {
			op, attr := rest[i].attr, rest[i].value
			var vals []string
			for i++; i < len(rest) && rest[i].attr != "-"; i++ {
				vals = append(vals, rest[i].value)
			}
			i++ // the "-"
			switch op {
			case "add":
				req.Add(attr, vals)
			case "delete":
				req.Delete(attr, vals)
			case "replace":
				req.Replace(attr, vals)
			default:
				return fmt.Errorf("unknown modify operation %q", op)
			}
		}
		return conn.Modify(req)
	}
	return fmt.Errorf("unknown changetype %q", kind)
}
