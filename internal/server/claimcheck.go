// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// claimCheck is the check a reverse proxy asks of GET /session with
// ?claim=<key>&in=<v1>,<v2>: does the session's claim <key> hold one of the
// values?  The proxy's configuration holds the rule; Signet only compares.
type claimCheck struct {
	key    string
	values []string
}

// parseClaimCheck reads the check from a raw query string.  It answers nil
// and no error when the query asks for none.  Anything malformed is an error,
// so that a mistyped proxy rule fails closed instead of admitting every
// session:
//   - claim without in, or in without claim;
//   - either empty, or in with an empty element;
//   - either given twice, so a visitor's query appended to the proxy's cannot
//     choose the check;
//   - claim or in in a pair the query parser drops.
func parseClaimCheck(rawQuery string) (*claimCheck, error) {
	q, perr := url.ParseQuery(rawQuery)
	if perr != nil && droppedCheckKey(rawQuery) {
		return nil, errors.New("claim or in could not be parsed")
	}
	claim, hasClaim := q["claim"]
	in, hasIn := q["in"]
	if !hasClaim && !hasIn {
		return nil, nil
	}
	if !hasClaim {
		return nil, errors.New("in given without claim")
	}
	if !hasIn {
		return nil, errors.New("claim given without in")
	}
	if len(claim) > 1 || len(in) > 1 {
		return nil, errors.New("claim and in may each be given once")
	}
	if claim[0] == "" {
		return nil, errors.New("claim is empty")
	}
	values := strings.Split(in[0], ",")
	for _, v := range values {
		if v == "" {
			return nil, errors.New("in has an empty value")
		}
	}
	return &claimCheck{key: claim[0], values: values}, nil
}

// droppedCheckKey reports whether a query that url.ParseQuery refused has a
// claim or in pair: the parser drops a pair it cannot decode, and a dropped
// check must not read as no check.
func droppedCheckKey(rawQuery string) bool {
	// Split on ';' too: the parser refuses a pair holding one, and either side
	// of it might be meant as the check.
	pairs := strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' })
	for _, pair := range pairs {
		key, _, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(key); err == nil && (k == "claim" || k == "in") {
			return true
		}
	}
	return false
}

// admits reports whether the session's claims (a JSON object) pass the
// check.  The claim matches when it is a string equal to one of the values,
// or an array with a string element equal to one; the comparison is exact.
// A missing key, any other type, or claims that are not an object do not.
func (c *claimCheck) admits(claims json.RawMessage) bool {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(claims, &object); err != nil {
		return false
	}
	raw, ok := object[c.key]
	if !ok {
		return false
	}
	var value interface{}
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	switch v := value.(type) {
	case string:
		return c.lists(v)
	case []interface{}:
		for _, element := range v {
			if s, ok := element.(string); ok && c.lists(s) {
				return true
			}
		}
	}
	return false
}

func (c *claimCheck) lists(s string) bool {
	for _, v := range c.values {
		if s == v {
			return true
		}
	}
	return false
}
