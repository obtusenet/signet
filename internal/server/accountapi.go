// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/obtusenet/signet/internal/apiclient"
	"github.com/obtusenet/signet/internal/backend/csv"
)

// The account API lets a registered client lock an account, unlock it, or end
// its sessions, each only with the right given to the client when it was
// registered (`signet client-add --allow`).  It is for programs, not browsers:
// it answers no CORS, and the cross-origin check refuses a browser's call
// from another site.  Every call is POST {"email": "..."}, and every change is
// logged with the client's name.

// writeAccountAPI answers an account API call.
func writeAccountAPI(w http.ResponseWriter, status int, body map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func writeAccountAPIError(w http.ResponseWriter, status int, message string) {
	writeAccountAPI(w, status, map[string]interface{}{"success": false, "error": message})
}

// accountCall checks an account API call: the method, the key, the budget,
// the right and the body.  It answers the client and the address asked for,
// or nil after it has answered the refusal itself.
func (s *Server) accountCall(w http.ResponseWriter, r *http.Request, right, what string) (*apiclient.Client, string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAccountAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return nil, ""
	}
	client, status, message := s.apiCaller(r, what)
	if client == nil {
		writeAccountAPIError(w, status, message)
		return nil, ""
	}
	if !client.Has(right) {
		s.logger.Warn(fmt.Sprintf("%s refused: client %q lacks the %q right", what, client.Name, right))
		writeAccountAPIError(w, http.StatusForbidden, "this client may not "+right+" accounts")
		return nil, ""
	}

	var body struct {
		Email string `json:"email"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeAccountAPIError(w, http.StatusBadRequest, "invalid request body")
		return nil, ""
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeAccountAPIError(w, http.StatusBadRequest, "invalid request body")
		return nil, ""
	}
	address := strings.TrimSpace(body.Email)
	if address == "" || strings.ContainsAny(address, "\r\n") {
		writeAccountAPIError(w, http.StatusBadRequest, "email is required")
		return nil, ""
	}
	return client, address
}

// accountUser finds address in users.csv, or answers 404 and nil.
func (s *Server) accountUser(w http.ResponseWriter, address string) *csv.User {
	if s.backend == nil {
		writeAccountAPIError(w, http.StatusNotFound, "no such account")
		return nil
	}
	user, err := s.backend.GetUser(address)
	if errors.Is(err, csv.ErrUserNotFound) {
		writeAccountAPIError(w, http.StatusNotFound, "no such account")
		return nil
	}
	if err != nil {
		s.logger.Error(fmt.Sprintf("account API: reading users: %v", err))
		writeAccountAPIError(w, http.StatusInternalServerError, "internal error")
		return nil
	}
	return user
}

// handleAccountLock sets the account's locked flag and ends its sessions, so
// that it is signed out everywhere and cannot sign in again.  Repeating it is
// harmless: it answers 200 for an account already locked.
func (s *Server) handleAccountLock(w http.ResponseWriter, r *http.Request) {
	client, address := s.accountCall(w, r, apiclient.RightLock, "account lock")
	if client == nil {
		return
	}
	user := s.accountUser(w, address)
	if user == nil {
		return
	}
	n, err := LockAccount(r.Context(), s.backend, s.sessionStore, user)
	if err != nil {
		s.logger.Error(fmt.Sprintf("account lock by client %q: %s: %v", client.Name, user.Email, err))
		writeAccountAPIError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.logger.Info(fmt.Sprintf("account locked by client %q: %s; %d sessions ended", client.Name, user.Email, n))
	writeAccountAPI(w, http.StatusOK, map[string]interface{}{
		"success": true, "email": user.Email, "locked": true, "sessions": n,
	})
}

// handleAccountUnlock clears the locked flag and the count of failed sign-ins,
// so the account can sign in again.  It ends no session and restores none.
func (s *Server) handleAccountUnlock(w http.ResponseWriter, r *http.Request) {
	client, address := s.accountCall(w, r, apiclient.RightUnlock, "account unlock")
	if client == nil {
		return
	}
	user := s.accountUser(w, address)
	if user == nil {
		return
	}
	wasLocked, failures, err := UnlockAccount(r.Context(), s.backend, s.lockout, user)
	if err != nil {
		s.logger.Error(fmt.Sprintf("account unlock by client %q: %s: %v", client.Name, user.Email, err))
		writeAccountAPIError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.logger.Info(fmt.Sprintf("account unlocked by client %q: %s (was locked: %v; failed sign-ins cleared: %v)",
		client.Name, user.Email, wasLocked, failures))
	writeAccountAPI(w, http.StatusOK, map[string]interface{}{
		"success": true, "email": user.Email, "locked": false,
	})
}

// handleAccountRevoke ends every session of an account and changes nothing
// else.  A name users.csv does not have may be a RADIUS account: its sessions
// end too, and it is 404 only when it had none.
func (s *Server) handleAccountRevoke(w http.ResponseWriter, r *http.Request) {
	client, address := s.accountCall(w, r, apiclient.RightRevoke, "session revoke")
	if client == nil {
		return
	}
	account := address
	local := false
	if s.backend != nil {
		if user, err := s.backend.GetUser(address); err == nil {
			account, local = user.Email, true
		}
	}
	n, err := s.sessionStore.RevokeAccount(r.Context(), account)
	if err != nil {
		s.logger.Error(fmt.Sprintf("session revoke by client %q: %s: %v", client.Name, account, err))
		writeAccountAPIError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !local && n == 0 {
		writeAccountAPIError(w, http.StatusNotFound, "no such account")
		return
	}
	s.logger.Info(fmt.Sprintf("sessions revoked by client %q: %s; %d sessions ended", client.Name, account, n))
	writeAccountAPI(w, http.StatusOK, map[string]interface{}{
		"success": true, "email": account, "sessions": n,
	})
}

// sessionRevoker ends an account's sessions: session.Store.
type sessionRevoker interface {
	RevokeAccount(ctx context.Context, account string) (int64, error)
}

// failureClearer forgets an account's failed sign-ins: auth.Lockout.
type failureClearer interface {
	Clear(ctx context.Context, address string) (bool, error)
}

// LockAccount sets user's locked flag, then ends every session of the account,
// and answers how many it ended.  The flag goes first, so that no sign-in can
// start a session between the two.  `signet user-lock` shares it.
func LockAccount(ctx context.Context, backend *csv.Backend, sessions sessionRevoker, user *csv.User) (int64, error) {
	if !user.HasFlag(csv.FlagLocked) {
		if err := backend.AddFlag(user.Email, csv.FlagLocked); err != nil {
			return 0, fmt.Errorf("setting the locked flag: %w", err)
		}
	}
	n, err := sessions.RevokeAccount(ctx, user.Email)
	if err != nil {
		return 0, fmt.Errorf("locked, but the sessions could not be ended: %w", err)
	}
	return n, nil
}

// UnlockAccount clears user's locked flag and its failed sign-ins, and
// answers whether each was there.  lockout may be nil.  `signet user-unlock`
// shares it.
func UnlockAccount(ctx context.Context, backend *csv.Backend, lockout failureClearer, user *csv.User) (wasLocked, hadFailures bool, err error) {
	if user.HasFlag(csv.FlagLocked) {
		if err := backend.RemoveFlag(user.Email, csv.FlagLocked); err != nil {
			return false, false, fmt.Errorf("clearing the locked flag: %w", err)
		}
		wasLocked = true
	}
	if lockout != nil {
		hadFailures, err = lockout.Clear(ctx, user.Email)
		if err != nil {
			return wasLocked, false, fmt.Errorf("clearing failed sign-ins: %w", err)
		}
	}
	return wasLocked, hadFailures, nil
}
