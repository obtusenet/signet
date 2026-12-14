// Copyright (c) 2026 Obtuse Networking LLC
// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"strings"

	"github.com/obtusenet/signet/internal/auth"
)

// startLDAP turns on the LDAP client when the settings say so, and warns of
// passwords that would travel in clear or to an unchecked server.  It runs at
// startup and on every reload.  A client that cannot be set up (an unreadable
// file) leaves LDAP sign-ins failing closed, and says why each time.
func (s *Server) startLDAP() {
	if !s.cfg.LDAP.Enabled {
		return
	}
	for _, w := range s.cfg.LDAPWarnings() {
		s.logger.Warn(w)
	}
	src, err := auth.NewLDAPSource(s.cfg.LDAP)
	if err != nil {
		s.logger.Error(fmt.Sprintf("LDAP cannot be used: %v", err))
		src = auth.BrokenLDAPSource(err)
	} else {
		search := "anonymously"
		if s.cfg.LDAP.BindDN != "" {
			search = "as " + s.cfg.LDAP.BindDN
		}
		s.logger.Info(fmt.Sprintf("LDAP on for names users.csv lacks: %s, searching %s under %s, groups from %s",
			strings.Join(s.cfg.LDAP.Servers, ", "), search, s.cfg.LDAP.BaseDN, s.cfg.LDAP.Groups.Source))
	}
	s.passwordAuth.SetLDAP(src)
}
