package server

import (
	"context"
	"fmt"

	"github.com/go-ldap/ldap/v3"
	"github.com/navidrome/navidrome/conf"
	"github.com/navidrome/navidrome/db/sqlb"
	"github.com/navidrome/navidrome/log"
	"github.com/navidrome/navidrome/model"
)

// livenessProbe answers "is this LDAP user still active in the
// directory?" for a given username. The reason describes which negative
// case applied: "missing" if the directory has no entry for the user,
// "disabled" if the entry exists but matched DisabledFilter. err
// indicates a transient failure — callers must NOT treat this as a
// signal to revoke.
type livenessProbe func(userName string) (active bool, reason string, err error)

// adminProbeFn answers "should this LDAP user be a Navidrome admin?"
// based on AdminGroup/AdminFilter configuration. nil indicates that no
// admin policy is configured and the sweep should leave IsAdmin alone.
// A non-nil error indicates a transient lookup failure — callers MUST
// preserve the existing IsAdmin rather than demote.
type adminProbeFn func(userName string) (isAdmin bool, err error)

// LDAPLivenessCheck reconciles directory membership and admin status for LDAP users.
func LDAPLivenessCheck(ctx context.Context, ds model.DataStore) {
	if conf.Server().LDAP.Host == "" {
		return
	}

	// Load LDAP-backed users before dialing so we don't burn a TCP+TLS
	// handshake + bind on every tick when there's nothing to reconcile
	// (just-after-rollout, mostly-local installs that enabled the feature
	// speculatively, etc.).
	users, err := ds.User().GetAll(ctx, model.QueryOptions{
		Filters: sqlb.Eq{"auth_type": model.AuthTypeLDAP},
	})
	if err != nil {
		log.Error(ctx, "LDAP liveness: failed to load LDAP users", err)
		return
	}
	if len(users) == 0 {
		return
	}

	runtime := getLDAPRuntime()
	l := ldapSweepSearcher(func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		searchCtx, cancel := context.WithTimeout(ctx, runtime.settings.timeout)
		defer cancel()
		return runtime.serviceSearch(searchCtx, req)
	})
	var adminProbe adminProbeFn
	if adminCheckEnabled() {
		adminProbe = func(userName string) (bool, error) {
			return ldapAdminCheck(l, userName)
		}
	}
	runLDAPLivenessCheck(ctx, ds, ldapProbe(l), adminProbe, users)
}

type ldapSweepSearcher func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (s ldapSweepSearcher) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s(req)
}

func runLDAPLivenessCheck(ctx context.Context, ds model.DataStore, probe livenessProbe, adminProbe adminProbeFn, users model.Users) {
	if len(users) == 0 {
		return
	}

	checked := 0
	revoked := 0
	adminChanged := 0
	for _, u := range users {
		if ctx.Err() != nil {
			return
		}
		if !u.IsLDAP() {
			continue
		}
		active, reason, err := probe(u.UserName)
		if err != nil {
			log.Warn(ctx, "LDAP liveness: probe failed; skipping user", "user", u.UserName, err)
			continue
		}
		checked++

		if !active {
			if err := ds.User().ClearPassword(ctx, u.ID); err != nil {
				log.Error(ctx, "LDAP liveness: failed to revoke sessions", "user", u.UserName, "reason", reason, err)
			} else {
				revoked++
			}
		}

		if adminProbe != nil {
			var newIsAdmin bool
			var adminErr error
			if active {
				newIsAdmin, adminErr = adminProbe(u.UserName)
			}
			if adminErr != nil {
				log.Warn(ctx, "LDAP liveness: admin probe failed; preserving IsAdmin", "user", u.UserName, adminErr)
			} else if u.IsAdmin != newIsAdmin {
				if err := ds.User().UpdateLDAPAdmin(ctx, u.ID, newIsAdmin); err != nil {
					log.Error(ctx, "LDAP liveness: failed to persist IsAdmin change", "user", u.UserName, err)
				} else {
					adminChanged++
					log.Info(ctx, "LDAP liveness: updated IsAdmin from directory",
						"user", u.UserName, "isAdmin", newIsAdmin)
				}
			}
		}
	}
	log.Debug(ctx, "LDAP liveness: run complete",
		"users", len(users), "checked", checked, "revoked", revoked, "adminChanged", adminChanged)
}

// presenceFilter builds the "does this user exist?" LDAP filter by
// substituting the escaped username into the configured SearchFilter
// template (e.g. "(uid=%s)"). The username is run through
// ldap.EscapeFilter to neutralize filter metacharacters before
// substitution.
func presenceFilter(userName string) string {
	return fmt.Sprintf(conf.Server().LDAP.SearchFilter, ldap.EscapeFilter(userName))
}

// disabledFilter builds the "is this user disabled?" LDAP filter by
// AND-ing the configured DisabledFilter clause onto the presence
// filter for the given username. Returns "" when DisabledFilter is
// empty — the caller should skip the disabled-check search in that
// case.
func disabledFilter(userName string) string {
	df := conf.Server().LDAP.DisabledFilter
	if df == "" {
		return ""
	}
	return "(&" + presenceFilter(userName) + df + ")"
}

// ldapProbe builds a livenessProbe that consults the given LDAP
// connection. The connection must already be bound as the service
// account.
func ldapProbe(l ldapSearcher) livenessProbe {
	return func(userName string) (active bool, reason string, err error) {
		base := conf.Server().LDAP.Base
		userFilter := presenceFilter(userName)

		// Does the user exist in the directory at all?
		sr, err := l.Search(ldap.NewSearchRequest(
			base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
			userFilter, []string{"dn"}, nil,
		))
		if err != nil {
			return false, "", err
		}
		if len(sr.Entries) == 0 {
			return false, "missing", nil
		}

		// User exists. If DisabledFilter is set, check whether they match it.
		// Don't penalize the user for a transient search error here:
		// assume active and reconcile on the next tick rather than
		// revoking based on a flaky directory response.
		if df := disabledFilter(userName); df != "" {
			sr2, searchErr := l.Search(ldap.NewSearchRequest(
				base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
				df, []string{"dn"}, nil,
			))
			if searchErr == nil && len(sr2.Entries) > 0 {
				return false, "disabled", nil
			}
		}

		return true, "", nil
	}
}
