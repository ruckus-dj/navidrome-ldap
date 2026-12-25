package server

import (
	"errors"

	"github.com/navidrome/navidrome/conf"
	"github.com/navidrome/navidrome/db"
	"github.com/navidrome/navidrome/db/sqlb"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/persistence"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("LDAP liveness check", func() {
	var (
		ds    model.DataStore
		users model.UserRepository
	)
	BeforeEach(func() { ds = persistence.New(db.Db()); users = ds.User() })
	seedLDAPUser := func(id, username string) {
		Expect(users.Put(GinkgoT().Context(), &model.User{ID: id, UserName: username, AuthType: model.AuthTypeLDAP})).To(Succeed())
	}
	epoch := func(id string) int {
		u, err := users.Get(GinkgoT().Context(), id)
		Expect(err).NotTo(HaveOccurred())
		return u.TokenEpoch
	}

	// Helper: load every LDAP-backed user from the store, mirroring
	// the production query in LDAPLivenessCheck.
	loadLDAPUsers := func() model.Users {
		out, err := ds.User().GetAll(GinkgoT().Context(), model.QueryOptions{
			Filters: sqlb.Eq{"auth_type": model.AuthTypeLDAP},
		})
		Expect(err).ToNot(HaveOccurred())
		return out
	}

	Context("LDAPLivenessCheck top-level", func() {
		It("is a no-op when LDAP.Host is not configured", func() {
			conf.Update(func(o *conf.Options) {
				o.LDAP.Host = ""
			})
			seedLDAPUser("u1", "alice")

			LDAPLivenessCheck(GinkgoT().Context(), ds)

			Expect(epoch("u1")).To(Equal(0))
		})

		It("aborts the run on dial failure without revoking anything", func() {
			conf.Update(func(o *conf.Options) {
				o.LDAP.Host = "ldap://invalid-host-that-does-not-resolve:389"
			})
			seedLDAPUser("u1", "alice")

			LDAPLivenessCheck(GinkgoT().Context(), ds)

			Expect(epoch("u1")).To(Equal(0))
		})
	})

	Context("runLDAPLivenessCheck core loop", func() {
		It("revokes sessions for users the directory reports missing", func() {
			seedLDAPUser("u-missing", "ghost")
			seedLDAPUser("u-active", "alive")

			probe := func(name string) (bool, string, error) {
				if name == "ghost" {
					return false, "missing", nil
				}
				return true, "", nil
			}
			runLDAPLivenessCheck(GinkgoT().Context(), ds, probe, nil, loadLDAPUsers())

			Expect(epoch("u-missing")).To(Equal(1))
			Expect(epoch("u-active")).To(Equal(0))
		})

		It("revokes sessions for users matched by DisabledFilter", func() {
			seedLDAPUser("u-disabled", "fired")

			probe := func(name string) (bool, string, error) {
				return false, "disabled", nil
			}
			runLDAPLivenessCheck(GinkgoT().Context(), ds, probe, nil, loadLDAPUsers())

			Expect(epoch("u-disabled")).To(Equal(1))
		})

		It("does not revoke when the probe returns a transient error", func() {
			seedLDAPUser("u-flaky", "flaky")

			probe := func(name string) (bool, string, error) {
				return false, "", errors.New("transient ldap search failure")
			}
			runLDAPLivenessCheck(GinkgoT().Context(), ds, probe, nil, loadLDAPUsers())

			Expect(epoch("u-flaky")).To(Equal(0))
		})

		It("ignores non-LDAP users even if they slip through GetAll", func() {
			Expect(users.Put(GinkgoT().Context(), &model.User{
				ID:          "u-local",
				UserName:    "localuser",
				NewPassword: "local-secret",
			})).To(Succeed())

			// Pass every user (LDAP and local) directly, simulating a future
			// caller that forgot to scope by auth_type.
			everyone, err := users.GetAll(GinkgoT().Context())
			Expect(err).ToNot(HaveOccurred())

			// Probe says "missing" for everyone — should still spare the local user.
			probe := func(name string) (bool, string, error) {
				return false, "missing", nil
			}
			runLDAPLivenessCheck(GinkgoT().Context(), ds, probe, nil, everyone)

			Expect(epoch("u-local")).To(Equal(0))
		})

		It("is a no-op when no LDAP users are passed in", func() {
			probeCalls := 0
			probe := func(name string) (bool, string, error) {
				probeCalls++
				return true, "", nil
			}
			runLDAPLivenessCheck(GinkgoT().Context(), ds, probe, nil, nil)

			Expect(probeCalls).To(Equal(0))
		})

	})

	Context("admin recompute", func() {
		alwaysActive := func(name string) (bool, string, error) {
			return true, "", nil
		}

		It("promotes a user added to the admin group", func() {
			seedLDAPUser("u-promote", "promote-me")
			adminProbe := func(name string) (bool, error) { return true, nil }

			runLDAPLivenessCheck(GinkgoT().Context(), ds, alwaysActive, adminProbe, loadLDAPUsers())

			got, err := users.Get(GinkgoT().Context(), "u-promote")
			Expect(err).ToNot(HaveOccurred())
			Expect(got.IsAdmin).To(BeTrue())
		})

		It("demotes a user removed from the admin group", func() {
			Expect(users.Put(GinkgoT().Context(), &model.User{
				ID:       "u-demote",
				UserName: "demote-me",
				AuthType: model.AuthTypeLDAP,
				IsAdmin:  true,
			})).To(Succeed())
			adminProbe := func(name string) (bool, error) { return false, nil }

			runLDAPLivenessCheck(GinkgoT().Context(), ds, alwaysActive, adminProbe, loadLDAPUsers())

			got, err := users.Get(GinkgoT().Context(), "u-demote")
			Expect(err).ToNot(HaveOccurred())
			Expect(got.IsAdmin).To(BeFalse())
		})

		It("preserves IsAdmin when the admin probe returns an error", func() {
			Expect(users.Put(GinkgoT().Context(), &model.User{
				ID:       "u-flaky-admin",
				UserName: "flakyadmin",
				AuthType: model.AuthTypeLDAP,
				IsAdmin:  true,
			})).To(Succeed())
			adminProbe := func(name string) (bool, error) {
				return false, errors.New("transient ldap admin lookup failure")
			}

			runLDAPLivenessCheck(GinkgoT().Context(), ds, alwaysActive, adminProbe, loadLDAPUsers())

			got, err := users.Get(GinkgoT().Context(), "u-flaky-admin")
			Expect(err).ToNot(HaveOccurred())
			Expect(got.IsAdmin).To(BeTrue())
		})

		It("demotes inactive users that were admin", func() {
			Expect(users.Put(GinkgoT().Context(), &model.User{
				ID:       "u-gone-admin",
				UserName: "gone",
				AuthType: model.AuthTypeLDAP,
				IsAdmin:  true,
			})).To(Succeed())
			missing := func(name string) (bool, string, error) { return false, "missing", nil }
			adminProbe := func(name string) (bool, error) { return false, nil }

			runLDAPLivenessCheck(GinkgoT().Context(), ds, missing, adminProbe, loadLDAPUsers())

			got, err := users.Get(GinkgoT().Context(), "u-gone-admin")
			Expect(err).ToNot(HaveOccurred())
			Expect(got.IsAdmin).To(BeFalse())
			Expect(epoch("u-gone-admin")).To(Equal(1))
		})
	})

	Context("filter helpers", func() {
		BeforeEach(func() {
			conf.Update(func(o *conf.Options) {
				o.LDAP.SearchFilter = "(uid=%s)"
				o.LDAP.DisabledFilter = ""
			})
		})

		Describe("presenceFilter", func() {
			It("substitutes a plain username into SearchFilter", func() {
				Expect(presenceFilter("alice")).To(Equal("(uid=alice)"))
			})

			It("escapes filter metacharacters in the username", func() {
				// ldap.EscapeFilter renders ( ) as \28 \29 (and * as \2a, \\ as \5c, NUL as \00).
				Expect(presenceFilter("al(ice)")).To(Equal(`(uid=al\28ice\29)`))
				Expect(presenceFilter("a*b")).To(Equal(`(uid=a\2ab)`))
			})

			It("respects a custom SearchFilter template", func() {
				conf.Update(func(o *conf.Options) {
					o.LDAP.SearchFilter = "(&(objectClass=person)(sAMAccountName=%s))"
				})
				Expect(presenceFilter("bob")).To(Equal("(&(objectClass=person)(sAMAccountName=bob))"))
			})
		})

		Describe("disabledFilter", func() {
			It("returns empty when DisabledFilter is empty", func() {
				conf.Update(func(o *conf.Options) {
					o.LDAP.DisabledFilter = ""
				})
				Expect(disabledFilter("alice")).To(Equal(""))
			})

			It("ANDs DisabledFilter onto the presence filter when set", func() {
				conf.Update(func(o *conf.Options) {
					o.LDAP.DisabledFilter = "(loginShell=/sbin/nologin)"
				})
				Expect(disabledFilter("alice")).To(Equal("(&(uid=alice)(loginShell=/sbin/nologin))"))
			})

			It("escapes the username inside the AND clause", func() {
				conf.Update(func(o *conf.Options) {
					o.LDAP.DisabledFilter = "(loginShell=/sbin/nologin)"
				})
				Expect(disabledFilter("al(ice)")).To(Equal(`(&(uid=al\28ice\29)(loginShell=/sbin/nologin))`))
			})
		})
	})
})
