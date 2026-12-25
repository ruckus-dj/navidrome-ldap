package subsonic

import (
	"crypto/md5"
	"fmt"
	"net/http/httptest"
	"strings"

	"github.com/navidrome/navidrome/db"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/model/request"
	"github.com/navidrome/navidrome/persistence"
	"github.com/navidrome/navidrome/persistence/persistencetest"
	"github.com/navidrome/navidrome/server/internal/ldaptest"
	. "github.com/onsi/ginkgo/v2"
)

var _ = It("supports legacy LDAP passwords but not tokens", func() {
	t := GinkgoT()
	binds := ldaptest.Serve(t)

	token := func(password string) string {
		return fmt.Sprintf("t=%x", md5.Sum([]byte(password+"salt")))
	}
	for _, tc := range []struct {
		name     string
		params   []string
		accepted bool
		binds    int32
		newUser  bool
	}{
		{"directory password", []string{"p=directory-secret"}, true, 2, false},
		{"encoded directory password", []string{fmt.Sprintf("p=enc:%x", []byte("directory-secret"))}, true, 1, false},
		{"first directory login", []string{"p=directory-secret"}, true, 1, true},
		{"wrong directory password", []string{"p=wrong"}, false, 1, false},
		{"empty password", []string{"p="}, false, 0, false},
		{"empty encoded password", []string{"p=enc:"}, false, 0, false},
		{"directory token", []string{token("directory-secret"), "s=salt"}, false, 0, false},
		{"empty password token", []string{token(""), "s=salt"}, false, 0, false},
	} {
		By(tc.name)
		{
			persistencetest.Reset()
			ds := persistence.New(db.Db())
			if !tc.newUser {
				if err := ds.User().Put(t.Context(), &model.User{
					ID: "ldap-id", UserName: "ldapper", AuthType: model.AuthTypeLDAP,
				}); err != nil {
					t.Fatal(err)
				}
			}
			before := binds.Load()
			w := httptest.NewRecorder()
			next := &mockHandler{}
			authenticate(ds)(next).ServeHTTP(w, newGetRequest(append([]string{"u=ldapper"}, tc.params...)...))
			if next.called != tc.accepted {
				t.Fatalf("accepted=%v, expected %v: %s", next.called, tc.accepted, w.Body.String())
			}
			if tc.accepted {
				user, _ := request.UserFrom(next.req.Context())
				if !user.IsLDAP() || user.UserName != "ldapper" || user.Password != "" {
					t.Fatal("expected authenticated LDAP user without a stored password")
				}
				stored, err := ds.User().FindByUsernameWithPassword(t.Context(), "ldapper")
				if err != nil || stored.Password != "" || stored.NewPassword != "" {
					t.Fatal("directory password must not be persisted")
				}
			} else if !strings.Contains(w.Body.String(), `code="40"`) {
				t.Fatalf("expected authentication failure: %s", w.Body.String())
			}
			if got := binds.Load() - before; got != tc.binds {
				t.Fatalf("expected %d LDAP binds, got %d", tc.binds, got)
			}
		}
	}
})
