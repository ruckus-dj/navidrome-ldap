package jellyfin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/navidrome/navidrome/core/auth"
	"github.com/navidrome/navidrome/db"
	"github.com/navidrome/navidrome/persistence"
	"github.com/navidrome/navidrome/server/internal/ldaptest"
	"github.com/navidrome/navidrome/server/jellyfin/dto"
	. "github.com/onsi/ginkgo/v2"
	"github.com/stretchr/testify/require"
)

var _ = It("authenticates Jellyfin using LDAP", func() {
	t := GinkgoT()
	// Given
	binds := ldaptest.Serve(t)

	ds := persistence.New(db.Db())
	auth.Init(t.Context(), ds)
	api := &Router{ds: ds}
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/Users/AuthenticateByName", strings.NewReader(`{"Username":"ldapper","Pw":"directory-secret"}`))

	// When
	api.authenticateByName(w, r)

	// Then
	require.Equal(t, http.StatusOK, w.Code)
	var result dto.AuthenticationResult
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, "ldapper", result.User.Name)
	require.NotEmpty(t, result.AccessToken)
	require.Equal(t, int32(2), binds.Load())

	user, err := ds.User().FindByUsernameWithPassword(t.Context(), "ldapper")
	require.NoError(t, err)
	require.True(t, user.IsLDAP())
	require.Empty(t, user.Password)
})
