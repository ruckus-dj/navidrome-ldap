package cmd

import (
	"github.com/navidrome/navidrome/model"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("validateUserEdit", func() {
	It("rejects password prompts and email changes only for LDAP users", func() {
		user := &model.User{Email: "directory@example.com", AuthType: model.AuthTypeLDAP}
		Expect(validateUserEdit(user, true, "", false)).To(MatchError("LDAP user password is managed by the directory"))
		Expect(validateUserEdit(user, false, "new@example.com", false)).To(MatchError("LDAP user email is managed by the directory"))
		Expect(validateUserEdit(user, false, "", true)).To(MatchError("LDAP user email is managed by the directory"))
		Expect(validateUserEdit(user, false, user.Email, false)).To(Succeed())
		Expect(validateUserEdit(&model.User{}, true, "new@example.com", false)).To(Succeed())
	})
})
