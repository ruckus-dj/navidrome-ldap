package ldaptest

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/navidrome/navidrome/conf"
)

// Serve exercises the real LDAP client with a minimal directory:
// service bind, user search, and a user bind that checks the submitted password.
func Serve(t interface {
	Helper()
	Context() context.Context
	Fatal(...any)
	Cleanup(func())
}) *atomic.Int32 {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var binds atomic.Int32
	done := make(chan struct{})
	var mu sync.Mutex
	active := make(map[net.Conn]struct{})
	var handlers sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		mu.Lock()
		for conn := range active {
			_ = conn.Close()
		}
		mu.Unlock()
		handlers.Wait()
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			active[conn] = struct{}{}
			handlers.Add(1)
			mu.Unlock()
			go func(conn net.Conn) {
				defer handlers.Done()
				defer func() {
					mu.Lock()
					delete(active, conn)
					mu.Unlock()
				}()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				write := func(id int64, op *ber.Packet) {
					packet := ber.NewSequence("LDAP message")
					packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "ID"))
					packet.AppendChild(op)
					_, _ = conn.Write(packet.Bytes())
				}
				result := func(id int64, tag ber.Tag, code int) {
					op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Result")
					op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "Code"))
					op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "DN"))
					op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Message"))
					write(id, op)
				}
				for {
					packet, err := ber.ReadPacket(conn)
					if err != nil {
						return
					}
					id := packet.Children[0].Value.(int64)
					op := packet.Children[1]
					switch int(op.Tag) {
					case ldap.ApplicationBindRequest:
						binds.Add(1)
						dn := op.Children[1].Value.(string)
						password := op.Children[2].Data.String()
						code := ldap.LDAPResultInvalidCredentials
						if (dn == "cn=service" && password == "service-secret") ||
							(dn == "uid=ldapper,dc=test" && password == "directory-secret") {
							code = ldap.LDAPResultSuccess
						}
						result(id, ldap.ApplicationBindResponse, code)
					case ldap.ApplicationSearchRequest:
						entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "Entry")
						entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=ldapper,dc=test", "DN"))
						entry.AppendChild(ber.NewSequence("Attributes"))
						write(id, entry)
						result(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
					default:
						return
					}
				}
			}(conn)
		}
	}()
	conf.Update(func(o *conf.Options) {
		o.LDAP.Host = "ldap://" + listener.Addr().String()
		o.LDAP.BindDN = "cn=service"
		o.LDAP.BindPassword = "service-secret"
		o.LDAP.Base = "dc=test"
		o.LDAP.SearchFilter = "(uid=%s)"
		o.LDAP.AdminGroup = ""
		o.LDAP.AdminFilter = ""
	})
	return &binds
}
