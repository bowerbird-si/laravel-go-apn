package apn_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"strings"

	apn "github.com/bowerbird-si/laravel-go-apn"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	signer, err := apn.NewSignerFromPKCS8DER(der, "EXAMPLEKEY", "EXAMPLETEAM")
	if err != nil {
		panic(err)
	}
	cache, err := apn.NewTokenCache(signer)
	if err != nil {
		panic(err)
	}
	jwt, err := cache.Token()
	if err != nil {
		panic(err)
	}
	req := apn.NewRequest(apn.NewAlertPayload("Example", "A new message").WithBadge(1))
	if err := req.Validate(); err != nil {
		panic(err)
	}
	endpoint, err := apn.DeviceEndpoint(apn.EnvironmentSandbox, strings.Repeat("ab", 32))
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.Count(jwt, "."), strings.HasPrefix(endpoint, "https://api.sandbox.push.apple.com/3/device/"))
	// Output: 2 true
}
