package laravelapn_test

import (
	"fmt"
	"strings"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-apn/laravelapn"
)

func ExampleNew() {
	pkg := laravelapn.New()
	route, err := laravelapn.SingleRoute(strings.Repeat("ab", 32))
	if err != nil {
		panic(err)
	}
	_ = laravel.Options{
		Packages: []laravel.Package{pkg},
	}
	fmt.Println(laravelapn.Channel.Name(), len(route.DeviceTokens()))
	// Output: apn 1
}
