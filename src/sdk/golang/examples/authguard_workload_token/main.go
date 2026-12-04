// A workload owns one token provider; never print credentials or bearer tokens.
package main

import (
	"authguard/sdk/golang/pkg/sdk"
	"context"
	"fmt"
)

func main() {
	client, err := sdk.NewAuthguardAuthnClientFromEnv()
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	first, err := client.AccessToken(ctx)
	if err != nil {
		panic(err)
	}
	cached, err := client.AccessToken(ctx)
	if err != nil || cached != first {
		panic("Authguard cache check failed")
	}
	client.InvalidateAccessToken(first)
	next, err := client.AccessToken(ctx)
	if err != nil || next == first {
		panic("Authguard refresh check failed")
	}
	client.InvalidateAccessToken(first)
	cached, err = client.AccessToken(ctx)
	if err != nil || cached != next {
		panic("Authguard conditional invalidation failed")
	}
	fmt.Println("AUTHGUARD_SDK_OK go")
}
