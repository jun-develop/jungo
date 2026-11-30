// Command api runs the HTTP API server.
//
// Usage:
//
//	task app-dev
package main

import "jungo/internal/app"

func main() {
	app.NewAPIFx().Run()
}
