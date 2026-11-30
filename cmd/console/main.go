// Command console executes registered CLI commands.
//
// Usage:
//
//	task console CMD="health:check"
//	task console CMD="db:migrate"
//	task console CMD="health:check --verbose"   (also print app logs and executed SQL)
//	task console CMD="health:check --debug"     (print every log, Fx events included)
package main

import "jungo/internal/app"

func main() {
	app.NewConsoleFx().Run()
}
