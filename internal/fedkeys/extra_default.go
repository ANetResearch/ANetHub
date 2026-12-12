//go:build !netbench

package fedkeys

// extra is empty in a release build: only the production keys are
// compiled.
var extra = []string{}
