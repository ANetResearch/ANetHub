package fedkeys

import (
	"testing"

	"github.com/ANetResearch/ANetCore/fedroster"
)

// The compiled keys decode and stay within the limit fedroster applies;
// a release build compiles no test key.
func TestCompiledKeys(t *testing.T) {
	keys := Keys()
	if len(keys) > fedroster.MaxCompiledKeys {
		t.Fatalf("%d compiled keys, at most %d", len(keys), fedroster.MaxCompiledKeys)
	}
	if len(extra) != 0 && !netbenchBuild {
		t.Fatal("a build without the netbench tag compiles an extra key")
	}
}
