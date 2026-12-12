package aghub

import (
	"errors"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/identity/identitytest"
)

// What the push channel logs of a store error carries no AID (DLV-W-17).
func TestRedactAIDs(t *testing.T) {
	c, err := identitytest.Agent()
	if err != nil {
		t.Fatal(err)
	}
	aid := c.AID()
	for _, msg := range []string{
		"mailbox of " + aid + " is gone",
		"agent " + aid + ": locked",
		"(" + aid + ")",
		aid + "," + aid,
	} {
		got := redactAIDs(errors.New(msg))
		if strings.Contains(got, aid) || !strings.Contains(got, "<aid>") {
			t.Errorf("%q logged as %q", msg, got)
		}
	}
	if redactAIDs(nil) != "" || redactAIDs(errors.New("database is locked")) != "database is locked" {
		t.Error("an error without an AID changed")
	}
}
