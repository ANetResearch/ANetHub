package federation

import (
	"os"
	"path/filepath"
	"testing"
)

// "peers" in federation.json is a static table or the string "roster"
// (connectivity v2, 3.4.6); any other string is refused, and a written
// configuration reads back the same.
func TestPeersRosterConfig(t *testing.T) {
	for _, tc := range []struct {
		json   string
		roster bool
		peers  int
		ok     bool
	}{
		{`{"delivery":"allowlist","peers":"roster"}`, true, 0, true},
		{`{"delivery":"allowlist","peers":[{"aid":"a","endpoint":"https://a.example"}]}`, false, 1, true},
		{`{"delivery":"allowlist"}`, false, 0, true},
		{`{"delivery":"allowlist","peers":"everyone"}`, false, 0, false},
		{`{"delivery":"allowlist","peers":7}`, false, 0, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "federation.json"), []byte(tc.json), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(dir)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v", tc.json, err)
			continue
		}
		if !tc.ok {
			continue
		}
		if cfg.RosterPeers != tc.roster || len(cfg.Peers) != tc.peers {
			t.Errorf("%s: roster %v, %d peers", tc.json, cfg.RosterPeers, len(cfg.Peers))
		}
		if tc.roster && !cfg.WitnessEnabled() {
			t.Errorf("%s: witnessing is off in roster mode", tc.json)
		}
	}
}
