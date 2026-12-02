package connlink

import (
	"encoding/json"
	"os"
	"testing"
)

// The import dialog fills itself from the clipboard only with a link of ours:
// a bare string that passes for a token may be anything — a password, a code.
func TestPrefillCandidate(t *testing.T) {
	raw, err := os.ReadFile("testdata/python-connection-link.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]string
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		fixture["link"],
		"https://" + ServiceHost + "/open/" + shortToken,
		"  wgkeybot://config?token=" + shortToken + "\n",
	} {
		if !PrefillCandidate(text) {
			t.Errorf("%.60q: not filled in", text)
		}
	}
	for _, text := range []string{
		shortToken,               // a bare token: may be a password
		"correct-horse-battery9", // a password passes for a token
		"https://t.me/wg_key_bot?start=" + shortToken,
		"https://github.com/wgkeybot/windows/releases",
		"wgkeybot://config?data=broken",
		"",
		"просто текст",
	} {
		if PrefillCandidate(text) {
			t.Errorf("%.60q: filled in", text)
		}
	}
}
