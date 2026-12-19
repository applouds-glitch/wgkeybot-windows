// wgkeybot (not upstream).

package xrayconf

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/geodata"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// The provider's geodata section (Xray's geo-file cron and downloader) is
// dropped, in any spelling, as the Happ client drops it; the rest loads.
func TestGeodataSectionDropped(t *testing.T) {
	for _, key := range []string{"geodata", "GeoData"} {
		body := `[{"remarks": "G",
  "inbounds": [{"tag": "socks", "port": 10808, "protocol": "socks"}],
  "outbounds": [{"tag": "direct", "protocol": "freedom"}],
  "` + key + `": {"cron": "@every 1h", "outbound": "direct",
    "assets": [{"url": "https://cdn.panel.example/geosite.dat", "file": "geosite.dat"}]}}]`
		// As delivered, Xray's loader takes it: a geodata app.
		var raw []map[string]any
		if err := json.Unmarshal([]byte(body), &raw); err != nil {
			t.Fatal(err)
		}
		cfg0, _ := json.Marshal(raw[0])
		pb0, err := serial.LoadJSONConfig(strings.NewReader(string(cfg0)))
		if err != nil {
			t.Fatal(err)
		}
		if !hasGeodataApp(t, pb0) {
			t.Fatalf("%s: Xray built no geodata app from the provider's config", key)
		}

		res := Prepare([]byte(body), 0, Options{MTU: 1500})
		if res.Error != "" {
			t.Fatal(res.Error)
		}
		if strings.Contains(strings.ToLower(res.Config), "geodata") || strings.Contains(res.Config, "cdn.panel.example") {
			t.Fatalf("%s: the geodata section is still there", key)
		}
		pb, err := serial.LoadJSONConfig(strings.NewReader(res.Config))
		if err != nil {
			t.Fatalf("Xray refuses the config: %v", err)
		}
		if hasGeodataApp(t, pb) {
			t.Fatalf("%s: a geodata app", key)
		}
		inst, err := core.New(pb)
		if err != nil {
			t.Fatalf("core.New: %v", err)
		}
		inst.Close()
	}
}

func hasGeodataApp(t *testing.T, pb *core.Config) bool {
	t.Helper()
	for _, app := range pb.App {
		m, err := app.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := m.(*geodata.Config); ok {
			return true
		}
	}
	return false
}
