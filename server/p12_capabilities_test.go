package server

import (
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestP12NetworkSessionsCapabilityDefaultsAndOverrides(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles); err != nil {
		t.Fatal(err)
	}
	f.s.applyCapabilityHooks()
	jwt, err := signJWT(f.s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rec, out := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, jwt)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET capabilities status=%d body=%s", rec.Code, rec.Body.String())
	}
	profiles := out["profiles"].(map[string]any)
	feat := func(mode, key string) any {
		return profiles[mode].(map[string]any)["features"].(map[string]any)[key]
	}
	if feat("pentest", "network_sessions") != true || feat("redteam", "network_sessions") != true {
		t.Fatalf("network_sessions must default true in pentest/redteam: %v", profiles)
	}
	if feat("bounty", "network_sessions") != false {
		t.Fatalf("network_sessions must default false in bounty: %v", profiles["bounty"])
	}
	if feat("pentest", "raw_sockets") != false {
		t.Fatalf("raw_sockets must remain explicit opt-in: %v", profiles["pentest"])
	}
	limits := profiles["pentest"].(map[string]any)["limits"].(map[string]any)
	if limits["network_session_max_active"].(float64) != 8 || limits["network_session_max_ttl_sec"].(float64) != 3600 {
		t.Fatalf("network session default limits wrong: %v", limits)
	}
	// Enabling network_sessions in bounty is rejected (proxy-only).
	recBad, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"bounty": map[string]any{"features": map[string]any{"network_sessions": true}}},
	}, jwt)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("bounty network_sessions enable status=%d want 400 body=%s", recBad.Code, recBad.Body.String())
	}
	// Per-mode limits are configurable and bounds-checked.
	recPut, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"limits": map[string]any{
			"network_session_max_active": 12, "network_session_max_ttl_sec": 1800,
		}}},
	}, jwt)
	if recPut.Code != http.StatusOK {
		t.Fatalf("PUT network limits status=%d body=%s", recPut.Code, recPut.Body.String())
	}
	_, out2 := p8Do(t, f, http.MethodGet, "/api/capabilities", nil, jwt)
	pl := out2["profiles"].(map[string]any)["pentest"].(map[string]any)["limits"].(map[string]any)
	if pl["network_session_max_active"].(float64) != 12 || pl["network_session_max_ttl_sec"].(float64) != 1800 {
		t.Fatalf("network limits not applied: %v", pl)
	}
	recRange, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"limits": map[string]any{
			"network_session_max_ttl_sec": 99999,
		}}},
	}, jwt)
	if recRange.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range network ttl status=%d want 400", recRange.Code)
	}
	recRange2, _ := p8Do(t, f, http.MethodPut, "/api/capabilities", map[string]any{
		"profiles": map[string]any{"pentest": map[string]any{"limits": map[string]any{
			"network_session_max_active": 17,
		}}},
	}, jwt)
	if recRange2.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range network max_active status=%d want 400", recRange2.Code)
	}
	// Kill switch disables feature/value.
	_ = f.pg.SetBool(settingEgressKillSwitch, true)
	t.Cleanup(func() { _ = f.pg.SetBool(settingEgressKillSwitch, false) })
	val, origin := f.s.capabilityFeatureValue(CapFeatureNetworkSessions, db.EngagementModePentest)
	if val || origin != "kill_switch" {
		t.Fatalf("network_sessions under kill switch: val=%v origin=%q", val, origin)
	}
}
