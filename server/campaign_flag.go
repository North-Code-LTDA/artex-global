package server

import (
	"errors"
	"net/http"
)

const settingCampaignEnabled = "campaign_enabled"

// initCampaignFlag loads the persisted campaign_enabled flag into the
// lock-free atomic cache on server boot. Any missing key, invalid value, nil
// database, or read error fails closed (false).
func (s *Server) initCampaignFlag() {
	enabled := false
	if s.m != nil && s.m.pg != nil {
		v, ok, err := s.m.pg.GetSetting(settingCampaignEnabled)
		if err == nil && ok && (v == "true" || v == "1") {
			enabled = true
		}
	}
	s.campaignEnabledFlag.Store(enabled)
}

// campaignEnabled returns the cached state of the campaign_enabled feature flag.
func (s *Server) campaignEnabled() bool {
	return s.campaignEnabledFlag.Load()
}

// setCampaignEnabled persists campaign_enabled in settings and updates the
// in-memory atomic cache only after persistence succeeds.
func (s *Server) setCampaignEnabled(on bool) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	if err := s.m.pg.SetBool(settingCampaignEnabled, on); err != nil {
		return err
	}
	s.campaignEnabledFlag.Store(on)
	return nil
}

// requireCampaignEnabled enforces the fail-closed feature flag gate for
// campaign routes. When disabled it responds with 404 {"error":"not found"}
// before any query or body parsing runs.
func (s *Server) requireCampaignEnabled(w http.ResponseWriter, r *http.Request) bool {
	if !s.campaignEnabled() {
		writeErr(w, http.StatusNotFound, "not found")
		return false
	}
	return true
}
