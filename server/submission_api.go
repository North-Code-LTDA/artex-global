package server

import (
	"errors"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) listCampaignSubmissions(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := pg.GetCampaign(cid); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	list, err := pg.ListCampaignSubmissions(r.Context(), cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeP5JSON(w, 200, map[string]any{"submissions": list, "total": len(list)})
}

func (s *Server) listFindingSubmissionAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if f, err := pg.GetFinding(fid); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	list, err := pg.ListSubmissionAudit(r.Context(), fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeP5JSON(w, 200, map[string]any{"audit": list, "total": len(list)})
}

func (s *Server) listSubmissionAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := pg.GetSubmission(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeErr(w, 404, "submission not found")
			return
		}
		writeCampaignDBErr(w, err)
		return
	}
	list, err := pg.ListSubmissionAuditForSubmission(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeP5JSON(w, 200, map[string]any{"audit": list, "total": len(list)})
}
