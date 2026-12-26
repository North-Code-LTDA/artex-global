package server

import (
	"net/http"
	"strconv"
)

func (s *Server) campaignFindings(w http.ResponseWriter, r *http.Request) {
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
	c, err := pg.GetCampaign(cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "campaign not found")
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT id, COALESCE(task_id,0), COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(status,''), COALESCE(verification_status,'unverified'), COALESCE(campaign_id,0), COALESCE(program_id,0), COALESCE(fp_endpoint,'')
FROM findings WHERE campaign_id=$1 ORDER BY id DESC LIMIT $2`, cid, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, taskID, campID, progID int64
		var name, vclass, sev, status, vstatus, endpoint string
		if err := rows.Scan(&id, &taskID, &name, &vclass, &sev, &status, &vstatus, &campID, &progID, &endpoint); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, map[string]any{"id": id, "task_id": taskID, "name": name, "vulnclass": vclass,
			"severity": sev, "status": status, "verification_status": vstatus, "campaign_id": campID,
			"program_id": progID, "endpoint": endpoint})
	}
	if err := rows.Err(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"campaign_id": cid, "findings": out, "total": len(out)})
}

func (s *Server) campaignTasks(w http.ResponseWriter, r *http.Request) {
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
	c, err := pg.GetCampaign(cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "campaign not found")
		return
	}
	items, err := pg.ListTasksByCampaign(cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"campaign_id": cid, "tasks": items, "total": len(items)})
}

func (s *Server) programFindings(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	p, err := pg.GetProgram(pid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "program not found")
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT id, COALESCE(task_id,0), COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(status,''), COALESCE(verification_status,'unverified'), COALESCE(campaign_id,0), COALESCE(program_id,0), COALESCE(fp_endpoint,'')
FROM findings WHERE program_id=$1 ORDER BY id DESC LIMIT $2`, pid, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, taskID, campID, progID int64
		var name, vclass, sev, status, vstatus, endpoint string
		if err := rows.Scan(&id, &taskID, &name, &vclass, &sev, &status, &vstatus, &campID, &progID, &endpoint); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out = append(out, map[string]any{"id": id, "task_id": taskID, "name": name, "vulnclass": vclass,
			"severity": sev, "status": status, "verification_status": vstatus, "campaign_id": campID,
			"program_id": progID, "endpoint": endpoint})
	}
	if err := rows.Err(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"program_id": pid, "findings": out, "total": len(out)})
}
