package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/recon"
)

const maxReconMultipartOverhead = 1 << 20

type reconImportRequest struct {
	SourceType string
	Content    []byte
	Filename   string
	BaseURL    string
	Endpoint   string
	Preview    bool
}

type reconPlannedItem struct {
	Item        recon.ParsedItem
	Sanitized   recon.ParsedItem
	InScope     bool
	ScopeReason string
	Existing    bool
}

type reconPlan struct {
	Result       *recon.Result
	SourceType   string
	Filename     string
	Bytes        int
	Items        []reconPlannedItem
	Invalid      []recon.InvalidItem
	Policy       *egress.Policy
	ScopeError   string
	ExistingKeys map[string]bool
}

func (s *Server) requireReconEnabled(w http.ResponseWriter, r *http.Request) bool {
	if !s.campaignEnabled() || !s.reconIngestEnabledBool() {
		writeErr(w, http.StatusForbidden, "recon ingest is disabled")
		return false
	}
	return true
}

func (s *Server) reconTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return 0, false
	}
	task, err := s.m.pg.GetTask(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return 0, false
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return 0, false
	}
	return id, true
}

func decodeReconRequest(w http.ResponseWriter, r *http.Request) (*reconImportRequest, int, error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	previewQuery := r.URL.Query().Get("preview") == "1" || strings.EqualFold(r.URL.Query().Get("preview"), "true")
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, int64(recon.MaxBytes)+maxReconMultipartOverhead)
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, http.StatusRequestEntityTooLarge, recon.ErrTooLarge
			}
			return nil, http.StatusBadRequest, fmt.Errorf("invalid multipart upload: %w", err)
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll() //nolint:errcheck
		}
		req := &reconImportRequest{
			SourceType: strings.TrimSpace(r.FormValue("source_type")),
			BaseURL:    strings.TrimSpace(r.FormValue("base_url")),
			Endpoint:   strings.TrimSpace(r.FormValue("endpoint")),
			Filename:   strings.TrimSpace(r.FormValue("filename")),
			Preview:    previewQuery || truthy(r.FormValue("preview")),
		}
		if req.SourceType == "" {
			req.SourceType = "text"
		}
		if len(req.BaseURL) > 2048 || len(req.Endpoint) > 2048 {
			return nil, http.StatusBadRequest, errors.New("base_url/endpoint too long")
		}
		if r.MultipartForm != nil {
			if files := r.MultipartForm.File["file"]; len(files) > 0 {
				f, err := files[0].Open()
				if err != nil {
					return nil, http.StatusBadRequest, err
				}
				defer f.Close()
				data, err := readReconUpload(f)
				if err != nil {
					return nil, http.StatusRequestEntityTooLarge, err
				}
				req.Content = data
				if req.Filename == "" {
					req.Filename = files[0].Filename
				}
			}
		}
		if req.Content == nil {
			req.Content = []byte(r.FormValue("content"))
		}
		return req, 0, nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(recon.MaxBytes)+64*1024)
	var body struct {
		SourceType string `json:"source_type"`
		Content    string `json:"content"`
		Filename   string `json:"filename"`
		BaseURL    string `json:"base_url"`
		Endpoint   string `json:"endpoint"`
		Preview    bool   `json:"preview"`
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&body); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, http.StatusRequestEntityTooLarge, recon.ErrTooLarge
		}
		return nil, http.StatusBadRequest, fmt.Errorf("invalid JSON: %w", err)
	}
	if len(body.BaseURL) > 2048 || len(body.Endpoint) > 2048 {
		return nil, http.StatusBadRequest, errors.New("base_url/endpoint too long")
	}
	req := &reconImportRequest{
		SourceType: body.SourceType,
		Content:    []byte(body.Content),
		Filename:   body.Filename,
		BaseURL:    body.BaseURL,
		Endpoint:   body.Endpoint,
		Preview:    previewQuery || body.Preview,
	}
	if req.SourceType == "" {
		req.SourceType = "text"
	}
	return req, 0, nil
}

func readReconUpload(f multipart.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, int64(recon.MaxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > recon.MaxBytes {
		return nil, recon.ErrTooLarge
	}
	return data, nil
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func reconParseStatus(err error) int {
	switch {
	case errors.Is(err, recon.ErrTooLarge), errors.Is(err, recon.ErrBinary):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, recon.ErrTooMany):
		return http.StatusUnprocessableEntity
	default:
		return http.StatusBadRequest
	}
}

func sanitizeReconMetadata(meta map[string]any) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]any, len(meta))
	for k, v := range meta {
		key := db.SanitizeVerificationText(k, 60)
		if key == "" {
			continue
		}
		out[key] = sanitizeReconValue(v)
	}
	return out
}

func sanitizeReconValue(v any) any {
	switch t := v.(type) {
	case string:
		return sanitizeUntrustedText(t, 500, false)
	case []string:
		out := make([]string, 0, len(t))
		for _, s := range t {
			out = append(out, sanitizeUntrustedText(s, 200, false))
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, x := range t {
			out = append(out, sanitizeReconValue(x))
		}
		return out
	case map[string]any:
		return sanitizeReconMetadata(t)
	default:
		return v
	}
}

func sanitizeParsedItem(it recon.ParsedItem) recon.ParsedItem {
	// Domain/IP/URL are already strictly validated and canonicalized by recon;
	// credentials and sensitive/query PII are redacted there. Do NOT run generic
	// PII regexes over hosts/URLs (numeric labels can look like card/CPF numbers
	// and redacting them would corrupt the structured target itself).
	it.SourceRef = db.SanitizeVerificationText(it.SourceRef, 120)
	it.Metadata = sanitizeReconMetadata(it.Metadata)
	params := make([]string, 0, len(it.Params))
	for _, p := range it.Params {
		if clean := db.SanitizeVerificationText(p, 64); clean != "" {
			params = append(params, clean)
		}
	}
	it.Params = params
	return it
}

// prepareReconPlan parses, sanitizes, scope-classifies and (when eager is true)
// checks existing target keys. It never writes anything.
func (s *Server) prepareReconPlan(ctx context.Context, taskID int64, req *reconImportRequest, eager bool) (*reconPlan, int, error) {
	res, err := recon.Parse(recon.InputOptions{
		SourceType: req.SourceType,
		Filename:   req.Filename,
		BaseURL:    req.BaseURL,
		Endpoint:   req.Endpoint,
	}, req.Content)
	if err != nil {
		return nil, reconParseStatus(err), err
	}
	plan := &reconPlan{
		Result: res, SourceType: res.SourceType, Filename: db.SanitizeVerificationText(res.Filename, 120), Bytes: res.Bytes,
	}
	for _, inv := range res.Invalid {
		inv.Value = sanitizeUntrustedText(inv.Value, 240, false)
		inv.Reason = sanitizeUntrustedText(inv.Reason, 160, false)
		plan.Invalid = append(plan.Invalid, inv)
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(taskID)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if data != nil {
		plan.Policy = egress.BuildPolicy(data, s.egressResolver)
	} else {
		plan.ScopeError = "no campaign policy/scope available (fail-closed)"
	}
	var keys []string
	resolveCache := map[string][]net.IP{}
	resolveBudget := 64
	resolveCtx := ctx
	cancelResolve := func() {}
	if plan.Policy != nil && plan.Policy.HasIPExclusions() {
		// Bound the whole best-effort DNS pass for the batch (not per-host) so a
		// hostile import cannot multiply resolver timeouts.
		resolveCtx, cancelResolve = context.WithTimeout(ctx, 5*time.Second)
	}
	defer cancelResolve()
	checkScope := func(it recon.ParsedItem) error {
		host := it.TargetHost()
		path, rawURL := it.TargetPathURL()
		if net.ParseIP(host) != nil || plan.Policy == nil || !plan.Policy.HasIPExclusions() {
			return plan.Policy.CheckTargetScope(host, path, rawURL, nil)
		}
		ips, ok := resolveCache[host]
		if !ok && resolveBudget > 0 && resolveCtx.Err() == nil {
			resolveBudget--
			if resolved, err := egress.ResolveHost(resolveCtx, s.egressResolver, host); err == nil {
				ips = resolved
			}
			resolveCache[host] = ips
		}
		return plan.Policy.CheckTargetScopeResolved(host, path, rawURL, ips)
	}
	for _, raw := range res.Items {
		it := sanitizeParsedItem(raw)
		pi := reconPlannedItem{Item: raw, Sanitized: it}
		if plan.Policy == nil {
			pi.InScope = false
			pi.ScopeReason = plan.ScopeError
		} else {
			if err := checkScope(it); err != nil {
				pi.InScope = false
				pi.ScopeReason = err.Error()
			} else {
				pi.InScope = true
				keys = append(keys, raw.DedupKey)
			}
		}
		plan.Items = append(plan.Items, pi)
	}
	if eager && len(keys) > 0 {
		existing, err := s.m.pg.ExistingReconTargetKeys(ctx, taskID, keys)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
		plan.ExistingKeys = existing
		for i := range plan.Items {
			if plan.Items[i].InScope && existing[plan.Items[i].Item.DedupKey] {
				plan.Items[i].Existing = true
			}
		}
	}
	return plan, 0, nil
}

func reconCountsFromPlan(plan *reconPlan) map[string]int {
	counts := map[string]int{
		"new": 0, "duplicate": plan.Result.WithinDuplicates, "out_of_scope": 0,
		"invalid": len(plan.Invalid), "rejected": 0,
	}
	for _, it := range plan.Items {
		switch {
		case !it.InScope:
			counts["out_of_scope"]++
		case it.Existing:
			counts["duplicate"]++
		default:
			counts["new"]++
		}
	}
	counts["total"] = counts["new"] + counts["duplicate"] + counts["out_of_scope"] + counts["invalid"] + counts["rejected"]
	return counts
}

type reconSampleItem struct {
	Kind     string         `json:"kind"`
	Method   string         `json:"method,omitempty"`
	Value    string         `json:"value"`
	Priority int            `json:"priority"`
	Params   []string       `json:"params,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	Source   string         `json:"source_ref,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

func (s *Server) previewReconImport(w http.ResponseWriter, r *http.Request, taskID int64, req *reconImportRequest) {
	plan, status, err := s.prepareReconPlan(r.Context(), taskID, req, true)
	if err != nil {
		writeErr(w, status, db.SanitizeVerificationText(err.Error(), 400))
		return
	}
	counts := reconCountsFromPlan(plan)
	samples := map[string][]reconSampleItem{
		"new": {}, "duplicate": {}, "out_of_scope": {}, "invalid": {},
	}
	const sampleLimit = 50
	for _, it := range plan.Items {
		key := "new"
		reason := ""
		switch {
		case !it.InScope:
			key, reason = "out_of_scope", sanitizeUntrustedText(it.ScopeReason, 240, false)
		case it.Existing:
			key = "duplicate"
		}
		if len(samples[key]) >= sampleLimit {
			continue
		}
		samples[key] = append(samples[key], reconSampleItem{
			Kind: it.Sanitized.Kind, Method: it.Sanitized.Method, Value: it.Sanitized.Value,
			Priority: it.Sanitized.Priority, Params: it.Sanitized.Params, Reason: reason,
			Source: it.Sanitized.SourceRef, Metadata: it.Sanitized.Metadata,
		})
	}
	for _, inv := range plan.Invalid {
		if len(samples["invalid"]) >= sampleLimit {
			break
		}
		samples["invalid"] = append(samples["invalid"], reconSampleItem{
			Value: inv.Value, Reason: inv.Reason, Source: inv.Source,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"preview": true, "source_type": plan.SourceType, "filename": plan.Filename,
		"bytes": plan.Bytes, "counts": counts, "scope_available": plan.Policy != nil,
		"scope_error": plan.ScopeError, "samples": samples,
	})
}

func (s *Server) commitReconImport(w http.ResponseWriter, r *http.Request, taskID int64, req *reconImportRequest) {
	plan, status, err := s.prepareReconPlan(r.Context(), taskID, req, false)
	if err != nil {
		writeErr(w, status, db.SanitizeVerificationText(err.Error(), 400))
		return
	}
	if s.assetStore() == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	programID, campaignID, err := s.m.pg.TaskCampaignLink(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sourceSummary := fmt.Sprintf("Recon import (%s)", plan.SourceType)
	if plan.Filename != "" {
		sourceSummary += " " + plan.Filename
	}
	if len([]rune(sourceSummary)) > 200 {
		sourceSummary = string([]rune(sourceSummary)[:200])
	}
	var items []db.ReconCommitItem
	parsedByCandidate := map[*db.ReconCommitCandidate]recon.ParsedItem{}
	for _, it := range plan.Items {
		if !it.InScope {
			items = append(items, db.ReconCommitItem{NonTarget: &db.ReconCommitNonTarget{
				Kind: it.Sanitized.Kind, Value: it.Sanitized.Value, Status: "out_of_scope",
				Reason: sanitizeUntrustedText(it.ScopeReason, 240, false), Priority: it.Sanitized.Priority,
			}})
			continue
		}
		prov := map[string]any{
			"source_type": plan.SourceType,
			"filename":    plan.Filename,
			"source_ref":  it.Sanitized.SourceRef,
		}
		if it.Sanitized.Metadata != nil {
			prov["metadata"] = it.Sanitized.Metadata
		}
		// Asset creation + provenance happen INSIDE the import transaction via
		// the callback, so any failure rolls back batch/target/assets together.
		cand := &db.ReconCommitCandidate{
			Kind: it.Sanitized.Kind, DedupKey: it.Item.DedupKey, Value: it.Sanitized.Value,
			Priority: it.Sanitized.Priority, SourceType: plan.SourceType, Provenance: prov,
		}
		parsedByCandidate[cand] = it.Sanitized
		items = append(items, db.ReconCommitItem{Candidate: cand})
	}
	for _, inv := range plan.Invalid {
		items = append(items, db.ReconCommitItem{NonTarget: &db.ReconCommitNonTarget{
			Kind: "invalid", Value: inv.Value, Status: "invalid", Reason: inv.Reason,
		}})
	}
	actor := "user"
	upsert := func(as *db.AssetStore, c *db.ReconCommitCandidate) (int64, error) {
		parsed, ok := parsedByCandidate[c]
		if !ok {
			return 0, fmt.Errorf("internal recon candidate mapping missing")
		}
		return s.upsertReconAsset(as, taskID, parsed, sourceSummary, "recon")
	}
	imported, err := s.m.pg.CommitReconImportWithAssets(r.Context(), db.ReconCommitHeader{
		TaskID: taskID, ProgramID: programID, CampaignID: campaignID,
		SourceType: plan.SourceType, Filename: plan.Filename, Bytes: plan.Bytes,
		Actor: actor, WithinDuplicates: plan.Result.WithinDuplicates,
	}, items, upsert)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, db.SanitizeVerificationText(err.Error(), 300))
		return
	}
	counts, _ := s.m.pg.ReconQueueCounts(r.Context(), taskID)
	writeJSON(w, http.StatusOK, map[string]any{"import": imported, "queue_counts": counts})
}

func (s *Server) upsertReconAsset(as *db.AssetStore, taskID int64, it recon.ParsedItem, sourceSummary, source string) (int64, error) {
	var id int64
	var err error
	switch it.Kind {
	case "subdomain":
		req := db.UpsertSubdomainReq{Domain: it.Domain, TaskID: taskID}
		if it.Metadata != nil {
			if rt, ok := it.Metadata["record_type"].(string); ok {
				req.RecordType = rt
			}
			req.RecordValue = stringSliceFromAny(it.Metadata["record_value"])
		}
		id, err = as.UpsertSubdomain(req)
	case "ip":
		id, err = as.UpsertIP(db.UpsertIPReq{IP: it.IP, TaskID: taskID})
	case "service":
		req := db.UpsertHTTPServiceReq{URL: it.URL, TaskID: taskID, IP: it.IP}
		if it.Metadata != nil {
			if st, ok := intFromAny(it.Metadata["status_code"]); ok {
				req.StatusCode = &st
			}
			if cl, ok := int64FromAny(it.Metadata["content_length"]); ok {
				req.ContentLength = &cl
			}
			if title, ok := it.Metadata["page_title"].(string); ok {
				req.PageTitle = title
			}
			req.Technologies = stringSliceFromAny(it.Metadata["technologies"])
		}
		id, err = as.UpsertHTTPService(req)
	case "endpoint":
		params := make([]map[string]any, 0, len(it.Params))
		for _, p := range it.Params {
			params = append(params, map[string]any{"location": "query", "name": p})
		}
		id, err = as.UpsertEndpoint(db.UpsertEndpointReq{
			URL: it.URL, Method: it.Method, Params: params, IP: it.IP, TaskID: taskID,
		})
	default:
		return 0, fmt.Errorf("unsupported recon asset kind %q", it.Kind)
	}
	if err != nil {
		return 0, err
	}
	if taskID > 0 && id > 0 {
		if err := as.SetTaskAssetSource(taskID, id, source, sourceSummary, nil); err != nil {
			log.Printf("[recon] task %d provenance link asset %d: %v", taskID, id, err)
		}
	}
	return id, nil
}

func stringSliceFromAny(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func intFromAny(v any) (int, bool) {
	if f, ok := v.(float64); ok {
		return int(f), true
	}
	if n, ok := v.(int); ok {
		return n, true
	}
	if n, ok := v.(int64); ok {
		return int(n), true
	}
	return 0, false
}

func int64FromAny(v any) (int64, bool) {
	if f, ok := v.(float64); ok {
		return int64(f), true
	}
	if n, ok := v.(int64); ok {
		return n, true
	}
	if n, ok := v.(int); ok {
		return int64(n), true
	}
	return 0, false
}

func (s *Server) reconImport(w http.ResponseWriter, r *http.Request) {
	if !s.requireReconEnabled(w, r) {
		return
	}
	taskID, ok := s.reconTaskID(w, r)
	if !ok {
		return
	}
	req, status, err := decodeReconRequest(w, r)
	if err != nil {
		if status == 0 {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}
	if req.Preview {
		s.previewReconImport(w, r, taskID, req)
		return
	}
	s.commitReconImport(w, r, taskID, req)
}

func (s *Server) reconQueue(w http.ResponseWriter, r *http.Request) {
	if !s.requireReconEnabled(w, r) {
		return
	}
	taskID, ok := s.reconTaskID(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "queued"
	}
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 500 {
		limit = v
	}
	offset := 0
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v >= 0 {
		offset = v
	}
	items, total, err := s.m.pg.ListReconQueue(r.Context(), taskID, status, limit, offset)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	counts, err := s.m.pg.ReconQueueCounts(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []*db.ReconTarget{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "counts": counts})
}

func (s *Server) reconImports(w http.ResponseWriter, r *http.Request) {
	if !s.requireReconEnabled(w, r) {
		return
	}
	taskID, ok := s.reconTaskID(w, r)
	if !ok {
		return
	}
	limit := 20
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 100 {
		limit = v
	}
	imports, err := s.m.pg.ListReconImports(r.Context(), taskID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if imports == nil {
		imports = []*db.ReconImport{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"imports": imports})
}

func (s *Server) reconUpdateQueueItem(w http.ResponseWriter, r *http.Request) {
	if !s.requireReconEnabled(w, r) {
		return
	}
	taskID, ok := s.reconTaskID(w, r)
	if !ok {
		return
	}
	itemID, err := strconv.ParseInt(r.PathValue("itemID"), 10, 64)
	if err != nil || itemID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid item id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	okChanged, err := s.m.pg.UpdateReconTargetStatus(r.Context(), taskID, itemID, req.Status)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !okChanged {
		writeErr(w, http.StatusNotFound, "queue item not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": itemID, "status": strings.ToLower(strings.TrimSpace(req.Status))})
}
