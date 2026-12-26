package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

func (s *Server) findingForEvidence(w http.ResponseWriter, r *http.Request) (int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return 0, false
	}
	fid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return 0, false
	}
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return 0, false
	}
	return fid, true
}

func (s *Server) previewFindingEvidence(w http.ResponseWriter, r *http.Request) {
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
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if f.ProgramID == nil {
		writeErr(w, 400, "finding is not linked to a program")
		return
	}
	q := r.URL.Query()
	platformRaw := strings.TrimSpace(q.Get("platform"))
	if platformRaw == "" {
		platformRaw = "generic"
	}
	opts, err := s.findingReportOpts(pg, platformRaw, q.Get("video_url"), q.Get("impact"), q.Get("conclusion"))
	if err != nil {
		writeErr(w, 400, "invalid report platform")
		return
	}
	preview, err := s.evidenceStore().FindingBundlePreview(r.Context(), fid, opts)
	if err != nil {
		writeEvidenceError(w, err)
		return
	}
	writeP5JSON(w, 200, preview)
}

func (s *Server) createFindingEvidenceBundle(w http.ResponseWriter, r *http.Request) {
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
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if f.ProgramID == nil {
		writeErr(w, 400, "finding is not linked to a program")
		return
	}
	var req struct {
		Platform         string `json:"platform"`
		VideoURL         string `json:"video_url"`
		Impact           string `json:"impact"`
		Conclusion       string `json:"conclusion"`
		ConfirmRedaction bool   `json:"confirm_redaction"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	platformRaw := strings.TrimSpace(req.Platform)
	if platformRaw == "" {
		platformRaw = "generic"
	}
	opts, err := s.findingReportOpts(pg, platformRaw, req.VideoURL, req.Impact, req.Conclusion)
	if err != nil {
		writeErr(w, 400, "invalid report platform")
		return
	}
	summary, err := s.evidenceStore().CreateFindingBundle(r.Context(), fid, opts, req.ConfirmRedaction)
	if err != nil {
		writeEvidenceError(w, err)
		return
	}
	summary.DownloadURL = fmt.Sprintf("/api/findings/%d/evidence/bundles/%d/download", fid, summary.Version)
	writeP5JSON(w, 201, map[string]any{"bundle": summary})
}

func (s *Server) listFindingEvidenceBundles(w http.ResponseWriter, r *http.Request) {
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
	list, err := s.evidenceStore().ListFindingBundles(r.Context(), fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, b := range list {
		b.DownloadURL = fmt.Sprintf("/api/findings/%d/evidence/bundles/%d/download", fid, b.Version)
	}
	writeP5JSON(w, 200, map[string]any{"bundles": list, "total": len(list)})
}

func (s *Server) downloadFindingEvidenceBundle(w http.ResponseWriter, r *http.Request) {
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
	version, err := strconv.Atoi(r.PathValue("version"))
	if err != nil || version <= 0 {
		writeErr(w, 400, "invalid bundle version")
		return
	}
	file, summary, err := s.evidenceStore().OpenFindingBundle(r.Context(), fid, version)
	if err != nil {
		writeEvidenceError(w, err)
		return
	}
	defer file.Close()
	name := fmt.Sprintf("finding-%d-v%d-%s.zip", fid, version, summary.Platform)
	w.Header().Set("Content-Type", "application/zip")
	if cd := mime.FormatMediaType("attachment", map[string]string{"filename": name}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.Header().Set("Content-Length", strconv.FormatInt(summary.SizeBytes, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, file)
}

func (s *Server) autoBindFindingTraffic(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	fid, ok := s.findingForEvidence(w, r)
	if !ok {
		return
	}
	added, err := s.evidenceStore().AutoBindFindingTraffic(r.Context(), fid)
	if err != nil {
		writeEvidenceError(w, err)
		return
	}
	writeP5JSON(w, 200, map[string]any{"ok": true, "added": added})
}

func (s *Server) listFindingAttachments(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	fid, ok := s.findingForEvidence(w, r)
	if !ok {
		return
	}
	list, err := s.evidenceStore().ListAttachments(r.Context(), fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeP5JSON(w, 200, map[string]any{"attachments": list, "total": len(list)})
}

func (s *Server) uploadFindingAttachment(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	fid, ok := s.findingForEvidence(w, r)
	if !ok {
		return
	}
	ct := r.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") || params["boundary"] == "" {
		writeErr(w, 400, "invalid request body")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(evidence.MaxAttachmentBytes)+1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil || int64(len(raw)) > int64(evidence.MaxAttachmentBytes)+1<<20 {
		writeErr(w, 413, "attachment is too large")
		return
	}
	mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
	var filename, note string
	var data []byte
	found := false
	for {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			break
		}
		if perr != nil {
			writeErr(w, 400, "invalid request body")
			return
		}
		if part.FormName() == "file" {
			_, dispParams, derr := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
			if derr != nil {
				part.Close()
				writeErr(w, 400, "invalid attachment filename")
				return
			}
			filename = dispParams["filename"]
			body, rerr := io.ReadAll(io.LimitReader(part, int64(evidence.MaxAttachmentBytes)+1))
			part.Close()
			if rerr != nil {
				writeErr(w, 400, "invalid attachment type or filename")
				return
			}
			data = body
			found = true
		} else if part.FormName() == "note" {
			body, _ := io.ReadAll(io.LimitReader(part, 4096))
			note = string(body)
			part.Close()
		} else {
			part.Close()
		}
	}
	if !found {
		writeErr(w, 400, "invalid attachment filename")
		return
	}
	if int64(len(data)) > int64(evidence.MaxAttachmentBytes) {
		writeErr(w, 413, "attachment is too large")
		return
	}
	meta, err := s.evidenceStore().AddAttachment(r.Context(), fid, filename, data, note)
	if err != nil {
		writeEvidenceError(w, err)
		return
	}
	writeP5JSON(w, 201, meta)
}

func (s *Server) deleteFindingAttachment(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	fid, ok := s.findingForEvidence(w, r)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("attachment_id"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := s.evidenceStore().DeleteAttachment(r.Context(), fid, aid); err != nil {
		writeEvidenceError(w, err)
		return
	}
	writeP5JSON(w, 200, map[string]any{"ok": true})
}

func writeEvidenceError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	switch {
	case errors.Is(err, evidence.ErrInvalidVideoURL):
		writeErr(w, 400, "video_url must be an http(s) URL")
	case errors.Is(err, evidence.ErrInvalidAttachment):
		writeErr(w, 400, "invalid attachment type or filename")
	case errors.Is(err, evidence.ErrAttachmentTooLarge):
		writeErr(w, 413, "attachment is too large")
	case errors.Is(err, evidence.ErrAttachmentNotFound):
		writeErr(w, 404, "attachment not found")
	case errors.Is(err, evidence.ErrBundleNotFound):
		writeErr(w, 404, "bundle not found")
	case errors.Is(err, report.ErrInvalidTemplate):
		msg := "invalid report template"
		switch {
		case strings.Contains(err.Error(), "invalid report platform"):
			msg = "invalid report platform"
		case strings.Contains(err.Error(), "unknown placeholder"):
			msg = "report template has an unknown placeholder"
		case strings.Contains(err.Error(), "too large"):
			msg = "report template is too large"
		}
		writeErr(w, 400, msg)
	case err.Error() == "redaction review confirmation required":
		writeErr(w, 400, "redaction review confirmation required")
	case err.Error() == "attachment total size limit exceeded":
		writeErr(w, 413, "attachment total size limit exceeded")
	case err.Error() == "finding not found":
		writeErr(w, 404, "finding not found")
	case err.Error() == "invalid report platform":
		writeErr(w, 400, "invalid report platform")
	default:
		writeErr(w, 500, err.Error())
	}
}

func writeP5JSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeJSON(w, code, v)
}
