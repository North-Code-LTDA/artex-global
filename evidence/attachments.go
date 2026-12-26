package evidence

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var ErrAttachmentNotFound = errors.New("attachment not found")

var attachmentTypes = map[string][]string{
	".png":  {"image/png"},
	".jpg":  {"image/jpeg"},
	".jpeg": {"image/jpeg"},
	".gif":  {"image/gif"},
	".webp": {"image/webp"},
	".pdf":  {"application/pdf"},
	".txt":  {"text/plain"},
	".log":  {"text/plain"},
	".json": {"text/plain", "application/json"},
	".csv":  {"text/plain", "text/csv"},
}

func normalizedContentType(ext string, data []byte) (string, error) {
	allowed, ok := attachmentTypes[ext]
	if !ok {
		return "", ErrInvalidAttachment
	}
	sniff := http.DetectContentType(data)
	base := strings.ToLower(strings.TrimSpace(strings.Split(sniff, ";")[0]))
	ok = false
	for _, a := range allowed {
		if base == a {
			ok = true
			break
		}
	}
	if !ok {
		// Some JSON/CSV payloads sniff as text/plain; permit text files only if
		// they are valid UTF-8 and not binary.
		if (ext == ".json" || ext == ".csv" || ext == ".txt" || ext == ".log") && !isBinaryBody(data) && (base == "text/plain" || base == "application/json" || base == "text/csv") {
			ok = true
		}
	}
	if !ok {
		return "", ErrInvalidAttachment
	}
	switch ext {
	case ".png":
		return "image/png", nil
	case ".jpg", ".jpeg":
		return "image/jpeg", nil
	case ".gif":
		return "image/gif", nil
	case ".webp":
		return "image/webp", nil
	case ".pdf":
		return "application/pdf", nil
	case ".json":
		return "application/json", nil
	case ".csv":
		return "text/csv; charset=utf-8", nil
	default:
		return "text/plain; charset=utf-8", nil
	}
}

func (s *Store) ListAttachments(ctx context.Context, findingID int64) ([]AttachmentMeta, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, finding_id, filename, content_type, size_bytes, sha256, note, created_at
FROM finding_attachments WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttachmentMeta{}
	for rows.Next() {
		var a AttachmentMeta
		if err := rows.Scan(&a.ID, &a.FindingID, &a.Filename, &a.ContentType, &a.SizeBytes, &a.SHA256, &a.Note, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) AddAttachment(ctx context.Context, findingID int64, filename string, data []byte, note string) (*AttachmentMeta, error) {
	filename = sanitizeFilename(filename)
	if filename == "" {
		return nil, ErrInvalidAttachment
	}
	ext := strings.ToLower(filepath.Ext(filename))
	ct, err := normalizedContentType(ext, data)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, ErrInvalidAttachment
	}
	if len(data) > MaxAttachmentBytes {
		return nil, ErrAttachmentTooLarge
	}
	// Text-like attachments are redacted like every other target-derived text
	// artifact so exported bundles never carry credentials/PII pasted into notes
	// or logs. Images/PDF remain user-provided and are covered by human review.
	switch ext {
	case ".txt", ".log", ".json", ".csv":
		sanitized := redactText(string(data), MaxAttachmentBytes).Text
		if strings.TrimSpace(sanitized) == "" {
			return nil, ErrInvalidAttachment
		}
		data = []byte(sanitized)
		if len(data) > MaxAttachmentBytes {
			return nil, ErrAttachmentTooLarge
		}
	}
	note = RedactText(note, 500)
	sha := sha256Hex(data)
	meta := &AttachmentMeta{}
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var total int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes),0) FROM finding_attachments WHERE finding_id=$1`, findingID).Scan(&total); err != nil {
			return err
		}
		if total+int64(len(data)) > MaxFindingAttachmentTotal {
			return errors.New("attachment total size limit exceeded")
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO finding_attachments(finding_id, filename, content_type, size_bytes, sha256, note, data)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id, finding_id, filename, content_type, size_bytes, sha256, note, created_at`,
			findingID, filename, ct, len(data), sha, note, data).Scan(&meta.ID, &meta.FindingID, &meta.Filename, &meta.ContentType, &meta.SizeBytes, &meta.SHA256, &meta.Note, &meta.CreatedAt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return meta, nil
}

func (s *Store) DeleteAttachment(ctx context.Context, findingID, attachmentID int64) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM finding_attachments WHERE id=$1 AND finding_id=$2`, attachmentID, findingID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrAttachmentNotFound
		}
		_, err = tx.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
		return err
	})
}
