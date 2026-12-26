package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const MaxAutoBindPerFinding = 5

type autoTarget struct {
	hosts map[string]bool
	path  string
}

func hostOnly(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(raw, "[]")
}

func normalizeURLPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		p := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
		if p == "/" {
			return "/"
		}
		return p
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return path.Clean(raw)
}

// AutoBindFindingTraffic deterministically attaches clearly matching traffic
// captured during the finding's verification run (exact host + exact path +
// bounded time window around the verification) and during discovery (exact
// host + exact path + task/finding window). Candidates are capped, deduplicated
// and noted with an [auto:*] provenance prefix; bindings remain fully editable
// and removable through the normal evidence API.
func (s *Store) AutoBindFindingTraffic(ctx context.Context, findingID int64) (added int, err error) {
	if s == nil || s.DB == nil || findingID <= 0 {
		return 0, nil
	}
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var endpoint, param, summary, evidence string
		var assetJSON []byte
		var taskID sql.NullInt64
		var createdAt time.Time
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(f.fp_endpoint,''), COALESCE(f.fp_param,''), COALESCE(f.summary,''), COALESCE(f.evidence,''), COALESCE(f.asset_ids,'[]'::jsonb), f.task_id, f.created_at
FROM findings f WHERE f.id=$1`, findingID).Scan(&endpoint, &param, &summary, &evidence, &assetJSON, &taskID, &createdAt)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("finding not found")
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(endpoint) == "" {
			endpoint = db.ExtractEndpoint(summary, evidence)
		}
		target := buildAutoTarget(endpoint, assetJSON)
		if target.path == "" {
			return nil
		}
		if err := resolveAssetHosts(ctx, tx, assetJSON, &target); err != nil {
			return err
		}
		if len(target.hosts) == 0 || s.Traffic == nil {
			return nil
		}
		current, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		remaining := MaxAutoBindPerFinding - len(current.Bindings)
		if remaining <= 0 {
			return nil
		}
		existing := map[string]bool{}
		for _, b := range current.Bindings {
			existing[b.Snapshot.SourceTrafficID] = true
		}
		type window struct {
			start, end time.Time
			role, note string
		}
		var windows []window
		// Verification window first (higher relevance), then discovery.
		var vStart, vEnd sql.NullTime
		if verr := tx.QueryRowContext(ctx, `SELECT COALESCE(started_at, created_at), finished_at
FROM finding_verifications WHERE finding_id=$1 AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1`, findingID).Scan(&vStart, &vEnd); verr == nil && vStart.Valid && vEnd.Valid {
			windows = append(windows, window{
				start: vStart.Time.Add(-2 * time.Minute), end: vEnd.Time.Add(2 * time.Minute),
				role: "verification", note: "[auto:verification] matched host+path in verification window",
			})
		} else if verr != nil && !errors.Is(verr, sql.ErrNoRows) {
			return verr
		}
		discStart := createdAt.Add(-6 * time.Hour)
		if taskID.Valid {
			var taskCreated sql.NullTime
			if terr := tx.QueryRowContext(ctx, `SELECT created_at FROM tasks WHERE id=$1`, taskID.Int64).Scan(&taskCreated); terr == nil && taskCreated.Valid {
				discStart = taskCreated.Time.Add(-time.Minute)
			} else if terr != nil && !errors.Is(terr, sql.ErrNoRows) {
				return terr
			}
		}
		windows = append(windows, window{
			start: discStart, end: createdAt.Add(2 * time.Minute),
			role: "supporting", note: "[auto:discovery] matched host+path in discovery window",
		})

		seen := map[string]bool{}
		for k := range existing {
			seen[k] = true
		}
		var refs []db.TrafficRef
		for _, w := range windows {
			if len(refs) >= remaining {
				break
			}
			for host := range target.hosts {
				if len(refs) >= remaining {
					break
				}
				rows, _, perr := s.Traffic.Page(traffic.PageQuery{
					Host: host, Path: target.path, RespMin: -1, RespMax: -1, Sort: "ts", Order: "asc",
				}, 0, 200)
				if perr != nil {
					// Traffic capture is an external SQLite index; failure to read it
					// must not break finding/verification flows.
					continue
				}
				for _, row := range rows {
					if len(refs) >= remaining {
						break
					}
					if row.ID == "" || seen[row.ID] {
						continue
					}
					if hostOnly(row.Host) != host {
						continue
					}
					if normalizeURLPath(row.URL) != target.path {
						continue
					}
					ts := time.Unix(row.TS, 0)
					if ts.Before(w.start) || ts.After(w.end) {
						continue
					}
					seen[row.ID] = true
					refs = append(refs, db.TrafficRef{TrafficID: row.ID, Role: w.role, Note: w.note})
				}
			}
		}
		if len(refs) == 0 {
			return nil
		}
		prepared, err := s.prepare(ctx, refs)
		if err != nil {
			return err
		}
		if err = db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		after, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		added = len(after.Bindings) - len(current.Bindings)
		if added < 0 {
			added = 0
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return added, nil
}

func buildAutoTarget(endpoint string, assetJSON []byte) autoTarget {
	t := autoTarget{hosts: map[string]bool{}}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return t
	}
	// Only endpoint/path identity is safe to match; broad report text is never
	// parsed for auto-linking.
	if strings.HasPrefix(strings.ToLower(endpoint), "http://") || strings.HasPrefix(strings.ToLower(endpoint), "https://") {
		if u, err := url.Parse(endpoint); err == nil {
			if h := hostOnly(u.Hostname()); h != "" {
				t.hosts[h] = true
			}
			t.path = normalizeURLPath(u.Path)
		}
	} else {
		t.path = normalizeURLPath(endpoint)
	}
	if t.path == "" || t.path == "/" {
		return autoTarget{}
	}
	var ids []int64
	if len(assetJSON) > 0 {
		_ = json.Unmarshal(assetJSON, &ids)
	}
	// Asset hosts are resolved below by the caller query helper; keep ids in a
	// package-level free helper so tests can exercise this function too.
	_ = ids
	return t
}

// resolveAssetHosts adds hostnames from finding asset ids to target.hosts.
func resolveAssetHosts(ctx context.Context, tx *sql.Tx, assetJSON []byte, target *autoTarget) error {
	var ids []int64
	if len(assetJSON) == 0 {
		return nil
	}
	if err := json.Unmarshal(assetJSON, &ids); err != nil {
		return nil
	}
	if len(ids) > 100 {
		ids = ids[:100]
	}
	for _, id := range ids {
		var domain, rawURL string
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(domain,''), COALESCE(url,'') FROM assets WHERE id=$1`, id).Scan(&domain, &rawURL)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if domain != "" {
			if h := hostOnly(domain); h != "" {
				target.hosts[h] = true
			}
		}
		if rawURL != "" {
			if u, err := url.Parse(rawURL); err == nil {
				if h := hostOnly(u.Hostname()); h != "" {
					target.hosts[h] = true
				}
			}
		}
	}
	return nil
}
