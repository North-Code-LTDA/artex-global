// Command artexctl is the host-side CLI for the ARTEX P6 API bridge.
// It authenticates with a scoped API token (ARTEX_API_TOKEN env only; never
// argv) and writes downloads atomically under the authorized bounty tree
// (default /srv/work/bugbounty/<program>/<campaign>/).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	defaultBaseURL    = "http://127.0.0.1:8787"
	defaultBountyRoot = "/srv/work/bugbounty"
	maxDownloadBytes  = 64 << 20
)

var slugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type cli struct {
	baseURL string
	token   string
	root    string
	client  *http.Client
	stdout  io.Writer
	stderr  io.Writer
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: artexctl <programs|campaigns|tasks|findings|evidence|export|config|eval> ...")
		return 2
	}
	base := strings.TrimRight(strings.TrimSpace(getenv("ARTEX_URL")), "/")
	if base == "" {
		base = defaultBaseURL
	}
	root := strings.TrimSpace(getenv("ARTEX_BOUNTY_ROOT"))
	if root == "" {
		root = defaultBountyRoot
	}
	c := &cli{baseURL: base, token: strings.TrimSpace(getenv("ARTEX_API_TOKEN")), root: root,
		client: &http.Client{Timeout: 90 * time.Second}, stdout: stdout, stderr: stderr}
	if err := c.dispatch(args); err != nil {
		fmt.Fprintln(stderr, "artexctl: "+err.Error())
		return 1
	}
	return 0
}

func (c *cli) dispatch(args []string) error {
	switch args[0] {
	case "programs":
		return c.handleListOrGet("programs", args[1:])
	case "campaigns":
		return c.handleListOrGet("campaigns", args[1:])
	case "tasks":
		return c.handleListOrGet("tasks", args[1:])
	case "findings":
		return c.handleListOrGet("findings", args[1:])
	case "evidence":
		return c.handleEvidence(args[1:])
	case "export":
		return c.handleExport(args[1:])
	case "config":
		return c.handleConfig(args[1:])
	case "eval":
		return c.handleEval(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func (c *cli) do(method, path string, body []byte) (*http.Response, error) {
	if c.token == "" {
		return nil, errors.New("ARTEX_API_TOKEN is not set")
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.baseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.client.Do(req)
}

func readErrBody(resp *http.Response) string {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	s := strings.TrimSpace(string(raw))
	if len(s) > 500 {
		s = s[:500]
	}
	if s == "" {
		return resp.Status
	}
	return resp.Status + ": " + s
}

func (c *cli) handleListOrGet(resource string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: artexctl %s <list|get> ...", resource)
	}
	sub := args[0]
	switch sub {
	case "get":
		if len(args) < 2 || args[1] == "" {
			return fmt.Errorf("usage: artexctl %s get <id>", resource)
		}
		if !regexp.MustCompile(`^[0-9]+$`).MatchString(args[1]) {
			return fmt.Errorf("%s id must be a positive integer", resource)
		}
		base := "/api/" + resource + "/"
		if resource == "findings" {
			base = "/api/exploration/findings/"
		}
		resp, err := c.do(http.MethodGet, base+url.PathEscape(args[1]), nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(readErrBody(resp))
		}
		_, err = io.Copy(c.stdout, io.LimitReader(resp.Body, maxDownloadBytes))
		if err == nil {
			fmt.Fprintln(c.stdout)
		}
		return err
	case "list":
		fs := flag.NewFlagSet(resource+" list", flag.ContinueOnError)
		fs.SetOutput(c.stderr)
		programID := fs.Int64("program", 0, "filter by program id")
		campaignID := fs.Int64("campaign", 0, "filter by campaign id")
		limit := fs.Int("limit", 0, "page size")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		q := url.Values{}
		switch resource {
		case "programs":
			if *limit > 0 {
				q.Set("limit", fmt.Sprint(*limit))
			}
		case "campaigns":
			if *programID > 0 {
				q.Set("program_id", fmt.Sprint(*programID))
			}
			if *limit > 0 {
				q.Set("limit", fmt.Sprint(*limit))
			}
		case "tasks":
			// There is no list filter by campaign on the public REST list; fetch and filter client-side below.
		case "findings":
			if *campaignID > 0 {
				q.Set("campaign_id", fmt.Sprint(*campaignID))
			}
			if *limit > 0 {
				q.Set("limit", fmt.Sprint(*limit))
			}
		}
		path := "/api/" + resource
		if resource == "findings" {
			if *campaignID > 0 {
				path = "/api/campaigns/" + fmt.Sprint(*campaignID) + "/findings"
				q.Del("campaign_id")
			} else {
				path = "/api/exploration/findings"
			}
		}
		if resource == "tasks" && *campaignID > 0 {
			path = "/api/campaigns/" + fmt.Sprint(*campaignID) + "/tasks"
		}
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		resp, err := c.do(http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(readErrBody(resp))
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes))
		if err != nil {
			return err
		}
		_, err = c.stdout.Write(append(bytes.TrimSpace(raw), '\n'))
		return err
	default:
		return fmt.Errorf("unknown %s subcommand %q", resource, sub)
	}
}

func (c *cli) handleEvidence(args []string) error {
	if len(args) == 0 || args[0] != "download" {
		return errors.New("usage: artexctl evidence download --finding <id> --bundle <version> --program <slug> --campaign <slug> [--force]")
	}
	fs := flag.NewFlagSet("evidence download", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	findingID := fs.Int64("finding", 0, "finding id")
	bundleVer := fs.Int64("bundle", 0, "bundle version")
	program := fs.String("program", "", "program slug")
	campaign := fs.String("campaign", "", "campaign slug")
	force := fs.Bool("force", false, "overwrite existing file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *findingID <= 0 || *bundleVer <= 0 {
		return errors.New("--finding and --bundle must be positive")
	}
	rel := filepath.Join("evidence", fmt.Sprintf("finding-%d-v%d.zip", *findingID, *bundleVer))
	return c.downloadToBounty("/api/findings/"+fmt.Sprint(*findingID)+"/evidence/bundles/"+fmt.Sprint(*bundleVer)+"/download",
		*program, *campaign, rel, *force)
}

func (c *cli) handleExport(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: artexctl export <campaign|finding> --id <id> --program <slug> --campaign <slug> [--format json|md] [--force]")
	}
	kind := args[0]
	if kind != "campaign" && kind != "finding" {
		return fmt.Errorf("unknown export kind %q", kind)
	}
	fs := flag.NewFlagSet("export "+kind, flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	id := fs.Int64("id", 0, "resource id")
	program := fs.String("program", "", "program slug")
	campaign := fs.String("campaign", "", "campaign slug")
	format := fs.String("format", "json", "json or md")
	force := fs.Bool("force", false, "overwrite existing file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *id <= 0 {
		return errors.New("--id must be positive")
	}
	f := strings.ToLower(strings.TrimSpace(*format))
	ext := ".json"
	if f == "md" || f == "markdown" {
		f, ext = "md", ".md"
	} else if f == "json" {
		f = "json"
	} else {
		return errors.New("--format must be json or md")
	}
	rel := filepath.Join("exports", fmt.Sprintf("%s-%d%s", kind, *id, ext))
	return c.downloadToBounty("/api/"+kind+"s/"+fmt.Sprint(*id)+"/export/download?format="+f, *program, *campaign, rel, *force)
}

func (c *cli) handleConfig(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: artexctl config <export|import> [--file path]")
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("config export", flag.ContinueOnError)
		fs.SetOutput(c.stderr)
		out := fs.String("file", "", "output file (default stdout)")
		force := fs.Bool("force", false, "overwrite an existing output file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		resp, err := c.do(http.MethodGet, "/api/config/export", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(readErrBody(resp))
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes))
		if err != nil {
			return err
		}
		if *out == "" {
			_, err = c.stdout.Write(raw)
			return err
		}
		return writeFileAtomic(*out, raw, *force)
	case "import":
		fs := flag.NewFlagSet("config import", flag.ContinueOnError)
		fs.SetOutput(c.stderr)
		file := fs.String("file", "", "config JSON file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*file) == "" {
			return errors.New("--file is required")
		}
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		if len(raw) > 8<<20 {
			return errors.New("config file exceeds 8 MiB")
		}
		resp, err := c.do(http.MethodPost, "/api/config/import", raw)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(readErrBody(resp))
		}
		_, err = io.Copy(c.stdout, resp.Body)
		return err
	default:
		return fmt.Errorf("unknown config subcommand %q", args[0])
	}
}

func (c *cli) handleEval(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: artexctl eval <suites|runs|run|ab>")
	}
	switch args[0] {
	case "suites", "runs":
		path := "/api/eval/" + args[0]
		if args[0] == "runs" && len(args) > 1 {
			fs := flag.NewFlagSet("eval runs", flag.ContinueOnError)
			fs.SetOutput(c.stderr)
			cid := fs.Int64("campaign", 0, "campaign id")
			if err := fs.Parse(args[1:]); err != nil {
				return err
			}
			if *cid > 0 {
				path += "?campaign_id=" + fmt.Sprint(*cid)
			}
		}
		resp, err := c.do(http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(readErrBody(resp))
		}
		_, err = io.Copy(c.stdout, resp.Body)
		return err
	case "run":
		fs := flag.NewFlagSet("eval run", flag.ContinueOnError)
		fs.SetOutput(c.stderr)
		suite := fs.String("suite", "", "suite slug (juice-shop|dvwa)")
		campaignID := fs.Int64("campaign", 0, "campaign id")
		target := fs.String("target", "", "optional loopback target URL")
		authorize := fs.Bool("authorize-local", false, "confirm explicit authorization for local target")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]any{
			"suite": *suite, "campaign_id": *campaignID, "target_url": *target, "authorize_local": *authorize,
		})
		resp, err := c.do(http.MethodPost, "/api/eval/runs", body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 201 {
			return errors.New(readErrBody(resp))
		}
		_, err = io.Copy(c.stdout, resp.Body)
		return err
	case "ab":
		// Local synthetic A/B: artexctl eval ab <name>=<prompt-file> <name>=<prompt-file> [...]
		if len(args) < 3 {
			return errors.New("usage: artexctl eval ab <name>=<prompt-file> <name>=<prompt-file> [...]")
		}
		variants := []map[string]any{}
		for _, spec := range args[1:] {
			name, file, ok := strings.Cut(spec, "=")
			if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(file) == "" {
				return fmt.Errorf("invalid variant %q (expected name=file)", spec)
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			variants = append(variants, map[string]any{"name": name, "prompt": string(raw)})
		}
		body, _ := json.Marshal(map[string]any{"variants": variants})
		resp, err := c.do(http.MethodPost, "/api/eval/ab", body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(readErrBody(resp))
		}
		_, err = io.Copy(c.stdout, resp.Body)
		return err
	default:
		return fmt.Errorf("unknown eval subcommand %q", args[0])
	}
}

func (c *cli) downloadToBounty(apiPath, program, campaign, rel string, force bool) error {
	if !slugRe.MatchString(program) || !slugRe.MatchString(campaign) {
		return errors.New("program and campaign must be simple slugs (letters, digits, . _ -, max 64)")
	}
	rootClean := filepath.Clean(c.root)
	if !filepath.IsAbs(rootClean) {
		return errors.New("bounty root must be absolute")
	}
	dest, err := safeBountyPath(rootClean, program, campaign, rel)
	if err != nil {
		return err
	}
	resp, err := c.do(http.MethodGet, apiPath, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errors.New(readErrBody(resp))
	}
	if err := ensureSafeParentDir(rootClean, filepath.Dir(dest)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".artexctl-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	n, copyErr := io.Copy(tmp, io.LimitReader(resp.Body, maxDownloadBytes+1))
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil || n > maxDownloadBytes {
		os.Remove(tmpName)
		if n > maxDownloadBytes {
			return errors.New("download exceeds 64 MiB limit")
		}
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	if force {
		if st, lerr := os.Lstat(dest); lerr == nil && st.Mode()&os.ModeSymlink != 0 {
			os.Remove(tmpName)
			return errors.New("refusing to overwrite symlink destination")
		}
	}
	if !force {
		if err := os.Link(tmpName, dest); err != nil {
			os.Remove(tmpName)
			if os.IsExist(err) {
				return fmt.Errorf("destination already exists: %s (use --force to replace)", dest)
			}
			return err
		}
		os.Remove(tmpName)
	} else {
		if err := os.Rename(tmpName, dest); err != nil {
			os.Remove(tmpName)
			return err
		}
	}
	fmt.Fprintln(c.stdout, dest)
	return nil
}

func safeBountyPath(root, program, campaign, rel string) (string, error) {
	for _, slug := range []string{program, campaign} {
		if !slugRe.MatchString(slug) || slug == "." || slug == ".." {
			return "", errors.New("invalid program/campaign slug")
		}
	}
	rel = filepath.ToSlash(rel)
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || strings.ContainsAny(rel, "\\\x00") {
		return "", errors.New("invalid relative path")
	}
	dest := filepath.Join(root, program, campaign, filepath.FromSlash(rel))
	relBack, err := filepath.Rel(root, dest)
	if err != nil || relBack == ".." || strings.HasPrefix(relBack, ".."+string(os.PathSeparator)) || filepath.IsAbs(relBack) {
		return "", errors.New("path escapes bounty root")
	}
	return dest, nil
}

// ensureSafeParentDir creates parent directories under root while rejecting
// symlinks at every existing component (no writes outside the authorized tree).
func ensureSafeParentDir(root, dir string) error {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return errors.New("parent escapes bounty root")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(root); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("bounty root is not a real directory")
	}
	cur := root
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if err := os.Mkdir(cur, 0o700); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("unsafe non-directory/symlink component: %s", cur)
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, force bool) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return errors.New("invalid output path")
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing to overwrite symlink destination")
		}
		if !st.Mode().IsRegular() {
			return errors.New("refusing to overwrite non-regular destination")
		}
		if !force {
			return fmt.Errorf("destination already exists: %s (use --force to replace)", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".artexctl-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if !force {
		// os.Link is atomic and fails if the destination appeared meanwhile.
		if err := os.Link(tmpName, path); err != nil {
			cleanup()
			if os.IsExist(err) {
				return fmt.Errorf("destination already exists: %s (use --force to replace)", path)
			}
			return err
		}
		cleanup()
		return nil
	}
	// Rename replaces the directory entry atomically (even if a symlink was
	// swapped in after the Lstat above, the symlink itself is replaced).
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}
