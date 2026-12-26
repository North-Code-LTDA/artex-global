package sandbox

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var sessionIDRe = regexp.MustCompile(`^[a-f0-9]{32}$`)

// session is one live stdio session (MCP server, etc.) bound to a single
// rootless process tree and at most one attach connection.
type session struct {
	id      string
	runID   string
	r       *Runner
	pr      *preparedRun
	cmd     *exec.Cmd
	stdinW  *os.File
	stdoutR *os.File
	stderr  *limitedBuffer

	waitCh  chan error
	timeout time.Duration
	timer   *time.Timer

	termOnce   sync.Once
	termCh     chan struct{}
	done       chan struct{}
	stdoutDone chan struct{}

	mu          sync.Mutex
	attachTaken bool
	attached    bool
	finished    bool
	conn        net.Conn
}

func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func validateSessionCommand(cmd []string) error {
	if len(cmd) == 0 || len(cmd) > 128 {
		return errors.New("invalid command")
	}
	total := 0
	for _, a := range cmd {
		if len(a) > 64*1024 || strings.ContainsRune(a, 0) {
			return errors.New("invalid command")
		}
		total += len(a)
	}
	if total > 256*1024 {
		return errors.New("invalid command")
	}
	return nil
}

func writeSandboxError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Error: msg})
}

func (s *session) requestTerminate() {
	s.termOnce.Do(func() { close(s.termCh) })
}

func (s *session) supervise() {
	defer s.r.wg.Done()
	var waitErr error
	waited := false
	select {
	case waitErr = <-s.waitCh:
		waited = true
		// On natural process exit, give an attached stdout pump a short window
		// to drain remaining bytes to the client before closing everything.
		s.mu.Lock()
		attached := s.attached && s.conn != nil
		s.mu.Unlock()
		if attached {
			select {
			case <-s.stdoutDone:
			case <-time.After(500 * time.Millisecond):
			}
		}
	case <-s.termCh:
	}
	s.finalize(waitErr, waited)
}

// finalize kills the run's processes, waits for them, removes iptables rules,
// forwarders and the run directory, releases the UID and removes the session.
func (s *session) finalize(waitErr error, waited bool) {
	if !waited {
		if s.cmd != nil && s.cmd.Process != nil {
			killTree(s.cmd.Process.Pid, s.pr.uid)
		}
		killUID(s.pr.uid)
		select {
		case waitErr = <-s.waitCh:
		case <-time.After(3 * time.Second):
			waitErr = errors.New("session process did not exit")
		}
	} else {
		killUID(s.pr.uid)
	}
	_ = waitErr
	waitUIDGone(s.pr.uid, 1*time.Second)
	if s.stderr != nil {
		se := s.stderr.String()
		// Surface helper setup failures without logging arbitrary child stderr.
		if strings.HasPrefix(se, "artex-sandbox-inner:") || strings.HasPrefix(se, "artex-sandbox-launcher:") {
			if len(se) > 4096 {
				se = se[:4096]
			}
			log.Printf("[sandbox] session %s helper error: %s", s.id, strings.TrimSpace(se))
		}
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.finished = true
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if s.stdinW != nil {
		_ = s.stdinW.Close()
	}
	if s.stdoutR != nil {
		_ = s.stdoutR.Close()
	}
	s.pr.cleanup()
	s.r.removeSession(s.id)
	close(s.done)
}

func (r *Runner) removeSession(id string) {
	r.mu.Lock()
	delete(r.sessions, id)
	r.mu.Unlock()
}

func (r *Runner) handleSessionStart(w http.ResponseWriter, req *http.Request) {
	req.Body = http.MaxBytesReader(w, req.Body, 8<<20)
	var in SessionStartRequest
	dec := json.NewDecoder(req.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeSandboxError(w, http.StatusBadRequest, "invalid session request")
		return
	}
	if !runIDRe.MatchString(in.RunID) {
		writeSandboxError(w, http.StatusBadRequest, "invalid run_id")
		return
	}
	if err := validateSessionCommand(in.Command); err != nil {
		writeSandboxError(w, http.StatusBadRequest, "invalid command")
		return
	}
	if _, derr := parseDirectCIDRs(in.DirectCIDRs); derr != nil {
		writeSandboxError(w, http.StatusBadRequest, derr.Error())
		return
	}
	if _, perr := normalizeLoopbackPorts(in.LoopbackPorts); perr != nil {
		writeSandboxError(w, http.StatusBadRequest, perr.Error())
		return
	}
	if r.isLockedDown() {
		writeSandboxError(w, http.StatusServiceUnavailable, "sandbox is locked down (kill switch active)")
		return
	}
	grant, err := r.consumeGrant(in.RunID)
	if err != nil {
		writeSandboxError(w, http.StatusForbidden, err.Error())
		return
	}
	workDir, err := r.resolveWorkDir(in.WorkingDir)
	if err != nil {
		writeSandboxError(w, http.StatusForbidden, err.Error())
		return
	}
	argv, err := resolveArgv(in.Command, workDir)
	if err != nil {
		writeSandboxError(w, http.StatusBadRequest, err.Error())
		return
	}
	pr, err := r.prepareRun(grant, workDir, in.DirectCIDRs, in.LoopbackPorts)
	if err != nil {
		var se *sandboxError
		if errors.As(err, &se) {
			writeSandboxError(w, se.code, se.msg)
		} else {
			writeSandboxError(w, http.StatusInternalServerError, "sandbox setup failed")
		}
		return
	}
	owned := false
	defer func() {
		if !owned {
			pr.cleanup()
		}
	}()

	id, err := newSessionID()
	if err != nil {
		writeSandboxError(w, http.StatusInternalServerError, "sandbox session id failed")
		return
	}
	timeout := normalizeTimeout(in.TimeoutMS)
	env := buildChildEnv(&grant, in.Env, pr.proxyPort, pr.apiPort)
	cfg := pr.makeHelperConfig("", argv, env, timeout)

	inR, inW, err := os.Pipe()
	if err != nil {
		writeSandboxError(w, http.StatusInternalServerError, "sandbox session setup failed")
		return
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		writeSandboxError(w, http.StatusInternalServerError, "sandbox session setup failed")
		return
	}
	stderr := &limitedBuffer{limit: maxSessionErr}
	cmd, err := startRootless(cfg, inR, outW, stderr)
	_ = inR.Close()
	_ = outW.Close()
	if err != nil {
		_ = inW.Close()
		_ = outR.Close()
		log.Printf("[sandbox] session start failed (uid=%d): %v", pr.uid, err)
		writeSandboxError(w, http.StatusInternalServerError, "sandbox session start failed")
		return
	}
	s := &session{
		id:         id,
		runID:      grant.RunID,
		r:          r,
		pr:         pr,
		cmd:        cmd,
		stdinW:     inW,
		stdoutR:    outR,
		stderr:     stderr,
		waitCh:     make(chan error, 1),
		timeout:    timeout,
		termCh:     make(chan struct{}),
		done:       make(chan struct{}),
		stdoutDone: make(chan struct{}),
	}
	go func() { s.waitCh <- cmd.Wait() }()
	s.timer = time.AfterFunc(timeout, func() { s.requestTerminate() })

	r.mu.Lock()
	if r.closed || r.lockedDown {
		r.mu.Unlock()
		s.timer.Stop()
		s.requestTerminate()
		s.finalize(nil, false)
		owned = true
		writeSandboxError(w, http.StatusServiceUnavailable, "sandbox is locked down (kill switch active)")
		return
	}
	r.sessions[id] = s
	r.wg.Add(1)
	owned = true
	r.mu.Unlock()

	go s.supervise()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(SessionStartResponse{SessionID: id})
}

func (r *Runner) handleSessionAttach(w http.ResponseWriter, req *http.Request) {
	id := strings.TrimSpace(req.URL.Query().Get("id"))
	if !sessionIDRe.MatchString(id) {
		writeSandboxError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	r.mu.Lock()
	s := r.sessions[id]
	r.mu.Unlock()
	if s == nil {
		writeSandboxError(w, http.StatusNotFound, "session not found")
		return
	}
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		writeSandboxError(w, http.StatusGone, "session finished")
		return
	}
	if s.attachTaken {
		s.mu.Unlock()
		writeSandboxError(w, http.StatusConflict, "session already attached")
		return
	}
	s.attachTaken = true
	s.mu.Unlock()

	hj, ok := w.(http.Hijacker)
	if !ok {
		s.mu.Lock()
		s.attachTaken = false
		s.mu.Unlock()
		writeSandboxError(w, http.StatusInternalServerError, "attach unsupported")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		s.mu.Lock()
		s.attachTaken = false
		s.mu.Unlock()
		return
	}
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + upgradeProtocol + "\r\n\r\n"); err != nil {
		_ = conn.Close()
		s.requestTerminate()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		s.requestTerminate()
		return
	}
	var reader io.Reader = conn
	if n := rw.Reader.Buffered(); n > 0 {
		b := make([]byte, n)
		if _, err := io.ReadFull(rw.Reader, b); err == nil {
			reader = io.MultiReader(bytes.NewReader(b), conn)
		}
	}
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.attached = true
	s.conn = conn
	s.mu.Unlock()

	// Client -> child stdin. EOF/error on the attach connection or stdin pipe
	// terminates the whole session (per disconnect contract).
	go func() {
		_, _ = io.Copy(s.stdinW, reader)
		s.requestTerminate()
	}()
	// Child stdout -> client. When stdout closes (process exit or child closes
	// stdout), close the attach connection so the client observes EOF.
	go func() {
		_, _ = io.Copy(conn, s.stdoutR)
		close(s.stdoutDone)
		_ = conn.Close()
		s.requestTerminate()
	}()
	<-s.done
}

func (r *Runner) handleSessionCancel(w http.ResponseWriter, req *http.Request) {
	id := strings.TrimSpace(req.URL.Query().Get("id"))
	if !sessionIDRe.MatchString(id) {
		writeSandboxError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	r.mu.Lock()
	s := r.sessions[id]
	r.mu.Unlock()
	if s == nil {
		writeSandboxError(w, http.StatusNotFound, "session not found")
		return
	}
	s.requestTerminate()
	// Confirm process termination and cleanup (kill tree, iptables rules,
	// forwarders, run dir, session removal) before acknowledging, so callers
	// (P12 network-session stop/expiry/kill switch) never release a local port
	// or mark cleanup verified while the old process is still alive.
	select {
	case <-s.done:
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	case <-req.Context().Done():
		writeSandboxError(w, http.StatusGatewayTimeout, "session cancel not confirmed")
	case <-time.After(10 * time.Second):
		writeSandboxError(w, http.StatusGatewayTimeout, "session cancel not confirmed")
	}
}

func (s *session) status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished {
		return "finished"
	}
	if s.attached {
		return "attached"
	}
	return "pending"
}

// handleSessionList exposes live sessions for server-side reconciliation
// (P12 network sessions). It never exposes child output or credentials.
func (r *Runner) handleSessionList(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	sessions := make([]*session, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, s)
	}
	r.mu.Unlock()
	out := SessionListResponse{Sessions: make([]SessionInfo, 0, len(sessions))}
	for _, s := range sessions {
		out.Sessions = append(out.Sessions, SessionInfo{ID: s.id, RunID: s.runID, Status: s.status()})
	}
	// Deterministic order by id.
	sort.Slice(out.Sessions, func(i, j int) bool { return out.Sessions[i].ID < out.Sessions[j].ID })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
