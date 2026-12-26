package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	helperLauncherArg = "_sandbox-launcher"
	helperInnerArg    = "_sandbox-inner"
	helperBridgeArg   = "_sandbox-bridge"
	helperEnvCfg      = "ARTEX_SANDBOX_CFG"
	upgradeProtocol   = "artex-sandbox-session"
)

// helperConfig is the JSON configuration passed from the privileged runner to
// the rootless launcher/inner helpers through a single environment variable.
// It must never contain proxy/tool tokens or other credentials: only IDs,
// paths, the already-sanitized child environment and resource limits.
type helperConfig struct {
	RunID      string   `json:"run_id"`
	OuterUID   int      `json:"outer_uid"`
	OuterGID   int      `json:"outer_gid"`
	Workspace  string   `json:"workspace"`
	RunDir     string   `json:"run_dir"`
	ScriptPath string   `json:"script_path,omitempty"`
	CAPath     string   `json:"ca_path"`
	Argv       []string `json:"argv"`
	Env        []string `json:"env"`
	Hostname   string   `json:"hostname"`
	TimeoutMS  int      `json:"timeout_ms"`
	NProc      uint64   `json:"nproc"`
	NoFile     uint64   `json:"nofile"`
	FSize      uint64   `json:"fsize"`
}

// HandleHelperArgs dispatches internal helper modes before the main program's
// flag parsing. cmd/artex/main.go calls it at the very top of main().
func HandleHelperArgs(args []string) (handled bool, code int) {
	if len(args) < 2 {
		return false, 0
	}
	switch args[1] {
	case helperLauncherArg:
		return true, launcherMain()
	case helperInnerArg:
		return true, innerMain()
	case helperBridgeArg:
		return true, RunBridge(args[2:])
	default:
		return false, 0
	}
}

// RunBridge attaches to an existing sandbox stdio session and relays the
// helper's own stdin/stdout to it. Used by the server as the process behind
// mcp.NewStdioClient. When stdin closes (or the session closes stdout) the
// bridge closes the attach connection, which terminates and cleans the
// sandboxed session on the runner.
func RunBridge(args []string) int {
	fs := flag.NewFlagSet(helperBridgeArg, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	socket := fs.String("socket", "", "runner Unix socket path")
	sessionID := fs.String("session", "", "sandbox session id")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*socket) == "" || strings.TrimSpace(*sessionID) == "" {
		fmt.Fprintln(os.Stderr, "artex-sandbox-bridge: --socket and --session are required")
		return 2
	}
	client := NewClient(*socket)
	conn, err := client.AttachSession(context.Background(), *sessionID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-bridge: attach failed: %v\n", err)
		return 1
	}
	connClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(os.Stdout, conn)
		close(connClosed)
		_ = conn.Close()
	}()
	stdinDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		close(stdinDone)
		_ = conn.Close()
	}()
	select {
	case <-stdinDone:
		<-connClosed
	case <-connClosed:
		// Remote side ended (or closed stdout). Close conn and let the helper
		// process exit; the blocked stdin reader dies with the process.
		_ = conn.Close()
	}
	return 0
}

func launcherMain() int {
	raw := os.Getenv(helperEnvCfg)
	var cfg helperConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-launcher: invalid config: %v\n", err)
		return 126
	}
	if os.Getuid() != cfg.OuterUID || os.Getgid() != cfg.OuterGID {
		fmt.Fprintf(os.Stderr, "artex-sandbox-launcher: credential mismatch uid=%d gid=%d want=%d:%d\n",
			os.Getuid(), os.Getgid(), cfg.OuterUID, cfg.OuterGID)
		return 126
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-launcher: executable: %v\n", err)
		return 126
	}
	cmd := exec.Command(exe, helperInnerArg)
	cmd.Env = []string{helperEnvCfg + "=" + raw, "PATH=" + childPath}
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: cfg.OuterUID, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: cfg.OuterGID, Size: 1}},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGKILL,
	}
	err = cmd.Run()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	fmt.Fprintf(os.Stderr, "artex-sandbox-launcher: inner start failed: %v\n", err)
	return 126
}

func innerMain() int {
	var cfg helperConfig
	if err := json.Unmarshal([]byte(os.Getenv(helperEnvCfg)), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-inner: invalid config: %v\n", err)
		return 125
	}
	if err := innerSetup(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-inner: setup failed: %v\n", err)
		return 125
	}
	return 125
}

func innerSetup(cfg helperConfig) error {
	if len(cfg.Argv) == 0 || !filepath.IsAbs(cfg.Argv[0]) {
		return fmt.Errorf("invalid argv")
	}
	if os.Getuid() != 0 || os.Getgid() != 0 {
		return fmt.Errorf("inner must run as namespace root")
	}
	var script []byte
	var err error
	if cfg.ScriptPath != "" {
		// Read the command script from the host run directory before pivot_root;
		// it is copied into the rootfs /tmp and is the only script path visible
		// to the child (argv only contains /tmp/cmd.sh, never the body).
		script, err = os.ReadFile(cfg.ScriptPath)
		if err != nil {
			return fmt.Errorf("read script: %w", err)
		}
	}
	var caPEM []byte
	if cfg.CAPath != "" {
		caPEM, err = os.ReadFile(cfg.CAPath)
		if err != nil {
			return fmt.Errorf("read ca: %w", err)
		}
	}
	if err := unix.Sethostname([]byte(cfg.Hostname)); err != nil {
		return fmt.Errorf("sethostname: %w", err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make / private: %w", err)
	}
	rootfs := filepath.Join(cfg.RunDir, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		return fmt.Errorf("mkdir rootfs: %w", err)
	}
	if err := unix.Mount("tmpfs", rootfs, "tmpfs", 0, "size=384m,mode=0755"); err != nil {
		return fmt.Errorf("mount rootfs tmpfs: %w", err)
	}
	for _, d := range []string{"usr", "etc", "opt", "var", "proc", "sys", "dev", "tmp", "run", "root", "workspace", "ms-playwright"} {
		mode := os.FileMode(0o755)
		if d == "root" {
			mode = 0o700
		}
		if err := os.MkdirAll(filepath.Join(rootfs, d), mode); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	// Replicate Debian merged-/usr symlinks (/bin -> usr/bin, etc.).
	for _, n := range []string{"bin", "sbin", "lib", "lib64", "lib32"} {
		target, lerr := os.Readlink("/" + n)
		if lerr == nil {
			if err := os.Symlink(target, filepath.Join(rootfs, n)); err != nil && !os.IsExist(err) {
				return fmt.Errorf("symlink %s: %w", n, err)
			}
			continue
		}
		if _, serr := os.Lstat("/" + n); serr == nil {
			dst := filepath.Join(rootfs, n)
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return err
			}
			if err := bindRO("/"+n, dst); err != nil {
				return fmt.Errorf("bindRO /%s: %w", n, err)
			}
		}
	}
	// Read-only host toolchain/runtime trees. /etc and /var are read-only binds
	// from the sidecar container, which holds no campaign secrets (documented in
	// RUNNER.md); the sandbox broker, /app and run directory are not mounted.
	for _, src := range []string{"/usr", "/etc", "/opt", "/var", "/ms-playwright"} {
		if _, serr := os.Lstat(src); serr != nil {
			continue
		}
		dst := filepath.Join(rootfs, src)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		if err := bindRO(src, dst); err != nil {
			return fmt.Errorf("bindRO %s: %w", src, err)
		}
	}
	// Expose only this run's exact WorkingDir as /workspace.
	if err := unix.Mount(cfg.Workspace, filepath.Join(rootfs, "workspace"), "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind workspace: %w", err)
	}
	// Hide raw tool binaries mirroring the production sidecar policy.
	for _, p := range []string{"/opt/artex-tools/bin", "/opt/sqlmap"} {
		dst := filepath.Join(rootfs, p)
		if _, serr := os.Stat(dst); serr != nil {
			continue
		}
		if err := unix.Mount("tmpfs", dst, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m,mode=0755"); err != nil {
			return fmt.Errorf("hide %s: %w", p, err)
		}
	}
	// Private /tmp and /run.
	tmpDir := filepath.Join(rootfs, "tmp")
	if err := unix.Mount("tmpfs", tmpDir, "tmpfs", 0, "size=256m,mode=1777"); err != nil {
		return fmt.Errorf("mount /tmp: %w", err)
	}
	if err := unix.Mount("tmpfs", filepath.Join(rootfs, "run"), "tmpfs", 0, "size=16m,mode=0755"); err != nil {
		return fmt.Errorf("mount /run: %w", err)
	}
	if cfg.ScriptPath != "" {
		scriptDst := filepath.Join(tmpDir, "cmd.sh")
		if err := os.WriteFile(scriptDst, script, 0o400); err != nil {
			return fmt.Errorf("write cmd.sh: %w", err)
		}
		if err := os.Chmod(scriptDst, 0o400); err != nil {
			return fmt.Errorf("chmod cmd.sh: %w", err)
		}
	}
	if len(caPEM) > 0 {
		caDst := filepath.Join(rootfs, DefaultCARuntimePath)
		if err := os.WriteFile(caDst, caPEM, 0o400); err != nil {
			return fmt.Errorf("write ca: %w", err)
		}
		if err := os.Chmod(caDst, 0o400); err != nil {
			return fmt.Errorf("chmod ca: %w", err)
		}
	}
	// Private /dev with minimal device bind mounts plus private /dev/shm and /dev/pts.
	devDir := filepath.Join(rootfs, "dev")
	if err := unix.Mount("tmpfs", devDir, "tmpfs", 0, "size=16m,mode=0755"); err != nil {
		return fmt.Errorf("mount /dev: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(devDir, "shm"), 0o1777); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", filepath.Join(devDir, "shm"), "tmpfs", 0, "size=512m,mode=1777"); err != nil {
		return fmt.Errorf("mount /dev/shm: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(devDir, "pts"), 0o755); err != nil {
		return err
	}
	if err := unix.Mount("devpts", filepath.Join(devDir, "pts"), "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620"); err != nil {
		_ = os.Remove(filepath.Join(devDir, "pts"))
	} else {
		_ = os.Symlink("pts/ptmx", filepath.Join(devDir, "ptmx"))
	}
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"} {
		if _, serr := os.Stat(dev); serr != nil {
			continue
		}
		dst := filepath.Join(devDir, filepath.Base(dev))
		if f, cerr := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o666); cerr == nil {
			_ = f.Close()
		}
		_ = unix.Mount(dev, dst, "", unix.MS_BIND, "")
	}
	_ = os.Symlink("/proc/self/fd", filepath.Join(devDir, "fd"))
	_ = os.Symlink("/proc/self/fd/0", filepath.Join(devDir, "stdin"))
	_ = os.Symlink("/proc/self/fd/1", filepath.Join(devDir, "stdout"))
	_ = os.Symlink("/proc/self/fd/2", filepath.Join(devDir, "stderr"))
	// Private /proc showing only this PID namespace.
	if err := unix.Mount("proc", filepath.Join(rootfs, "proc"), "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc (requires sidecar seccomp/apparmor + systempaths=unconfined or maskedPaths adjustment): %w", err)
	}
	// pivot_root into the private rootfs and detach the old root.
	oldroot := filepath.Join(rootfs, ".oldroot")
	if err := os.MkdirAll(oldroot, 0o700); err != nil {
		return err
	}
	if err := pivotRoot(rootfs, oldroot); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir /: %w", err)
	}
	if err := unix.Unmount("/.oldroot", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	_ = os.Remove("/.oldroot")

	setLimit := func(res int, val uint64) error {
		rl := &unix.Rlimit{Cur: val, Max: val}
		return unix.Setrlimit(res, rl)
	}
	_ = setLimit(unix.RLIMIT_CORE, 0)
	if cfg.NoFile > 0 {
		if err := setLimit(unix.RLIMIT_NOFILE, cfg.NoFile); err != nil {
			return fmt.Errorf("rlimit nofile: %w", err)
		}
	}
	if cfg.FSize > 0 {
		if err := setLimit(unix.RLIMIT_FSIZE, cfg.FSize); err != nil {
			return fmt.Errorf("rlimit fsize: %w", err)
		}
	}
	if cfg.NProc > 0 {
		if err := setLimit(unix.RLIMIT_NPROC, cfg.NProc); err != nil {
			return fmt.Errorf("rlimit nproc: %w", err)
		}
	}
	cpuSecs := uint64(cfg.TimeoutMS/1000) + 5
	if cpuSecs < 5 {
		cpuSecs = 5
	}
	_ = setLimit(unix.RLIMIT_CPU, cpuSecs)

	// Drop all capabilities in the nested userns and clear the bounding set.
	// Inner uid 0 maps to the run's unique outer UID and can never regain
	// capabilities across exec (bounding set 0 + no_new_privs + locked
	// NOROOT/NO_SETUID_FIXUP securebits).
	const securebits = 0x0f // SECBIT_NOROOT|LOCKED|SECBIT_NO_SETUID_FIXUP|LOCKED
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, securebits, 0, 0, 0); err != nil {
		return fmt.Errorf("securebits: %w", err)
	}
	for c := 0; c <= 40; c++ {
		_ = unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0)
	}
	_ = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
	if err := capsetZero(); err != nil {
		return fmt.Errorf("capset zero: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := installSeccomp(); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	if err := unix.Chdir("/workspace"); err != nil {
		return fmt.Errorf("chdir /workspace: %w", err)
	}
	if err := unix.Exec(cfg.Argv[0], cfg.Argv, cfg.Env); err != nil {
		return fmt.Errorf("exec %s: %w", cfg.Argv[0], err)
	}
	return nil
}

func bindRO(src, dst string) error {
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	if err := unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID, ""); err != nil {
		return fmt.Errorf("remount ro: %w", err)
	}
	return nil
}

func pivotRoot(newRoot, putOld string) error {
	nr, err := unix.BytePtrFromString(newRoot)
	if err != nil {
		return err
	}
	po, err := unix.BytePtrFromString(putOld)
	if err != nil {
		return err
	}
	_, _, e := unix.Syscall(unix.SYS_PIVOT_ROOT, uintptr(unsafe.Pointer(nr)), uintptr(unsafe.Pointer(po)), 0)
	if e != 0 {
		return e
	}
	return nil
}

type capUserHeader struct {
	Version uint32
	Pid     int32
}

type capUserData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

func capsetZero() error {
	hdr := capUserHeader{Version: 0x20080522}
	data := [2]capUserData{}
	_, _, e := unix.Syscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	if e != 0 {
		return e
	}
	return nil
}

// ---------------------------------------------------------------------------
// seccomp BPF allowlist (x86_64 only).
// ---------------------------------------------------------------------------

const (
	bpfLD        = 0x00
	bpfW         = 0x00
	bpfABS       = 0x20
	bpfALU       = 0x04
	bpfAND       = 0x50
	bpfJMP       = 0x05
	bpfJEQ       = 0x10
	bpfK         = 0x00
	bpfRET       = 0x06
	seccompAllow = 0x7fff0000
	seccompErrno = 0x00050000
	seccompKill  = 0x80000000
	auditX8664   = 0xc000003e
)

type sockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *sockFilter
}

func bpfStmt(code uint16, k uint32) sockFilter { return sockFilter{Code: code, K: k} }
func bpfJump(code uint16, k uint32, jt, jf uint8) sockFilter {
	return sockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

func installSeccomp() error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("seccomp allowlist only supported on amd64 (got %s)", runtime.GOARCH)
	}
	prog := []sockFilter{
		bpfStmt(bpfLD|bpfW|bpfABS, 4), // seccomp_data.arch
		bpfJump(bpfJMP|bpfJEQ|bpfK, auditX8664, 1, 0),
		bpfStmt(bpfRET|bpfK, seccompKill),
		bpfStmt(bpfLD|bpfW|bpfABS, 0), // seccomp_data.nr
	}
	// clone3 -> ENOSYS so glibc falls back to clone (which is filtered below).
	prog = append(prog,
		bpfJump(bpfJMP|bpfJEQ|bpfK, 435, 0, 1),
		bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.ENOSYS)),
	)
	// clone(flags,...) with any CLONE_NEW* bit -> EPERM, otherwise allow.
	// CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET = 0x7e020000.
	prog = append(prog,
		bpfJump(bpfJMP|bpfJEQ|bpfK, 56, 0, 5),
		bpfStmt(bpfLD|bpfW|bpfABS, 16), // args[0] low 32 bits
		bpfStmt(bpfALU|bpfAND|bpfK, 0x7e020000),
		bpfJump(bpfJMP|bpfJEQ|bpfK, 0, 1, 0),
		bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.EPERM)),
		bpfStmt(bpfRET|bpfK, seccompAllow),
	)
	// socket(AF_PACKET, ...) -> EPERM, otherwise allow.
	prog = append(prog,
		bpfJump(bpfJMP|bpfJEQ|bpfK, 41, 0, 4),
		bpfStmt(bpfLD|bpfW|bpfABS, 16),
		bpfJump(bpfJMP|bpfJEQ|bpfK, 17, 0, 1),
		bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.EPERM)),
		bpfStmt(bpfRET|bpfK, seccompAllow),
	)
	for _, nr := range seccompAllowedSyscalls {
		prog = append(prog,
			bpfJump(bpfJMP|bpfJEQ|bpfK, nr, 0, 1),
			bpfStmt(bpfRET|bpfK, seccompAllow),
		)
	}
	prog = append(prog, bpfStmt(bpfRET|bpfK, seccompErrno|uint32(unix.EPERM)))
	if len(prog) >= 4096 {
		return fmt.Errorf("seccomp filter too large (%d instructions)", len(prog))
	}
	fprog := sockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	_, _, e := unix.Syscall(unix.SYS_PRCTL, 22 /*PR_SET_SECCOMP*/, 2 /*SECCOMP_MODE_FILTER*/, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		return e
	}
	return nil
}
