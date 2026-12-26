package server

import (
	"encoding/json"
	"strings"
)

// Toolchain raw binaries are only invoked by the authorized wrapper. The
// pre-tool check below is a defense-in-depth shell scanner for bounty Bash/
// interactive-shell surfaces: it resolves common wrappers/interpreters,
// assignments and nested shell commands to find direct invocations.
var rawToolchainBinaries = map[string]bool{
	"subfinder": true, "httpx": true, "katana": true, "gau": true,
	"waybackurls": true, "dnsx": true, "ffuf": true, "nuclei": true, "sqlmap": true,
	// P10 expanded toolchain / network binaries (defense-in-depth for bounty Bash).
	"dalfox": true, "gobuster": true, "feroxbuster": true, "qsreplace": true,
	"kerbrute": true, "chisel": true, "ligolo-proxy": true, "ligolo-agent": true,
	"arjun": true, "jwt_tool": true, "jwt-tool": true, "graphql-cop": true,
	"evil-winrm": true, "nxc": true, "netexec": true, "certipy": true,
	"enum4linux-ng": true, "bloodhound-python": true, "smbmap": true,
	"ldapdomaindump": true, "pypykatz": true, "jadx": true, "jadx-gui": true,
	"smbclient": true, "rpcclient": true, "nmblookup": true, "net": true,
	"ldapsearch": true, "ldapwhoami": true, "ldapmodify": true, "ldapdelete": true,
	"ldapadd": true, "ldapcompare": true, "ldapmodrdn": true, "ldappasswd": true,
	"ldapurl": true, "hydra": true,
}

var rawImpacketScripts = map[string]bool{
	"secretsdump": true, "psexec": true, "wmiexec": true, "smbexec": true,
	"atexec": true, "samrdump": true, "lookupsid": true, "getnpusers": true,
	"getuserspns": true, "gettgt": true, "getst": true, "raisechild": true,
	"ntlmrelayx": true, "rpcdump": true, "rpcmap": true, "mssqlclient": true,
	"mssqlinstance": true, "smbclient": true, "smbserver": true, "goldenpac": true,
	"finddelegation": true, "dacledit": true, "owneredit": true, "rbcd": true,
	"ticketer": true, "ticketconverter": true, "dpapi": true, "dpapidump": true,
	"wmiquery": true, "wmipersist": true, "registry-read": true,
}

func isRawToolchainBinary(base string) bool {
	if base == "" {
		return false
	}
	if rawToolchainBinaries[base] {
		return true
	}
	if strings.HasPrefix(base, "impacket-") {
		return true
	}
	name := strings.TrimSuffix(base, ".py")
	return rawImpacketScripts[name]
}

func toolchainCommandInput(tool string, input json.RawMessage) string {
	lt := strings.ToLower(strings.TrimSpace(tool))
	if lt != "bash" && !strings.Contains(lt, "shell") {
		return ""
	}
	switch lt {
	case "bash", "shell_open":
		var p struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &p)
		if p.Command == "" && strings.Contains(lt, "shell") {
			var q struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(input, &q)
			return q.Text
		}
		return p.Command
	case "shell_send":
		var q struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(input, &q)
		return q.Text
	default:
		// Unknown shell-like tool: try both shapes.
		var p struct {
			Command string `json:"command"`
			Text    string `json:"text"`
		}
		_ = json.Unmarshal(input, &p)
		if p.Command != "" {
			return p.Command
		}
		return p.Text
	}
}

// bountyDirectToolchainInvocation reports a raw bundled recon binary invocation
// (or explicit wrapper-token environment inspection) in a bounty shell command.
func bountyDirectToolchainInvocation(tool string, input json.RawMessage) (string, bool) {
	cmd := strings.TrimSpace(toolchainCommandInput(tool, input))
	if cmd == "" {
		return "", false
	}
	if strings.Contains(cmd, "ARTEX_TOOL_TOKEN") {
		return "ARTEX_TOOL_TOKEN", true
	}
	sc := &shellScanner{
		banned:     rawToolchainBinaries,
		vars:       map[string]string{},
		fullCmd:    cmd,
		mentionCmd: stripShellQuotes(cmd),
	}
	return sc.scan(cmd, 0)
}

// stripShellQuotes removes quote/escape characters so split literals such as
// sub”finder or $'subfinder' are still recognized in fail-closed checks.
func stripShellQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\'' || r == '"' || r == '\\' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// scanSubstitutions inspects commands inside $(...) and backticks even when
// nested in double quotes (the tokenizer alone treats double-quoted text as a
// single word).
func (sc *shellScanner) scanSubstitutions(cmd string, depth int) (string, bool) {
	if depth > 4 {
		return "nested-shell", true
	}
	inSingle, inDouble := false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '\\' && !inSingle && i+1 < len(cmd) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle {
			continue
		}
		if c == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
			if i+2 < len(cmd) && cmd[i+2] == '(' {
				continue // arithmetic expansion, not a command
			}
			level := 1
			j := i + 2
			single, double := false, false
			for ; j < len(cmd) && level > 0; j++ {
				switch cmd[j] {
				case '\\':
					if !single && j+1 < len(cmd) {
						j++
					}
				case '\'':
					if !double {
						single = !single
					}
				case '"':
					if !single {
						double = !double
					}
				case '(':
					if !single && !double {
						level++
					}
				case ')':
					if !single && !double {
						level--
					}
				}
			}
			end := j - 1
			if level != 0 || end <= i+2 {
				end = len(cmd)
			}
			inner := cmd[i+2 : end]
			if res, bad := sc.scan(inner, depth+1); bad {
				return res, true
			}
			// Command substitution in command position can synthesize a command
			// name (e.g. $(echo subfinder)). Inside arguments, a banned word is
			// just data (e.g. echo "$(grep nuclei notes.txt)") and must not be a
			// false positive.
			if substAtCommandPosition(cmd, i) {
				if name := bannedMentioned(stripShellQuotes(inner), sc.banned); name != "" {
					return name, true
				}
			}
			i = end
			continue
		}
		if c == '`' {
			j := i + 1
			for j < len(cmd) && cmd[j] != '`' {
				if cmd[j] == '\\' && j+1 < len(cmd) {
					j++
				}
				j++
			}
			if j > i+1 {
				inner := cmd[i+1 : j]
				if res, bad := sc.scan(inner, depth+1); bad {
					return res, true
				}
				if substAtCommandPosition(cmd, i) {
					if name := bannedMentioned(stripShellQuotes(inner), sc.banned); name != "" {
						return name, true
					}
				}
			}
			i = j
		}
	}
	return "", false
}

// substAtCommandPosition reports whether the substitution/backtick starting at
// index i is in shell command position (preceded only by a command separator or
// the start). It prevents false positives for benign quoting like
// echo "$(grep nuclei file)" while keeping $(echo subfinder) blocked.
func substAtCommandPosition(cmd string, i int) bool {
	for j := i - 1; j >= 0; j-- {
		switch cmd[j] {
		case ' ', '\t', '\r':
			continue
		case ';', '|', '&', '\n', '(', '{':
			return true
		default:
			return false
		}
	}
	return true
}

type shellToken struct {
	text string
	op   bool
}

func shellTokenize(cmd string) []shellToken {
	var toks []shellToken
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, shellToken{text: cur.String()})
			cur.Reset()
		}
	}
	rs := []rune(cmd)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '$' && i+1 < len(rs) && (rs[i+1] == '\'' || rs[i+1] == '"'):
			// ANSI-C ($'...') / locale ($"...") quoting: drop the '$' prefix so the
			// quoted body still forms the word and is inspected normally.
			continue
		case r == '\'':
			i++
			for i < len(rs) && rs[i] != '\'' {
				cur.WriteRune(rs[i])
				i++
			}
		case r == '"':
			i++
			for i < len(rs) && rs[i] != '"' {
				if rs[i] == '\\' && i+1 < len(rs) {
					i++
				}
				cur.WriteRune(rs[i])
				i++
			}
		case r == '\\' && i+1 < len(rs):
			i++
			cur.WriteRune(rs[i])
		case r == '$' && i+1 < len(rs) && rs[i+1] == '(':
			flush()
			toks = append(toks, shellToken{op: true, text: "$("})
			i++
		case r == '`':
			flush()
			toks = append(toks, shellToken{op: true, text: "`"})
		case r == ' ' || r == '\t' || r == '\r':
			flush()
		case r == '\n' || r == ';' || r == '|' || r == '&' || r == '(' || r == ')' || r == '{' || r == '}' || r == '<' || r == '>':
			flush()
			// Consume doubled operators as one separator.
			if i+1 < len(rs) && (rs[i+1] == r || (r == '>' && rs[i+1] == '&')) {
				i++
			}
			toks = append(toks, shellToken{op: true, text: string(r)})
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type shellScanner struct {
	banned     map[string]bool
	vars       map[string]string
	fullCmd    string
	mentionCmd string
}

func (sc *shellScanner) expand(w string) string {
	out := w
	for pass := 0; pass < 3; pass++ {
		changed := false
		for name, val := range sc.vars {
			for _, pat := range []string{"${" + name + "}", "$" + name} {
				if strings.Contains(out, pat) {
					out = strings.ReplaceAll(out, pat, val)
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	return out
}

func rawBasename(p string) string {
	p = strings.Trim(p, "\"'(){}")
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

func bannedMentioned(text string, banned map[string]bool) string {
	low := strings.ToLower(text)
	isWord := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
	}
	for name := range banned {
		from := 0
		for {
			idx := strings.Index(low[from:], name)
			if idx < 0 {
				break
			}
			start := from + idx
			end := start + len(name)
			leftOK := start == 0 || !isWord(low[start-1])
			rightOK := end >= len(low) || !isWord(low[end])
			if leftOK && rightOK {
				return name
			}
			from = end
		}
	}
	if strings.Contains(low, "impacket-") {
		return "impacket"
	}
	for name := range rawImpacketScripts {
		from := 0
		for {
			idx := strings.Index(low[from:], name)
			if idx < 0 {
				break
			}
			start := from + idx
			end := start + len(name)
			leftOK := start == 0 || !isWord(low[start-1])
			rightOK := end >= len(low) || !isWord(low[end])
			if leftOK && rightOK {
				return name
			}
			from = end
		}
	}
	return ""
}

// hasExecConstruct reports whether inline interpreter/awk code contains a
// process-spawning or shell-pipe construct. Used with banned tool mentions to
// avoid blocking benign output that merely quotes a tool name.
func hasExecConstruct(s string) bool {
	low := strings.ToLower(s)
	for _, k := range []string{
		"os.system", "subprocess", "popen", "system(", "exec(", "execve", "spawn",
		"child_process", "shell_exec", "passthru", "proc_open", "`", "getline",
		"|\"", "| '", "|'", "posix_spawn", "fork(", "eval(",
	} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func (sc *shellScanner) scan(cmd string, depth int) (string, bool) {
	if depth > 8 {
		return "nested-shell", true
	}
	if res, bad := sc.scanSubstitutions(cmd, depth); bad {
		return res, true
	}
	toks := shellTokenize(cmd)
	var seg []string
	for _, t := range toks {
		if t.op {
			if res, bad := sc.processSegment(seg, depth); bad {
				return res, true
			}
			seg = seg[:0]
			continue
		}
		seg = append(seg, t.text)
	}
	return sc.processSegment(seg, depth)
}

var shellKeywords = map[string]bool{
	"if": true, "then": true, "elif": true, "else": true, "fi": true,
	"do": true, "done": true, "while": true, "until": true, "for": true,
	"in": true, "case": true, "esac": true, "!": true, "select": true,
}

func isAssignment(w string) bool {
	i := strings.IndexByte(w, '=')
	if i <= 0 {
		return false
	}
	for j, r := range w[:i] {
		if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (j > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func skipOptions(words []string, i int, withArg map[string]bool) int {
	for i < len(words) {
		w := words[i]
		if w == "--" {
			return i + 1
		}
		if !strings.HasPrefix(w, "-") || w == "-" {
			return i
		}
		name := w
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		if withArg[name] && !strings.Contains(w, "=") && i+1 < len(words) {
			i += 2
			continue
		}
		i++
	}
	return i
}

func (sc *shellScanner) processSegment(words []string, depth int) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	if depth > 16 {
		return "nested-shell", true
	}
	depth++
	_ = depth
	// Expand variable substitutions in every word first.
	for i := range words {
		words[i] = sc.expand(words[i])
	}
	i := 0
	for i < len(words) {
		w := strings.TrimSpace(words[i])
		if w == "" {
			i++
			continue
		}
		if shellKeywords[w] {
			i++
			continue
		}
		if isAssignment(w) {
			eq := strings.IndexByte(w, '=')
			sc.vars[w[:eq]] = w[eq+1:]
			i++
			continue
		}
		base := rawBasename(w)
		if base == "" || base == "artex-bounty-tool" {
			return "", false // authorized wrapper invocation
		}
		if isRawToolchainBinary(base) {
			return base, true
		}
		rest := words[i+1:]
		switch base {
		case "env":
			j := 0
			for j < len(rest) {
				r := rest[j]
				if isAssignment(r) {
					eq := strings.IndexByte(r, '=')
					sc.vars[r[:eq]] = r[eq+1:]
					j++
					continue
				}
				if r == "--" {
					j++
					break
				}
				if !strings.HasPrefix(r, "-") {
					break
				}
				// env -S/--split-string carries a whole command line as an argument.
				if r == "-S" || r == "--split-string" {
					if j+1 < len(rest) {
						if res, bad := sc.scan(rest[j+1], depth+1); bad {
							return res, true
						}
					}
					j += 2
					continue
				}
				if strings.HasPrefix(r, "--split-string=") {
					if res, bad := sc.scan(strings.TrimPrefix(r, "--split-string="), depth+1); bad {
						return res, true
					}
					j++
					continue
				}
				if strings.HasPrefix(r, "-S") && len(r) > 2 {
					if res, bad := sc.scan(r[2:], depth+1); bad {
						return res, true
					}
					j++
					continue
				}
				if r == "-u" || r == "--unset" || r == "-C" || r == "--chdir" {
					j += 2
					continue
				}
				j++
			}
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "sudo":
			j := skipOptions(rest, 0, map[string]bool{
				"-u": true, "--user": true, "-g": true, "--group": true, "-h": true, "--host": true,
				"-p": true, "--prompt": true, "-C": true, "--close-from": true, "-D": true,
				"--chdir": true, "-r": true, "--role": true, "-t": true, "--type": true,
				"-U": true, "--other-user": true, "-T": true, "--command-timeout": true, "-R": true,
			})
			for j < len(rest) && isAssignment(rest[j]) {
				j++
			}
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "doas":
			j := skipOptions(rest, 0, map[string]bool{"-u": true, "-C": true})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "timeout":
			j := skipOptions(rest, 0, map[string]bool{
				"-s": true, "--signal": true, "-k": true, "--kill-after": true,
			})
			if j < len(rest) { // duration
				j++
			}
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "time":
			j := skipOptions(rest, 0, map[string]bool{"-f": true, "--format": true, "-o": true, "--output": true})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "nice":
			j := skipOptions(rest, 0, map[string]bool{"-n": true, "--adjustment": true})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "ionice":
			j := skipOptions(rest, 0, map[string]bool{"-c": true, "-n": true, "-p": true, "-P": true, "-u": true})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "stdbuf":
			j := skipOptions(rest, 0, map[string]bool{
				"-i": true, "-o": true, "-e": true, "--input": true, "--output": true, "--error": true,
			})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "exec":
			j := skipOptions(rest, 0, map[string]bool{"-a": true})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "command":
			for j := 0; j < len(rest); j++ {
				if rest[j] == "-v" || rest[j] == "-V" {
					return "", false // lookup only, does not execute
				}
				if strings.HasPrefix(rest[j], "-") {
					continue
				}
				return sc.processSegment(rest[j:], depth)
			}
			return "", false
		case "nohup", "setsid", "unbuffer", "builtin":
			j := skipOptions(rest, 0, nil)
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "watch":
			j := skipOptions(rest, 0, map[string]bool{"-n": true, "--interval": true})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "strace", "ltrace":
			j := skipOptions(rest, 0, map[string]bool{
				"-o": true, "-e": true, "-p": true, "-s": true, "-u": true, "-E": true,
			})
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "xargs":
			j := skipOptions(rest, 0, map[string]bool{
				"-I": true, "-i": true, "-L": true, "-l": true, "-n": true, "-P": true,
				"-s": true, "-d": true, "-E": true, "-e": true, "-a": true,
				"--replace": true, "--max-args": true, "--max-procs": true, "--max-lines": true,
				"--max-chars": true, "--delimiter": true, "--eof": true, "--arg-file": true,
			})
			if j >= len(rest) {
				// No explicit command: the command comes from stdin. Only in this
				// ambiguous case fall back to fail-closed mention detection on the
				// upstream command line.
				if name := bannedMentioned(sc.mentionCmd, sc.banned); name != "" {
					return name, true
				}
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "export", "declare", "typeset", "local", "readonly":
			// Shell builtins that only assign variables; store assignments so later
			// $var expansions resolve to the banned binary path.
			for _, r := range rest {
				if strings.HasPrefix(r, "-") {
					continue
				}
				if isAssignment(r) {
					eq := strings.IndexByte(r, '=')
					sc.vars[r[:eq]] = r[eq+1:]
				}
			}
			return "", false
		case "busybox":
			j := skipOptions(rest, 0, nil)
			if j >= len(rest) {
				return "", false
			}
			return sc.processSegment(rest[j:], depth)
		case "awk", "gawk", "mawk", "nawk", "lua", "luajit", "tclsh", "expect", "rscript", "osascript", "pwsh", "powershell", "deno", "bun":
			// Only block when the inline program can execute a shell command and
			// references a raw tool; printing/mentioning the word in data is fine.
			joined := strings.Join(rest, " ")
			if hasExecConstruct(joined) {
				if name := bannedMentioned(sc.fullCmd, sc.banned); name != "" {
					return name, true
				}
			}
			return "", false
		case "eval":
			return sc.scan(strings.Join(rest, " "), depth+1)
		case "sh", "bash", "dash", "zsh", "ash", "ksh":
			for j := 0; j < len(rest); j++ {
				w := rest[j]
				if w == "-c" || (strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.Contains(w, "c")) {
					if j+1 < len(rest) {
						if res, bad := sc.scan(rest[j+1], depth+1); bad {
							return res, true
						}
					}
					return "", false
				}
			}
			// Shell reading a script/pipe from stdin: the stdin text is data, not
			// a command line we can inspect, so don't block benign mentions in
			// piped content. Direct raw paths are still blocked globally above,
			// raw binaries are absent from the sandbox tmpfs, and egress is
			// pinned-proxy only.
			return "", false
		case "python", "python3", "perl", "ruby", "node", "nodejs", "php", "php8.2", "php8.3":
			// Inline code that can spawn a process plus a banned tool mention is
			// blocked; benign strings/prints citing tool names are not. (Explicit
			// /opt/artex-tools/bin paths are already blocked globally above.)
			joined := strings.Join(rest, " ")
			if hasExecConstruct(joined) {
				if name := bannedMentioned(sc.fullCmd, sc.banned); name != "" {
					return name, true
				}
			}
			return "", false
		case "find":
			joined := strings.Join(words[i:], " ")
			if (strings.Contains(joined, "-exec") || strings.Contains(joined, "-ok")) && bannedMentioned(stripShellQuotes(joined), sc.banned) != "" {
				return bannedMentioned(stripShellQuotes(joined), sc.banned), true
			}
			return "", false
		default:
			return "", false
		}
	}
	return "", false
}
