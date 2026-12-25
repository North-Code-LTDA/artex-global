package agent

import "net/url"

// displayProxyAddr strips proxy credentials from an address before rendering it
// into prompts. The real proxy URL (with per-task credentials) is still injected
// only into the target tool environment.
func displayProxyAddr(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}
