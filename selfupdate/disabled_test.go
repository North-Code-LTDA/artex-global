package selfupdate

import "testing"

func TestDisabledEnv(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "yes", "on"} {
		t.Setenv("ARTEX_SELFUPDATE_DISABLED", v)
		if !Disabled() {
			t.Fatalf("Disabled() false for %q", v)
		}
	}
	for _, v := range []string{"", "0", "false", "off", "no"} {
		t.Setenv("ARTEX_SELFUPDATE_DISABLED", v)
		if Disabled() {
			t.Fatalf("Disabled() true for %q", v)
		}
	}
	if Repo != "North-Code-LTDA/artex-global" {
		t.Fatalf("Repo = %q, want fork", Repo)
	}
}
