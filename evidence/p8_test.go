package evidence

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestP8AutoBindCapsConfigurable(t *testing.T) {
	prevCap, prevPre := MaxAutoBindPerFinding, AutoBindPrefilterLimit
	t.Cleanup(func() { SetAutoBindLimits(prevCap, prevPre) })
	SetAutoBindLimits(3, 1234)
	if MaxAutoBindPerFinding != 3 || AutoBindPrefilterLimit != 1234 {
		t.Fatalf("SetAutoBindLimits not applied: %d/%d", MaxAutoBindPerFinding, AutoBindPrefilterLimit)
	}
	fx := newP5Fixture(t, "p8autobind")
	ctx := context.Background()
	now := time.Now().UTC()
	addVerifiedVerification(t, fx.pg, fx, now.Add(-5*time.Minute), now)
	reqHead := "GET /api/users/1 HTTP/1.1\r\nHost: " + fx.host + "\r\n"
	respHead := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
	for i := 0; i < 6; i++ {
		seedP5Exchange(t, fx.tr, fmt.Sprintf("p8match-%d", i), now.Add(-time.Duration(20+i)*time.Second),
			fx.host, "GET", fmt.Sprintf("https://%s/api/users/1?p=%d", fx.host, i), reqHead, respHead, nil, []byte("ok"))
	}
	added, err := fx.store.AutoBindFindingTraffic(ctx, fx.findingID)
	if err != nil {
		t.Fatal(err)
	}
	if added != 3 {
		t.Fatalf("configured auto-bind cap not enforced: added=%d want 3", added)
	}
}
