package traffic

import (
	"net/http"
	"net/url"
	"testing"
)

func TestRecordExchangeFromEgressProxy(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	u, _ := url.Parse("https://api.example.com/v1/users?id=7")
	req := &http.Request{
		Method: "POST", URL: u, Proto: "HTTP/1.1",
		Header: http.Header{"Content-Type": {"application/json"}, "X-Test": {"1"}},
		Host:   "api.example.com",
	}
	resp := &http.Response{
		StatusCode: 201,
		Header:     http.Header{"Content-Type": {"application/json"}, "X-Resp": {"yes"}},
	}
	tr.RecordExchange(req, []byte(`{"a":1}`), resp, []byte(`{"ok":true}`))
	var host, method, rawURL, ct, reqHead, respHead string
	var status int
	if err := tr.DB().QueryRow(`SELECT host, method, url, status, content_type FROM exchanges`).Scan(&host, &method, &rawURL, &status, &ct); err != nil {
		t.Fatal(err)
	}
	if host != "api.example.com" || method != "POST" || rawURL != u.String() || status != 201 || ct != "application/json" {
		t.Fatalf("recorded exchange = host=%q method=%q url=%q status=%d ct=%q", host, method, rawURL, status, ct)
	}
	if err := tr.DB().QueryRow(`SELECT req_head, resp_head FROM exchange_bodies`).Scan(&reqHead, &respHead); err != nil {
		t.Fatal(err)
	}
	if reqHead == "" || respHead == "" {
		t.Fatalf("missing recorded headers: %q / %q", reqHead, respHead)
	}
}
