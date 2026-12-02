package qw

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"github.com/wild-work3/ww3-protocol/errkind"
)

func TestCatalogPriorityAndFallback(t *testing.T) {
	for _, tc := range []struct {
		name, modes string
		status      int
		want        string
		explicit    bool
	}{
		{"preferred", `{"qwork":[{"key":"new","enable":true,"price_factor":0,"is_vl":true,"is_reasoning":true,"max_input_tokens":300000,"i18n":{"display_name":{"zh":"新"}}}]}`, 200, "new", true},
		{"missing rate", `{"qwork":[{"key":"new","enable":true}]}`, 200, "new", false},
		{"empty", `{"qwork":[]}`, 200, "pro", true},
		{"failed", `{}`, 503, "pro", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cosy := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case EpChatModes:
					if r.Header.Get("Authorization") != "Bearer token" {
						t.Error("missing bearer")
					}
					w.WriteHeader(tc.status)
					fmt.Fprintf(w, `{"code":"ok","data":%s}`, tc.modes)
				case EpModels:
					cosy++
					if r.Header.Get("Cosy-Signature") == "" { /* COSY headers are checked by signing tests */
					}
					fmt.Fprint(w, `{"qwork":[{"key":"pro","enable":true,"price_factor":1}]}`)
				default:
					t.Errorf("unexpected %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			c := New().Configure("", 0, srv.URL)
			models, err := c.FetchModels(&Auth{UID: "u", AccessToken: "token"})
			if err != nil {
				t.Fatal(err)
			}
			if len(models) != 1 || models[0].ID != tc.want || models[0].RateExplicit != tc.explicit {
				t.Fatalf("%+v", models)
			}
			if (cosy > 0) != (tc.want == "pro") {
				t.Fatalf("fallback calls %d", cosy)
			}
			if tc.name == "preferred" && (!models[0].SupportsImages || !models[0].SupportsReasoning || models[0].ContextWindow != 180000) {
				t.Fatal(models[0])
			}
		})
	}
}
func TestClassifyStrict(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   errkind.Kind
	}{
		{429, "quota exceeded", errkind.SoftRate}, {403, "signature invalid", errkind.SessionDead},
		{403, "credit card", errkind.Client}, {503, "quota available", errkind.Server},
		{402, "", errkind.HardCredit}, {400, "insufficient credit", errkind.HardCredit},
		{400, "context length", errkind.PromptTooLong}, {403, "content filter", errkind.ContentBlocked},
	} {
		if got := Classify(tc.status, tc.body); got != tc.want {
			t.Errorf("%d %q: %v want %v", tc.status, tc.body, got, tc.want)
		}
	}
}
func TestChatStreamIdleWatchdog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {}\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := New().Configure("", 0, srv.URL)
	c.IdleTimeout = 40 * time.Millisecond
	rc, _, _, err := c.ChatStream(&Auth{UID: "u", AccessToken: "token"}, []byte(`{"model":"pro","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	buf := make([]byte, 1024)
	n, e := rc.Read(buf)
	if n == 0 || e != nil {
		t.Fatalf("first read %d %v", n, e)
	}
	_, e = rc.Read(buf)
	if !errors.Is(e, errIdle) {
		t.Fatalf("idle read: %v", e)
	}
}
func TestTruncatedSSE(t *testing.T) {
	for _, s := range []string{"data: {", "data: {}\n\ndata: {"} {
		truncated := false
		err := ParseNestedSSE(strings.NewReader(s), func(map[string]any) error { return nil }, &truncated)
		if err != nil || !truncated {
			t.Fatalf("%q: %v %v", s, err, truncated)
		}
	}
}
