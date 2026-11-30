package qw

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRefreshRotationAndCatalog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case EpDTRefresh:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["target"] != "c" || body["refresh_token"] != "old" {
				t.Errorf("refresh body %v", body)
			}
			_, _ = w.Write([]byte(`{"device_token":"new","refresh_token":"next","expires_in":604800}`))
		case EpChatModes:
			w.WriteHeader(http.StatusServiceUnavailable)
		case EpModels:
			_, _ = w.Write([]byte(`{"qwork":[{"key":"pro","enable":true,"price_factor":1},{"key":"new-model","enable":true,"price_factor":0}]}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	c := New().Configure("", 0, srv.URL)
	a := &Auth{UID: "u", AccessToken: "old", RefreshToken: "old"}
	before := time.Now().Unix()
	if err := c.RefreshToken(a); err != nil {
		t.Fatal(err)
	}
	if a.AccessToken != "new" || a.RefreshToken != "next" || a.ExpiresAt < before+604799 {
		t.Fatalf("refresh: %+v", a)
	}
	ms, err := c.FetchModels(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || !ms[1].RateExplicit || ms[1].PriceFactor != 0 {
		t.Fatalf("models: %+v", ms)
	}
}
