package qw

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func testJWT() string {
	return "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"user_id":"u1","username":"nick","exp":1890000000}`)) + ".x"
}
func TestDeviceFlowMock(t *testing.T) {
	hits := 0
	var nonce, challenge string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PollPath {
			t.Errorf("unexpected path %s", r.URL.Path)
			return
		}
		if r.URL.Query().Get("nonce") != nonce || r.URL.Query().Get("challenge_method") != "S256" || r.URL.Query().Get("verifier") == "" {
			t.Errorf("bad poll query: %s", r.URL.RawQuery)
		}
		hits++
		if hits == 1 {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"token": testJWT(), "refresh_token": "rotating", "nonce": nonce, "code_challenge": challenge, "expires_in": 604800})
	}))
	defer srv.Close()
	fs := NewFlowStore(t.TempDir())
	as := NewStore(t.TempDir())
	id, err := PrepareFlow(fs, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fs.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Fatal("begin must not visit device URL")
	}
	u, err := url.Parse(f.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != DevicePath || u.Query().Get("client_id") != ClientID || u.Query().Get("redirect_uri") != RedirectURI || u.Query().Get("machine_id") != f.MachineID || u.Query().Get("challenge") != challengeOf(f.Verifier) {
		t.Fatalf("bad device URL: %s", u)
	}
	nonce, challenge = f.Nonce, f.Challenge
	if err := PollDevice(context.Background(), fs, as, id); !errors.Is(err, ErrPending) {
		t.Fatalf("pending: %v", err)
	}
	if err := PollDevice(context.Background(), fs, as, id); err != nil {
		t.Fatal(err)
	}
	a, err := as.Load(AuthName("u1"))
	if err != nil {
		t.Fatal(err)
	}
	if a.RefreshToken != "rotating" || a.ExpiresAt != 1890000000 {
		t.Fatalf("saved auth: %+v", a)
	}
	other, err := PrepareFlow(fs, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	of, _ := fs.Load(other)
	if of.MachineID != f.MachineID {
		t.Fatal("machine ID changed")
	}
}
func TestDeviceExpired(t *testing.T) {
	fs := NewFlowStore(t.TempDir())
	id, err := PrepareFlow(fs, "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = fs.Update(id, func(f *Flow) { f.CreatedAt = time.Now().Add(-6 * time.Minute).Unix() })
	if err := PollDevice(context.Background(), fs, NewStore(t.TempDir()), id); err == nil {
		t.Fatal("expired flow accepted")
	}
	f, _ := fs.Load(id)
	if f.State != FlowExpired {
		t.Fatal(f.State)
	}
}
