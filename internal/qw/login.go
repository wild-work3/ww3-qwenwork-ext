package qw

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DevicePath  = "/device/selectAccounts"
	PollPath    = "/api/v1/deviceToken/poll"
	ClientID    = "e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb"
	RedirectURI = "qwenwork-cn://"
	AuthDomain  = "qwenwork.cn"
	AuthAPIHost = GatewayBase
)

var ErrPending = errors.New("login pending")

type LoginResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int64
	UID          string
	Nickname     string
}

func makePKCE() (string, string, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	v := base64.RawURLEncoding.EncodeToString(b)
	return v, challengeOf(v), nil
}
func challengeOf(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func oauthBaseOf(base string) string {
	if b := strings.TrimRight(strings.TrimSpace(base), "/"); b != "" {
		return b
	}
	return GatewayBase
}
func BuildDeviceURL(base, challenge, nonce, machineID string) string {
	q := url.Values{"challenge": {challenge}, "challenge_method": {"S256"}, "nonce": {nonce}, "machine_id": {machineID}, "client_id": {ClientID}, "redirect_uri": {RedirectURI}}
	return oauthBaseOf(base) + DevicePath + "?" + q.Encode()
}
func ensureMachineID(fs *FlowStore) (string, error) {
	path := filepath.Join(filepath.Dir(fs.Dir), "qwenwork-machine-id")
	if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) != "" {
		return strings.TrimSpace(string(b)), nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	id := uuid4()
	if err := os.WriteFile(path, []byte(id+"\n"), 0600); err != nil {
		return "", err
	}
	return id, nil
}
func PrepareFlow(fs *FlowStore, base string) (string, error) {
	v, ch, err := makePKCE()
	if err != nil {
		return "", err
	}
	machine, err := ensureMachineID(fs)
	if err != nil {
		return "", err
	}
	id := uuid4()
	f := &Flow{ID: id, Verifier: v, Challenge: ch, Nonce: uuid4(), MachineID: machine, State: FlowWaitingUser, Base: strings.TrimRight(strings.TrimSpace(base), "/"), CreatedAt: time.Now().Unix()}
	f.AuthURL = BuildDeviceURL(f.Base, ch, f.Nonce, machine)
	if err := fs.Save(f); err != nil {
		return "", err
	}
	return id, nil
}
func PollDevice(ctx context.Context, fs *FlowStore, as *Store, id string) error {
	f, err := fs.Load(id)
	if err != nil {
		return err
	}
	if time.Since(time.Unix(f.CreatedAt, 0)) > flowTTL {
		_ = fs.Update(id, func(f *Flow) { f.State = FlowExpired })
		return fmt.Errorf("登录超时（5 分钟），请重试")
	}
	q := url.Values{"nonce": {f.Nonce}, "verifier": {f.Verifier}, "challenge_method": {"S256"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oauthBaseOf(f.Base)+PollPath+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-Id", uuid4())
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrPending
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("设备授权轮询失败 http %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Token        string `json:"token"`
		DeviceToken  string `json:"device_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Nonce        string `json:"nonce"`
		Challenge    string `json:"code_challenge"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	access := out.Token
	if access == "" {
		access = out.DeviceToken
	}
	if access == "" {
		return fmt.Errorf("设备授权响应缺少 token")
	}
	if out.Nonce != "" && out.Nonce != f.Nonce {
		return fmt.Errorf("设备授权响应 nonce 不匹配")
	}
	if out.Challenge != "" && out.Challenge != f.Challenge {
		return fmt.Errorf("设备授权响应 code_challenge 不匹配")
	}
	uid, name := ParseJWTIdentity(access)
	return saveLoginResult(fs, as, id, &LoginResult{AccessToken: access, RefreshToken: out.RefreshToken, ExpiresIn: out.ExpiresIn, UID: uid, Nickname: name})
}

func ParseJWTIdentity(token string) (string, string) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var c struct {
		Sub      string `json:"sub"`
		UserID   string `json:"user_id"`
		Username string `json:"username"`
		Name     string `json:"name"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return "", ""
	}
	uid := c.UserID
	if uid == "" {
		uid = c.Sub
	}
	name := c.Username
	if name == "" {
		name = c.Name
	}
	return uid, name
}
func saveLoginResult(fs *FlowStore, as *Store, id string, res *LoginResult) error {
	if res.UID == "" {
		return fmt.Errorf("登录成功但无法从令牌解析用户标识")
	}
	a := &Auth{AccessToken: res.AccessToken, RefreshToken: res.RefreshToken, ExpiresAt: loginExpiry(res.AccessToken, res.ExpiresIn), Domain: AuthDomain, APIHost: AuthAPIHost, UID: res.UID, Nickname: res.Nickname}
	if err := as.Save(a); err != nil {
		return err
	}
	return fs.Update(id, func(f *Flow) {
		f.State = FlowSuccess
		f.UID = res.UID
		f.Nickname = res.Nickname
		f.AuthFile = AuthName(res.UID)
		f.Error = ""
	})
}
func loginExpiry(token string, seconds int64) int64 {
	parts := strings.Split(token, ".")
	if len(parts) >= 2 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var c struct {
				Exp int64 `json:"exp"`
			}
			if json.Unmarshal(raw, &c) == nil && c.Exp > 0 {
				return c.Exp
			}
		}
	}
	if seconds > 0 {
		return time.Now().Unix() + seconds
	}
	return time.Now().Add(7 * 24 * time.Hour).Unix()
}
