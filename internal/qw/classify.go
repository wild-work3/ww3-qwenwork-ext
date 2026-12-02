package qw

import (
	"net/http"
	"strings"
	"github.com/wild-work3/ww3-protocol/errkind"
)

var hardMarkers = []string{"insufficient credit", "no credit", "credit exhausted", "out of credit", "quota exceeded", "quota exhaust", "payment required", "credit not enough", "not enough credit", "credit is not enough", "积分不足", "额度不足", "余额不足", "积分用完", "额度用尽", "没有积分"}

func hasMarker(s string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// Classify 将明确的余额不足与限流区分；模糊的 credit/quota 不视作欠费。
func Classify(status int, body string) errkind.Kind {
	low := strings.ToLower(body)
	switch {
	case status == http.StatusPaymentRequired:
		return errkind.HardCredit
	case status == http.StatusUnauthorized:
		return errkind.SessionDead
	case status == http.StatusForbidden && strings.Contains(low, "signature invalid"):
		return errkind.SessionDead
	case status == http.StatusTooManyRequests:
		return errkind.SoftRate
	case hasMarker(low, hardMarkers):
		return errkind.HardCredit
	case hasMarker(low, []string{"rate limit", "too many requests", "usage limit", "请求过于频繁"}):
		return errkind.SoftRate
	case status == http.StatusNotFound:
		return errkind.NotFound
	case status >= 500:
		return errkind.Server
	case status >= 400:
		if hasMarker(low, []string{"blocked by security policy", "content filter", "检测到敏感内容"}) {
			return errkind.ContentBlocked
		}
		if hasMarker(low, []string{"prompt is too long", "context length"}) {
			return errkind.PromptTooLong
		}
		return errkind.Client
	default:
		return errkind.Client
	}
}
