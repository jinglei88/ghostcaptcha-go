package ghostcaptcha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testKey    = "pk_live_test"
	testSecret = "sk_live_test_secret"
)

func newClient(t *testing.T, base string) *Client {
	t.Helper()
	c, err := New(Config{BaseURL: base, SiteKey: testKey, SiteSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerifyTicketSuccess(t *testing.T) {
	var gotKey, gotSecret, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Site-Key")
		gotSecret = r.Header.Get("X-Site-Secret")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("X-Request-Id", "req_abc")
		json.NewEncoder(w).Encode(map[string]any{
			"code": 0, "message": "ok",
			"data": map[string]any{"valid": true, "score": 12, "site_id": "site_1", "nonce": "n1"},
		})
	}))
	defer srv.Close()

	v, err := newClient(t, srv.URL).VerifyTicketAction(context.Background(), "ticket-1", "account.register")
	if err != nil {
		t.Fatal(err)
	}
	if !v.Valid || v.Score != 12 || v.Nonce != "n1" || v.RequestID != "req_abc" {
		t.Fatalf("结果不对: %+v", v)
	}
	if gotKey != testKey || gotSecret != testSecret {
		t.Fatalf("鉴权头不对: %q %q", gotKey, gotSecret)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(gotBody), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["ticket"] != "ticket-1" || payload["action"] != "account.register" {
		t.Fatalf("body 不对: %s", gotBody)
	}
}

func TestVerifyTicketAction(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "ok", "data": map[string]any{"valid": true}})
	}))
	defer srv.Close()
	v, err := newClient(t, srv.URL).VerifyTicketAction(context.Background(), "ticket-1", "sms.send")
	if err != nil || !v.Valid {
		t.Fatalf("动作绑定验票失败: %+v err=%v", v, err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(gotBody), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["ticket"] != "ticket-1" || payload["action"] != "sms.send" {
		t.Fatalf("动作 body 不对: %s", gotBody)
	}
}

func TestVerifyTicketActionRejectsInvalidActionLocally(t *testing.T) {
	c, err := New(Config{BaseURL: "http://127.0.0.1:1", SiteKey: testKey, SiteSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"", "SMS.SEND", "sms/send", "user name"} {
		if _, err := c.VerifyTicketAction(context.Background(), "ticket", action); err == nil {
			t.Fatalf("非法 action %q 应在本地拒绝", action)
		}
	}
}

func TestInvalidTicket(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{
			"code": 1011, "message": "票据已被使用",
			"data": map[string]any{"valid": false, "reason": "票据已被使用"},
		})
	}))
	defer srv.Close()

	v, err := newClient(t, srv.URL).VerifyTicketAction(context.Background(), "used", "account.register")
	if err != nil {
		t.Fatal(err)
	}
	if v.Valid || v.Code != 1011 || v.Reason != "票据已被使用" || v.Retryable {
		t.Fatalf("结果不对: %+v", v)
	}
}

func TestConfigError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"code": 1002, "message": "X-Site-Secret 不正确"})
	}))
	defer srv.Close()

	_, err := newClient(t, srv.URL).VerifyTicketAction(context.Background(), "t", "account.register")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != 1002 {
		t.Fatalf("应返回 *APIError 1002，实际 %v", err)
	}
}

func TestHMAC(t *testing.T) {
	var verified bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Timestamp")
		want := Signature(testSecret, ts, body)
		verified = ts != "" && r.Header.Get("X-Signature") == want && r.Header.Get("X-Site-Secret") == ""
		if !verified {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]any{"code": 1001, "message": "签名不对"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"valid": true}})
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, SiteKey: testKey, SiteSecret: testSecret, Auth: "hmac"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.VerifyTicketAction(context.Background(), "ticket-hmac", "account.register")
	if err != nil || !v.Valid || !verified {
		t.Fatalf("HMAC 校验失败: %+v %v verified=%v", v, err, verified)
	}
}

func TestTimeoutFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"valid": true}})
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, SiteKey: testKey, SiteSecret: testSecret, Timeout: 30 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.VerifyTicketAction(context.Background(), "t", "account.register")
	if err != nil {
		t.Fatal(err)
	}
	if v.Valid || v.Reason != "verify_unavailable" || !v.Retryable {
		t.Fatalf("超时应 fail-closed: %+v", v)
	}
}

func TestEmptyTicketNoRequest(t *testing.T) {
	var calls int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
	}))
	defer srv.Close()

	v, err := newClient(t, srv.URL).VerifyTicketAction(context.Background(), "", "account.register")
	if err != nil || v.Valid || v.Reason != "empty_ticket" {
		t.Fatalf("空票据结果不对: %+v %v", v, err)
	}
	if atomic.LoadInt64(&calls) != 0 {
		t.Fatal("空票据不应发请求")
	}
}

func TestServerErrorRetryable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"code": 9001, "message": "服务内部错误"})
	}))
	defer srv.Close()

	v, err := newClient(t, srv.URL).VerifyTicketAction(context.Background(), "t", "account.register")
	if err != nil || v.Valid || !v.Retryable {
		t.Fatalf("5xx 应可重试但拒绝: %+v %v", v, err)
	}
}

func TestGetUsage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/usage" || r.Method != http.MethodGet {
			t.Errorf("请求不对: %s %s", r.Method, r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{
				"site_key": testKey, "test": false, "period": "2026-12",
				"products": map[string]any{
					"api": map[string]any{"remaining": 4998, "plan": map[string]any{"code": "free"}},
					"gen": map[string]any{"remaining": 500},
				},
			},
		})
	}))
	defer srv.Close()

	u, err := newClient(t, srv.URL).GetUsage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if u.Products["api"].Remaining != 4998 || u.Products["gen"].Remaining != 500 {
		t.Fatalf("用量不对: %+v", u)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{SiteKey: testKey, SiteSecret: testSecret}); err == nil {
		t.Fatal("缺 BaseURL 应报错")
	}
	if _, err := New(Config{BaseURL: "http://x", SiteSecret: testSecret}); err == nil {
		t.Fatal("缺 SiteKey 应报错")
	}
	if _, err := New(Config{BaseURL: "http://x", SiteKey: testKey}); err == nil {
		t.Fatal("缺 SiteSecret 应报错")
	}
}
