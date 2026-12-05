// Package ghostcaptcha 是幽灵验证码的服务端 Go SDK。
//
// 只做三件事：校验票据、查用量、把错误码翻译成可判断的结果。
//
// 设计原则（与官方文档一致）：
//  1. fail-closed：网络错误/超时/5xx 返回 Valid=false，绝不默认放行；
//  2. 票据一次性：同一次提交不要重试验票；
//  3. 配置错误要响：1001/1002 返回 *APIError，不要被当成"用户没通过"。
package ghostcaptcha

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Version = "1.0.0"

var actionPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[._][a-z0-9]+){0,3}$`)

// Config 是客户端配置。
type Config struct {
	BaseURL    string // 必填，例如 https://api.example.com
	SiteKey    string
	SiteSecret string        // 只能放服务端
	Auth       string        // "secret"（默认，X-Site-Secret）或 "hmac"
	Timeout    time.Duration // 默认 5s
	HTTPClient *http.Client  // 可选，默认按 Timeout 新建
	UserAgent  string
}

// Client 是 API 客户端。
type Client struct {
	baseURL    string
	siteKey    string
	siteSecret string
	auth       string
	httpClient *http.Client
	userAgent  string
}

// APIError 是配置/协议级错误（调用方应修复，而不是重试）。
type APIError struct {
	Status    int
	Code      int
	Message   string
	RequestID string
}

func (e *APIError) Error() string {
	if e.RequestID != "" {
		return fmt.Sprintf("ghostcaptcha: %s (code=%d status=%d request_id=%s)",
			e.Message, e.Code, e.Status, e.RequestID)
	}
	return fmt.Sprintf("ghostcaptcha: %s (code=%d status=%d)", e.Message, e.Code, e.Status)
}

// Verdict 是票据校验结果。Valid=false 时看 Reason/Retryable。
type Verdict struct {
	Valid     bool
	Reason    string
	Code      int
	Retryable bool
	Detail    string // 网络错误等补充信息

	Score     int
	SiteID    string
	IssuedAt  string
	ExpiresAt string
	Nonce     string
	Action    string
	RequestID string
}

// Usage 是 GET /v1/usage 的返回。
type Usage struct {
	SiteKey     string             `json:"site_key"`
	Test        bool               `json:"test"`
	Period      string             `json:"period"`
	GeneratedAt string             `json:"generated_at"`
	Products    map[string]Product `json:"products"`
}

// Product 是某条产品线的套餐与用量。
type Product struct {
	Plan      Plan        `json:"plan"`
	Usage     UsageCounts `json:"usage"`
	Remaining int64       `json:"remaining"`
	Unlimited bool        `json:"unlimited"`
	ResetAt   string      `json:"reset_at"`
	ExpiresAt *string     `json:"expires_at"`
}

// Plan 是套餐信息。
type Plan struct {
	Code         string `json:"code"`
	Name         string `json:"name"`
	MonthlyQuota int64  `json:"monthly_quota"`
	RPM          int    `json:"rpm"`
	PriceCents   int    `json:"price_cents"`
}

// UsageCounts 是账号级用量。
type UsageCounts struct {
	Issued  int64 `json:"issued"`
	Passed  int64 `json:"passed"`
	Failed  int64 `json:"failed"`
	Blocked int64 `json:"blocked"`
}

// New 创建客户端并校验必填项。
func New(cfg Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("BaseURL 必填，例如 https://api.example.com")
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return nil, errors.New("BaseURL 必须是 http(s) 绝对地址")
	}
	if strings.TrimSpace(cfg.SiteKey) == "" {
		return nil, errors.New("SiteKey 必填")
	}
	if cfg.SiteSecret == "" {
		return nil, errors.New("SiteSecret 必填（只能放服务端）")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: timeout}
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = "ghostcaptcha-go/" + Version
	}
	auth := "secret"
	if cfg.Auth == "hmac" {
		auth = "hmac"
	}
	return &Client{
		baseURL: base, siteKey: strings.TrimSpace(cfg.SiteKey), siteSecret: cfg.SiteSecret,
		auth: auth, httpClient: hc, userAgent: ua,
	}, nil
}

// Signature 返回 hex(HMAC_SHA256(secret, timestamp + "." + rawBody))。
func Signature(secret, timestamp string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// response 是底层请求结果。
type response struct {
	status    int
	body      []byte
	requestID string
}

var errNetwork = errors.New("network")

func (c *Client) request(ctx context.Context, method, path string, payload any) (*response, error) {
	var raw []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Site-Key", c.siteKey)
	if len(raw) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.auth == "hmac" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-Timestamp", ts)
		req.Header.Set("X-Signature", Signature(c.siteSecret, ts, raw))
	} else {
		req.Header.Set("X-Site-Secret", c.siteSecret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNetwork, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNetwork, err)
	}
	return &response{status: resp.StatusCode, body: body, requestID: resp.Header.Get("X-Request-Id")}, nil
}

type envelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func decodeEnvelope(r *response) envelope {
	var env envelope
	_ = json.Unmarshal(r.body, &env)
	return env
}

// VerifyTicketAction 校验票据和业务动作。
// 通过：Verdict{Valid:true, ...}。
// 不通过（1011/1007/1003/网络/5xx）：Verdict{Valid:false}，网络/5xx 的 Retryable=true。
// 配置错误（1001/1002）：返回 *APIError —— 那是部署问题，不该被静默当成"用户没通过"。
func (c *Client) VerifyTicketAction(ctx context.Context, ticket, action string) (Verdict, error) {
	action = strings.TrimSpace(action)
	if action == "" || len(action) > 64 || !actionPattern.MatchString(action) {
		return Verdict{}, fmt.Errorf("ghostcaptcha: action 格式错误，例如 account.register 或 sms.send")
	}
	if strings.TrimSpace(ticket) == "" {
		return Verdict{Valid: false, Reason: "empty_ticket"}, nil
	}
	payload := map[string]string{"ticket": ticket}
	if strings.TrimSpace(action) != "" {
		payload["action"] = strings.TrimSpace(action)
	}
	r, err := c.request(ctx, http.MethodPost, "/v1/ticket/verify", payload)
	if err != nil {
		if errors.Is(err, errNetwork) {
			return Verdict{Valid: false, Reason: "verify_unavailable", Detail: err.Error(), Retryable: true}, nil
		}
		return Verdict{}, err
	}
	env := decodeEnvelope(r)
	if env.Code == 1001 || env.Code == 1002 {
		return Verdict{}, &APIError{Status: r.status, Code: env.Code, Message: env.Message, RequestID: r.requestID}
	}

	var data struct {
		Valid     bool   `json:"valid"`
		Reason    string `json:"reason"`
		Score     int    `json:"score"`
		SiteID    string `json:"site_id"`
		IssuedAt  string `json:"issued_at"`
		ExpiresAt string `json:"expires_at"`
		Nonce     string `json:"nonce"`
		Action    string `json:"action"`
	}
	_ = json.Unmarshal(env.Data, &data)

	if r.status == http.StatusOK && env.Code == 0 && data.Valid {
		return Verdict{
			Valid: true, Score: data.Score, SiteID: data.SiteID,
			IssuedAt: data.IssuedAt, ExpiresAt: data.ExpiresAt,
			Nonce: data.Nonce, Action: data.Action, RequestID: r.requestID,
		}, nil
	}
	reason := data.Reason
	if reason == "" {
		reason = env.Message
	}
	if reason == "" {
		reason = fmt.Sprintf("verify_failed_%d", r.status)
	}
	return Verdict{
		Valid: false, Reason: reason, Code: env.Code,
		Retryable: env.Code == 1003 || env.Code == 1007 || r.status >= 500,
		RequestID: r.requestID,
	}, nil
}

// GetUsage 查套餐与用量（账号级）。
func (c *Client) GetUsage(ctx context.Context) (*Usage, error) {
	r, err := c.request(ctx, http.MethodGet, "/v1/usage", nil)
	if err != nil {
		return nil, err
	}
	env := decodeEnvelope(r)
	if r.status != http.StatusOK || env.Code != 0 {
		return nil, &APIError{Status: r.status, Code: env.Code, Message: env.Message, RequestID: r.requestID}
	}
	var u Usage
	if err := json.Unmarshal(env.Data, &u); err != nil {
		return nil, err
	}
	return &u, nil
}
