# 幽灵验证码 · Go 服务端 SDK

零外部依赖，`net/http` + `crypto/hmac`。只做三件事：**校验票据**、**查用量**、把错误码翻译成可判断的结果。

## 安装

```bash
go get github.com/jinglei88/ghostcaptcha-go@v1.0.0
```

> 1.0.0 是破坏性版本：`VerifyTicketAction(ctx, ticket, action)` 必填 `action`。
> 如果 `go get` 报 `unknown revision`，说明 proxy 还没同步到 `v1.0.0`，稍后重试，
> 或先用下面的本地 replace 联调。

内网或需要改源码时，用本地 replace：

```bash
go mod edit -replace github.com/jinglei88/ghostcaptcha-go=/path/to/ghostcaptcha/sdk/go
```

## 快速开始

```go
import (
    "context"
    ghostcaptcha "github.com/jinglei88/ghostcaptcha-go"
)

c, err := ghostcaptcha.New(ghostcaptcha.Config{
    BaseURL:    "https://api.your-domain.com",
    SiteKey:    os.Getenv("GC_SITE_KEY"),
    SiteSecret: os.Getenv("GC_SITE_SECRET"), // 只在服务端
})
if err != nil { log.Fatal(err) }

v, err := c.VerifyTicketAction(ctx, ticket, "account.register")
if err != nil {
    // 1001/1002 配置错误：告警并拒绝，不要放行
    var apiErr *ghostcaptcha.APIError
    if errors.As(err, &apiErr) { log.Printf("captcha 配置错误: %v", apiErr) }
    return err
}
if !v.Valid {
    // fail-closed：网络/超时/5xx/票据无效都会走到这里
    return errUnauthorized
}
// 验票通过后再执行业务
```

## 结果

```go
type Verdict struct {
    Valid     bool
    Reason    string // 1011 时为「票据已被使用」等
    Code      int
    Retryable bool   // 网络/5xx/限流/额度用尽
    Detail    string // 网络错误详情

    Score     int
    SiteID    string
    IssuedAt  string
    ExpiresAt string
    Nonce     string
    RequestID string
}
```

- `1001` / `1002`（密钥/站点/域名配置错）返回 `*APIError`；
- 票据类失败返回 `Valid=false`，不返回 error；
- 网络/超时/5xx 返回 `Valid=false, Retryable=true`。

## HMAC 模式

```go
c, _ := ghostcaptcha.New(ghostcaptcha.Config{..., Auth: "hmac"})
```

对**实际发送的 body 字节**签名（`timestamp + "." + raw_body`），SDK 已处理。

## 查用量

```go
u, err := c.GetUsage(ctx)
fmt.Println(u.Products["api"].Remaining, u.Products["gen"].Remaining)
```

`Products` 是账号级；测试站点 `Test=true`，发题不计量，出图照常扣额度。

## 测试

```bash
cd sdk/go && go test ./...
```

覆盖：通过 / 1011 / 1002 返回 APIError / HMAC / 超时 fail-closed / 空票据不发请求 / 5xx 可重试 / 用量。
