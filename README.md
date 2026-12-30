# jwtutils

用 Go 签发和验证 HS256 JWT。可以使用内置文件黑名单实现退出登录，也可以实现 `Blacklist` 接入共享存储。

## 安装

Go 1.21+。仓库发布后，在调用方模块中运行：

```sh
go get github.com/cry5tallize/jwtutils
```

## 签发、验证和吊销

将至少 32 字节的随机密钥放入环境变量 `JWT_SECRET`。在应用启动时创建一次 Issuer 和黑名单，退出时关闭黑名单。

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    "github.com/cry5tallize/jwtutils"
)

type User struct {
    UserID int64 `json:"user_id"`
}

func main() {
    if err := run(context.Background()); err != nil {
        log.Fatal(err)
    }
}

func run(ctx context.Context) error {
    b, err := jwtutils.NewFileBlacklist("./data", jwtutils.WithFileBlacklistSyncOnWrite(true))
    if err != nil { return err }
    defer b.Close()

    i, err := jwtutils.NewIssuer[User](os.Getenv("JWT_SECRET"),
        jwtutils.WithIssuer("shop"),
        jwtutils.WithAudience("api"),
        jwtutils.WithSubject(jwtutils.TokenSubjectAccess),
        jwtutils.WithBlacklist(b),
    )
    if err != nil { return err }
    token, _, err := i.Issue(jwtutils.IssueTokenRequest[User]{Data: User{UserID: 42}})
    if err != nil { return err }
    claims, err := i.Validate(ctx, token)
    if err != nil { return err }
    fmt.Println(claims.Data.UserID)
    return i.Revoke(ctx, token)
}
```

- 默认有效期为两小时。`WithTTL` 修改默认值；请求的 TTL 为零时继承默认值，否则至少为一秒。JWT 时间按秒记录。
- 验证要求签名有效、存在 `exp` 和非空 `jti`，并检查提供的 `nbf` 和 `iat`。业务字段由调用方校验。
- 非空的签发者、受众和主题配置同时约束签发和验证。仅在请求中设置这些值不会启用验证策略。
- `ParseAndValidate` 使用后台上下文。所有验证入口都会查询已配置的黑名单，存储出错时返回错误。可用 `errors.Is(err, jwtutils.ErrTokenRevoked)` 判断吊销，也可匹配底层 `jwt.ErrTokenExpired`。
- 同一个目录只能由一个文件黑名单实例使用。默认每分钟生成快照，间隔设为零可关闭定时快照。多实例部署应使用共享存储，并让各实例使用一致的时钟。
- 不需要吊销时可省略 `WithBlacklist`，此时 `Revoke` 返回 `ErrNoBlacklist`。

### 文件黑名单的运行与恢复

使用独立的本地目录，保留其中的 `.jwtutils.lock` 文件。Windows、Linux、macOS 和常见 BSD 由操作系统释放锁，锁文件存在不代表仍在使用。重复打开可用 `errors.Is(err, jwtutils.ErrFileBlacklistLocked)` 判断。其他平台仅限制进程内重复打开。

查询只读内存。吊销先更新内存再追加日志；即使写入或同步失败，本实例也可能已经拒绝该令牌。追加失败后会暂停后续写入，修复存储问题并成功调用 `Snapshot()` 后才能继续写入。启动时遇到损坏的日志行会报错，请先保留现场并核对记录，不要直接删除日志。

用 `WithFileBlacklistErrorHandler(func(err error) { log.Printf("快照失败: %v", err) })` 接收定时快照错误。回调在后台任务中同步执行，应尽快返回，不要在回调中调用 `Close`。用 `b.Stats()` 查看索引条数、日志字节数、快照成功和失败次数、最近一次耗时及最近的错误。索引条数包含尚未清理的过期记录。

## 泛型与旧令牌

`Issuer[T]` 将业务数据编码在 `data` 下。原来的 `IssueCustom` 和 `ValidateCustom` 统一为 `Issue` 和 `Validate`。原自定义令牌可沿用相同的数据类型；原来把用户字段放在顶层的令牌需要重新签发。

JSON 解码不会检查必填字段，不同的结构体也可能解码成功。请为不同用途设置不同的 `WithSubject`，并在授权前检查业务字段。

## 自定义 JTI

默认每次签发生成 16 个随机字节，编码为 32 位十六进制字符串。接入已有的 UUIDv7 或 ULID 生成器时，传入一个并发安全的函数：

```go
func newIssuer(secret string, nextID func() (string, error)) (*jwtutils.Issuer[User], error) {
    return jwtutils.NewIssuer[User](secret, jwtutils.WithJTIGenerator(nextID))
}
```

每次签发调用一次生成器，结果写入 `claims.ID`。共享黑名单的所有签发者必须保证 ID 唯一。空白或无效 UTF-8 返回 `ErrMissingTokenID`；生成器报错时不会签发令牌，可用 `errors.Is` 匹配原错误。验证和吊销始终要求非空 JTI，不会重新生成。

## 开发

```sh
go vet ./...
go test -race '-coverprofile=coverage.out' ./...
go tool cover '-func=coverage.out'
go test '-run=^$' '-bench=.' -benchmem -benchtime=300ms -count=3
```

基准测试与竞态检测分开运行。比较同一机器上三轮结果的中位数：

- `BenchmarkIssuer` 使用单个整数用户 ID，分别测量签发、串行验证、并行验证和开启文件黑名单后的放行与拒绝。并行结果反映总吞吐，不是请求延迟。
- `BenchmarkFileRevoke` 重复写入同一 32 字符 ID，比较追加日志与逐次同步的开销，不含 JWT 验证、定时快照和关闭。同步耗时取决于存储设备。

按需运行文件黑名单专项测试：

```sh
go test '-run=^$' '-bench=^BenchmarkBlacklist$/^10000$/' -benchmem -count=3
go test '-run=^$' -fuzz=FuzzBlacklistRecovery -fuzztime=30s
```

`Write1` 表示对已有记录做约 1% 重复吊销、99% 命中查询；`BenchmarkBlacklistGrowth/UniqueParallel` 包含新 ID 格式化和索引增长。`ReadDuringSnapshot` 在连续快照期间按批计时，每批 32,768 次查询，分位数是整批耗时。完整基准包含百万条数据，建议先按上例筛选规模。

许可证：[MIT](LICENSE)。
