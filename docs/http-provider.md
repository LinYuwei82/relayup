# HttpProvider 设计

`HttpProvider` 负责“通过 HTTP 获取清单和产物”，不负责进程替换。它与 `FileSystemProvider`
实现同一个 `UpdateProvider` 接口，因此 `UpdateManager` 不需要区分来源。

## 1. 分层

```
UpdateManager
    │  check / download_and_stage / handoff
    ▼
UpdateProvider
    ├── FileSystemProvider（本地目录）
    └── HttpProvider
            │  清单解析、URL 解析、Range 续传、重试、SHA-256
            ▼
        HttpTransport
            ├── macOS: NSURLSession
            ├── Windows: WinHTTP
            └── Linux: libcurl
```

- `HttpTransport` 只负责一次请求：给定 URL、headers、输出文件，返回状态码、响应头、最终 URL、字节数。
- `HttpProvider` 负责协议语义：清单拉取、相对 URL 解析、`Range`/`If-Range`、`206/200/416`、重试、哈希校验。
- 验签仍然由 `UpdateManager` 完成；`HttpProvider` 不接触公钥。

## 2. 传输层契约

```cpp
struct HttpRequest {
    std::string url;
    std::string method = "GET";
    std::vector<HttpHeader> headers;
    std::filesystem::path output_path; // 为空则 body 进内存
    std::chrono::milliseconds connect_timeout;
    std::chrono::milliseconds request_timeout;
    ProgressCallback progress;
    ProxyConfig proxy;                 // 默认 Auto：显式字段 > 环境变量 > 系统代理
    std::vector<std::string> spki_pins; // base64(SHA-256(DER SPKI))，仅 https
};

struct HttpResponse {
    int status_code;
    std::string final_url;   // 跟随重定向后的最终 URL
    std::vector<HttpHeader> headers;
    std::string body;        // output_path 为空时
    std::uint64_t bytes;
};
```

约束：

- 不允许调用方关闭 TLS 证书校验；SPKI pin 是**附加**校验，不能把不受系统信任的证书变合法。
- 瞬时故障必须把 `Error::retryable` 设为 true；证书校验失败等确定性错误设为 false，
  并使用独立的 `Security` 错误码（不是 `Network`）。`HttpProvider` 只按该字段决定是否重试，
  不按 `Network` / `Timeout` 错误码兜底；`Security` 永不重试（即使传输层误标了 retryable）。
- pin 不匹配使用 **`PinMismatch`**，代理要求认证使用 **`ProxyAuthRequired`**；两者都
  `retryable=false`，且不会被下一个清单地址/镜像掩盖。
- 重定向后的 `final_url` 必须回传给 `HttpProvider` 复检 scheme。
- `output_path` 非空时，响应体写入该文件；传输层不追加旧文件（续传由 `HttpProvider` 合并）。
- 网络错误通过 `Result<T>` 返回，不抛异常。

## 3. 清单获取

1. 按顺序尝试 `manifest_url` 与 `manifest_urls`（去重）；每次尝试都重新校验 URL scheme。
2. `GET` 到内存（`output_path` 为空），传输层在写入 body 前检查 `max_body_bytes`：
   清单默认 `kMaxEnvelopeBytes`（信封文本 16 MiB），可在 `HttpProviderOptions` 调整
   （`max_manifest_bytes`）。`FileSystemProvider` 对本地 `manifest.json` 使用同一上限。
3. 复检 `final_url` 的 scheme。
4. 非 `200`：可重试状态码（408/425/429/5xx）按 `max_attempts` 退避重试。
5. `200`：把原始字节交给 `parse_manifest_envelope()` 解析 v3 统一信封（信封内自带
   `payload_b64`/`signature_b64`，不再拉取 detached 签名资源）；JSON 解析有 64 层嵌套上限，
   信封 base64 必须是规范拼写，payload 解码后 ≤ 8 MiB、签名 ≤ 64 KiB 且恰为 64 字节。
   解析失败直接返回，不换源（避免掩盖发布错误）。
6. 信封解码出的签名与 `key_id` 写入 `ManifestBundle::info`；`ManifestBundle::raw` 保存
   payload 原始字节。
7. 验签由 `UpdateManager` 完成，签名覆盖的是信封 payload 解码后的原始字节。

`HttpProviderOptions::extra_headers` 会附加到上述所有请求（清单、产物）。
常见的私有源鉴权直接放在这里，例如：

```cpp
http.extra_headers = {{"Authorization", "Bearer <token>"}};
```

### 3.1 多 CDN

- 清单地址：`manifest_url` 之后依次尝试 `manifest_urls`。成功地址会记住，作为后续相对 URL 的基址。
- 产物地址：清单 `artifact.mirrors`（或 `artifact.urls`）声明备用地址；主地址失败后按序切换。
- 触发切换的错误：`Network` / `Timeout` / `HttpStatus` / `NotFound` / `HashMismatch` /
  `Security`（证书错误）。本地磁盘、权限、清单格式错误与取消**不会**切换。
  **`PinMismatch` 与 `ProxyAuthRequired` 也不会切换**：前者是安全错误，后者是代理配置/
  环境问题，换源不会改变结论，立即上报以免被下一个地址掩盖。
- 无论从哪个源下载，都必须通过同一份清单里的 SHA-256 与签名；换源不降低信任要求。
- 主站与镜像共用同一个 `HttpTransport`、证书校验与重试规则；证书错误（`Security`）不会在
  同一 URL 重试，也不退避，但会继续尝试后续镜像，镜像列表有限，遍历完即返回最后一个错误。
- 续传缓存按“URL + SHA 前缀”区分，换源不会错误复用另一个源的 `.part`。

发布端签名流程见 README §8：`relayup_sign keygen` → 写清单 payload → `relayup_sign seal
--input manifest.payload.json --output manifest.json` 生成自包含信封。

### 3.2 重试与退避

清单信封和产物下载共用 `HttpProviderOptions` 的重试参数。传输层契约以
[include/relayup/http.h](../include/relayup/http.h) 的 `HttpTransport` 注释为准：瞬时故障标
`retryable=true`，证书校验失败等确定性错误标 `false`。

- `max_attempts` 默认 **4**，包含首次请求；对单个 URL 最多发起 4 次请求。重试额度按 URL 计，
  切换清单地址或产物镜像后重新计算。
- 第 `attempt` 次重试前等待 `retry_delay × 2^min(attempt, 4)`（`attempt` 从 0 起），`retry_delay` 默认 **500ms**。
  默认 4 次请求只产生 3 次退避，依次为 **500ms、1s、2s**（首次请求不等待）；公式上限 **8s**，
  调大 `max_attempts` 后才会出现 4s 与 8s。
- 退避**无抖动**，也**不读取 `Retry-After`**；服务器返回该响应头不会改变等待时间。
- 是否重试以 **`Error::retryable`** 为唯一判据。可重试集合：HTTP **408 / 425 / 429 / 5xx**，
  以及传输层标记 `retryable=true` 的 **`Network` / `Timeout`**。`Cancelled`、
  **`Security`（证书校验失败）**、**`PinMismatch`** 与 **`ProxyAuthRequired`** 永不重试；
  其余 4xx、清单/签名/哈希错误、本地磁盘与权限错误也不重试。传输层负责区分瞬时故障与
  确定性失败，`HttpProvider` 不再按错误码兜底重试；握手期的瞬时断连按 `Network`
  （`retryable=true`）处理。
- 清单与签名请求在 `fetch_text()` 内重试；产物下载在主循环内重试，两者使用同一公式与上限。

产物下载的失败计数另有三条规则：

1. 只有本轮 `.part` 相对上一轮**确有增长**，且本次响应字节数**不小于自身声明的
   `Content-Length`**（不是短包）时，才把连续失败计数清零。短包即使有推进也按一次失败退避，
   避免主循环无退避地反复请求到 10 万次上限。
2. 产物下载遇到 `416` 会先删除 `.part`/`.meta` 再从 0 重试，同样消耗一次重试额度。
3. `verify_downloaded_file()` 的「已下载字节小于总长度」分支返回 **`InvalidState`** 且不可重试。
   主循环只在收满总长度（服务器或清单声明）或两者都未声明时退出；走到该分支说明内部状态不一致，
   不能用 `Network` 重试掩盖。

## 4. 产物下载与断点续传

### 4.1 缓存文件

```text
<cache_root>/
  <sha256前16位>-<filename>.part       已下载字节
  <sha256前16位>-<filename>.meta.json  续传元数据
  <sha256前16位>-<filename>.chunk      本次响应的临时文件
```

`.meta.json`：

```json
{
  "url": "https://example.com/app/pkg.zip",
  "etag": "\"abc123\"",
  "last_modified": "Wed, 01 Jan 2025 00:00:00 GMT",
  "sha256": "完整产物的 SHA-256",
  "total": 12345678
}
```

缓存 key 带清单里的 SHA-256 前缀，避免不同版本同名产物互相污染。

### 4.2 请求流程

1. 如果 `.part` 存在且 `.meta` 的 URL/SHA 与当前清单一致，读取已下载大小。
2. 已下载大小 > 0 时发送：

```http
Range: bytes=<existing>-
If-Range: <ETag 或 Last-Modified>
```

3. 响应处理：

| 状态 | 含义 | 处理 |
|---|---|---|
| `206` | 服务器返回剩余范围 | 校验 `Content-Range` 起点 == existing；追加 `.chunk` 到 `.part` |
| `200` | 服务器忽略 Range 或首次请求 | 用 `.chunk` 覆盖 `.part`，重置 ETag/总大小 |
| `416` | 范围不可满足（缓存过期/文件变小） | 删除 `.part`/`.meta`，从 0 重试 |
| 408/425/429/5xx | 临时错误 | 保留 `.part`，按 3.2 退避重试 |
| 其他 4xx | 永久错误 | 返回 `HttpStatus` |

4. 每次成功响应后更新 `.meta`，并检查：

- `.part` 是否超过清单 `size` 或服务器 `total`；
- 是否已下载完 `total`；
- 服务器是否返回 0 字节（避免死循环）。

5. 完成后：

- 校验 `size`（清单给出时）；
- `sha256_file(.part)` 必须等于清单 `artifact.sha256`；
- 把 `.part` 移到 `staging_root/<filename>`，删除 `.meta`。

### 4.3 续传的边界

- 网络中断时 `.part` 保留，下次 `download_and_stage()` 继续。
- 哈希不匹配时删除 `.part`/`.meta`，避免反复下载坏包。
- 服务器不支持 Range 时回到 `200` 全量覆盖，行为仍然正确。
- 当前缓存按“URL + SHA”做 key；如果 CDN 换了内容但 SHA 没变，会被哈希校验拦住。
- 测试覆盖：先下载 4 字节后模拟断网，保留 `.part`/`.meta`；新 `HttpProvider`（模拟进程重启）从 `.part` 继续，必须发出 `Range: bytes=4-` 并最终通过 SHA-256。

## 5. TLS 校验

- 默认 `require_https = true`：`http://` 直接拒绝。
- 证书链、主机名、有效期由系统传输层校验：
  - macOS：`NSURLSession`，证书错误映射为 `Security` 且 `retryable=false`，不重试；
  - Windows：`WinHTTP`，不设置任何 `SECURITY_FLAG_IGNORE_*`，证书错误映射为 `Security`；
  - Linux：`libcurl`，使用系统 CA，证书错误映射为 `Security` 且 `retryable=false`，不重试。
- 重定向后复检 `final_url`，避免 HTTPS 被重定向到 HTTP。
- 本地测试可设置 `allow_insecure_localhost = true`，仅对 `localhost` / `127.0.0.1` / `[::1]` 放行 HTTP。
- HTTPS 只保护传输；**产物签名仍然必须校验**，防止服务端被入侵后分发恶意包。

### 5.1 生产 feed 域名、备案与证书

更新 feed 的公网基址是 `https://dl.xiaotu.online`，CNAME 到 `xiaotu-update-sz.oss-cn-shenzhen.aliyuncs.com`
（深圳 `oss-cn-shenzhen`，bucket ACL `public-read`，对象需显式 `public-read` 才能匿名读）。
CI 的 `https-e2e` 作业即通过该域名上传带时间戳前缀的测试产物、拉取清单与产物后清理前缀。

- 备案：已通过，备案/许可证编号 **粤ICP备2026190345号**，审核通过日期 **2026-11-25**。
- 证书：DigiCert DV，`CN=dl.xiaotu.online`（SAN 含 `www.dl.xiaotu.online`），有效期至 **2027-02-12**；
  证书手动上传并绑定在 OSS 自定义域名上，**不是自动续期**，到期前必须重新签发并更新绑定，否则 TLS 校验失败，
  `HttpProvider` 会直接中止（证书错误 `retryable=false`，不对同一地址重试）。
- `pre.xiaotu.online` 指向站点 bucket `xiaotu-site-sz`，不承载更新 feed，不要往那里放测试或发布产物。
- `dl.xiaotu.com` / `pre.xiaotu.com` 无 DNS 记录，不可用；不要把基址写回 `.com`。

### 5.2 SPKI pinning

SPKI pin 是系统证书校验之上的**附加**约束，配置项为 `HttpProviderOptions::spki_pins`
（C ABI 为 `relayup_provider_options.spki_pins`）。pin 值 = `base64(SHA-256(DER SubjectPublicKeyInfo))`，
也接受 64 位 hex 与 curl 风格的 `sha256//` 前缀。

- **多 pin 与轮换**：可同时配置新旧多个 pin，**任一匹配即通过**。轮换时先加新 pin、再删旧 pin，
  避免更新通道中断；旧版本仍只认旧 pin 时必须延长双 pin 并存期。
- **失败语义**：没有 pin 匹配返回 `PinMismatch`（`retryable=false`），**不重试、不换源、不静默忽略**；
  非法 pin 配置返回 `Unsupported`，在 `HttpProvider` 构造后第一次请求前直接失败。
- **与系统证书校验的关系**：先由系统传输层验证证书链、主机名和有效期，失败仍是 `Security`；
  pin 校验不能把不受系统信任的证书变合法。证书轮换与 pin 轮换是两件独立的事。
- **作用范围**：仅对 `https` 生效；本地 `http://localhost` 调试不校验 pin。清单、签名、产物、
  镜像和重定向后的连接都使用同一组 pin。
- **降级边界**：无法取得服务器证书时 fail-closed，返回 `PinMismatch`，不会当作“未启用”。
  WinHTTP 自动跟随重定向时只能拿到最终响应的证书；如果重定向跨主机，pin 必须覆盖最终主机，
  必要时关闭跨主机重定向或为所有 CDN 配置 pin。
- Ed25519 清单签名仍然是硬门槛；pin 不替代签名、哈希与回滚保护。

### 5.3 代理

代理配置来源按以下顺序生效（`ProxyConfig::Mode::Auto`，默认）：

1. `HttpProviderOptions::proxy` 的显式字段（C ABI 同名字段）；
2. 环境变量 `http_proxy` / `HTTP_PROXY`、`https_proxy` / `HTTPS_PROXY`、`all_proxy` / `ALL_PROXY`，
   `no_proxy` / `NO_PROXY`；小写优先于大写；
3. 系统代理（macOS/Windows）。Linux 没有系统代理概念，此时按直连处理。

`Mode::Explicit` 只使用显式字段（不读环境变量、不回退系统代理），`Mode::Direct` 强制直连；
两者主要用于测试和严格部署。代理地址格式为 `http://host:port`，可内嵌 `user:password@`；
仅支持普通 HTTP 代理，`https://` / SOCKS 代理会返回 `Unsupported`，不会静默降级为直连。

`NO_PROXY` 支持 `*`、精确主机、域名后缀（`example.com` 同时匹配 `api.example.com`）、
可选端口和 IPv4/IPv6 字面量；不支持 CIDR（按普通主机名处理）。

失败语义：

- **代理不可达 / 连接超时**：映射为 `Network`（`retryable=true`），按 `max_attempts` 退避重试，
  耗尽后按 3.1 的规则尝试镜像；
- **代理要求认证**：代理 URL 中的凭据会用于代理认证（Windows/Linux 显式使用 Basic；
  macOS 交给 `NSURLSession` 的代理认证挑战；Windows 仍可能使用系统集成认证）。没有凭据或
  凭据被拒绝时返回 `ProxyAuthRequired`（`retryable=false`），**不重试、不换源**。框架不做
  交互式认证，也不读取系统钥匙串，避免后台更新弹出认证框；
- **代理配置非法**（不支持的 scheme、非法端口）：返回 `Unsupported`，不静默直连。

三平台均使用各自原生能力，且请求级解析结果一致：

- macOS：`NSURLSessionConfiguration.connectionProxyDictionary`；系统代理时留空字典；
- Windows：`WinHttpOpen` 的 `WINHTTP_ACCESS_TYPE_NAMED_PROXY` / `DEFAULT_PROXY` / `NO_PROXY`，
  显式凭据用 `WinHttpSetCredentials(WINHTTP_AUTH_TARGET_PROXY)`；
- Linux：`CURLOPT_PROXY` + `CURLOPT_PROXYUSERPWD`，并清空 `CURLOPT_NOPROXY` / 环境代理读取，
  确保使用共享解析结果而不是 libcurl 自己再读一遍环境变量。

代理只改变连接路径，不改变信任要求：最终 URL 仍复检 scheme，产物仍校验 SHA-256 与 Ed25519 签名。

## 6. 平台实现

### macOS

- `NSURLSessionDownloadTask` 下载到系统临时文件，再复制到 `output_path` 或读入内存。
- `request.timeoutInterval` 来自 `HttpRequest::request_timeout`。
- 取消：轮询 `stop_token`，超时后 `[task cancel]`，等待 completion 返回。
- 最终 URL 取 `NSHTTPURLResponse.URL`。
- 代理：显式代理写入 `connectionProxyDictionary`；系统代理留空字典。代理认证挑战只使用
  URL 中的显式凭据，无凭据时取消挑战并映射为 `ProxyAuthRequired`。
- pin：`URLSession:task:didReceiveChallenge:` 中从 `SecTrust` 取叶子证书 DER，交给共享
  SPKI 解析器比较 SHA-256；未取得证书或没有触发挑战时 fail-closed 返回 `PinMismatch`。

### Windows

- `WinHttpOpen` → `WinHttpConnect` → `WinHttpOpenRequest` → `SendRequest` → `ReceiveResponse`。
- 重定向策略设为 `WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS`，最终 URL 用 `WINHTTP_OPTION_URL` 查询后复检。
- 逐块 `WinHttpReadData` 写入文件/内存；每块检查 `stop_token`。
- 证书错误由 WinHTTP 返回 `ERROR_WINHTTP_SECURE_FAILURE` 等，框架不覆盖，映射为 `Security` 且
  `retryable=false`。
- 代理：`WinHttpOpen` 使用 `NAMED_PROXY` / `DEFAULT_PROXY` / `NO_PROXY`；显式凭据通过
  `WinHttpSetCredentials(..., WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, ...)`；
  `ERROR_WINHTTP_LOGIN_FAILURE` 与 407 映射为 `ProxyAuthRequired`。
- pin：`WINHTTP_OPTION_SERVER_CERT_CONTEXT` 取服务器证书 DER，交给共享 SPKI 解析器比较；
  自动重定向时该证书对应最终响应，跨主机重定向需要把所有目标主机纳入 pin 规划。

### Linux

- `curl_easy_init` → `curl_easy_perform`，输出文件用 `fopen("wb")`，内存模式直接追加 body。
- 跟随重定向并限制协议为 `http,https`；最终 URL 取 `CURLINFO_EFFECTIVE_URL` 供复检。
- 进度回调同时检查 `stop_token`，取消返回 `Cancelled`。
- 证书错误（`CURLE_PEER_FAILED_VERIFICATION` / `CURLE_SSL_CERTPROBLEM` /
  `CURLE_SSL_ISSUER_ERROR`）映射为 `Security` 且 `retryable=false`，不重试；`CURLE_SSL_CONNECT_ERROR`
  这类握手期瞬时断连仍为 `Network`（`retryable=true`）。
- 代理：显式设置 `CURLOPT_PROXY` / `CURLOPT_PROXYUSERPWD` 并清空 `CURLOPT_NOPROXY`，避免 libcurl
  再次读取环境变量；407 与 `CURLE_LOGIN_DENIED`（配置了代理时）映射为 `ProxyAuthRequired`。
- pin：`CURLOPT_PINNEDPUBLICKEY`，多个 pin 以 `;` 分隔的 `sha256//...` 形式传入；
  `CURLE_SSL_PINNEDPUBKEYNOTMATCH` 映射为 `PinMismatch`。要求 libcurl >= 7.39，旧版本在配置了
  pin 时返回 `Unsupported`。
- 构建依赖 `libcurl` 开发包；运行依赖系统 `libcurl` 与 CA 信任库。

## 7. 与 Sparkle 的对照

| 维度 | Sparkle 2 | relayup |
|---|---|---|
| 清单 | appcast（XML） | `manifest.json`（JSON） |
| 签名 | EdDSA（Ed25519） | `Ed25519Verifier`（TweetNaCl），签名覆盖原始字节 |
| 传输 | URLSession | `HttpTransport`（NSURLSession / WinHTTP / libcurl） |
| 多 CDN | 支持 | 清单 `manifest_urls` + 产物 `mirrors/urls`，按序故障转移 |
| 安装 | 安装器解压、校验、替换 | 独立更新器 + journal + 健康检查/回滚 |
| 断点续传 | 由 URLSession/下载器处理 | `Range` + `If-Range` + `.part/.meta` 显式实现 |
| 增量 | 支持 delta | 文件级多基线增量 + RLDP2 二进制补丁，均以目录树哈希兜底 |

Sparkle 的关键原则我们保持一致：**下载层不信任调用方路径，安装层重新校验，TLS 之外还要签名**。
逐项对齐与差异见 [sparkle-alignment.md](sparkle-alignment.md)。

## 8. 归档、增量与当前边界

- 归档产物在签名清单中声明 `"archive": true` 和 `"expanded_size": <普通文件总字节>` 后，解包到 `staging_root/payload`。缺少或错报 `expanded_size` 会失败。
- 解包只使用 vendored libarchive 3.7.7 + zlib 1.3.1，在进程内逐条创建普通目录/文件，不调用 `ditto`、系统 `tar` 或 `unzip`。
- 写盘前拒绝绝对路径、盘符/UNC、`..`、反斜杠逃逸、绝对/越界链接、硬链接、特殊文件、重复或平台规范化后冲突的路径；POSIX 上仅保留目标为相对路径且不逃逸解包根目录的符号链接，Windows 拒绝所有符号链接/reparse point。
- `ExtractLimits` 按实际输出限制条目数、单文件、总展开字节和压缩比；超限立即中止并清理半成品。解包后的目录树哈希仍是最终完整性校验，不能替代过程限制。
- 归档产物同时声明 `delta` 时，必须额外提供 `artifact.tree_sha256`（目标目录树哈希）；
  `sha256` 仍用于归档文件下载校验，增量结果按 `tree_sha256` 复核。
- schema 4 journal 同时记录 `artifact_sha256`（目录树或单文件哈希）、`archive_sha256` 和 `archive_expanded_size`。普通文件产物记录 `install_mode=file` 与 `payload_file`，本地执行路径仍只来自 `ApplyPolicy`。
- 文件级/二进制增量在 `UpdateManager::download_and_stage` 中完成：按当前 build 选择 `deltas` 基线 → 复制旧安装目录 → 逐文件下载替换或应用 RLDP2 补丁 → 执行删除 → 重算目录树哈希。`HttpProvider` 只负责单个增量文件/补丁的下载与哈希校验。
- RLDP2 应用采用固定 64 KiB I/O 缓冲并校验结果哈希；生成器的 `memory_budget` 限制索引、窗口和 literal 缓冲。RLDP1 不再兼容。
- 未实现：HTTP/2 调优；HTTP 认证头由 `extra_headers` 覆盖。代理与 SPKI pinning 已实现，
  语义见 5.2 / 5.3。
- 已在 Ubuntu 22.04、Debian 13 与 Windows 11 完成本机构建和单测。真实 HTTPS/CDN、代理、
  企业证书和目标网络环境仍应在对应平台做发布前验证；构建与 CI 不能替代这些场景。
