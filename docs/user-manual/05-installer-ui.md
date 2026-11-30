# 5. 安装器界面：页面状态与 WebView 协议

`assets/installer/` 是随项目提供的本地 HTML/CSS/JS 安装器页面，宿主用 WKWebView（macOS）或
WebView2（Windows）加载即可，不需要自己写原生窗口。

> 本章截图来自仓库内 `assets/installer/index.html?demo=1` 在 Safari 中的真实渲染，使用页面内置
> 演示数据（当前 1.0.0 → 新版本 1.1.0）。原生 WebView 宿主集成本次未验证。

## 5.1 页面状态

| `page` | 页面标题 | 说明 |
| --- | --- | --- |
| `checking` | 正在检查更新 | 连接更新服务 |
| `up-to-date` | 已是最新版本 | 没有可用更新 |
| `available` | 发现新版本 | 展示版本、渠道、更新说明 |
| `downloading` | 正在下载更新 | 展示进度、已下载/总字节 |
| `ready-to-install` | 准备安装 | 下载与校验完成 |
| `installed` | 正在安装 | 更新器已接管，应用即将重启 |
| `skipped` | 已跳过此版本 | 当前版本不再提示 |
| `deferred` | 稍后提醒 | 下次启动或手动检查再提示 |
| `failed` | 更新失败 | 展示错误，可按 `retryable` 提供重试 |

### 发现新版本

![安装器：发现新版本](images/08-ui-available.png)

按钮：`立即安装`、`稍后提醒`、`跳过此版本`。

说明：当前页面在 `available` 状态下也会渲染底部进度条（截图中为 0%）。这是页面当前的实际表现，
不影响版本信息和按钮。

### 正在下载

![安装器：正在下载](images/09-ui-downloading.png)

进度按 `downloaded / total` 计算，显示百分比和已下载/总字节；按钮为 `取消`。

### 准备安装

![安装器：准备安装](images/10-ui-ready.png)

下载完成并校验通过后进入此状态，按钮为 `立即安装并重启`、`稍后`。

### 更新失败

![安装器：更新失败](images/11-ui-failed.png)

`retryable` 为真时显示 `重试`，同时提供 `关闭`。失败原因来自快照的 `message`。

## 5.2 页面到宿主

页面通过 `window.relayupInstallerHost.postMessage`（或 WKWebView/WebView2 的对应桥）发送 JSON：

```json
{"relayup":1,"action":"install","locale":"zh-CN"}
```

可用动作：

```text
ready | install | apply | skip | later | cancel | retry | open-notes | dismiss
```

宿主应校验协议版本 `relayup`，版本不匹配时拒绝处理。`locale` 来自 `navigator.language`。

## 5.3 宿主到页面

宿主渲染状态：

```javascript
window.relayupInstaller.render({
  page: "available",
  current_version: "1.0.0",
  current_build: 1,
  version: "1.1.0",
  build: 2,
  channel: "stable",
  release_notes: "修复若干问题",
  release_notes_url: "https://example.com/notes/1.1.0"
});
```

快照字段：

| 字段 | 说明 |
| --- | --- |
| `page` | 上表中的页面状态 |
| `current_version` / `current_build` | 当前版本，可省略 |
| `version` / `build` | 新版本，可省略 |
| `channel` | 渠道 |
| `release_notes` / `release_notes_url` | 更新说明与链接 |
| `downloaded` / `total` | 下载进度字节数 |
| `message` | 失败原因或补充文案 |
| `retryable` | 失败页是否显示重试 |

## 5.4 在宿主中加载

页面资源构建时复制到可执行文件旁的 `installer-ui/`；macOS 打包放到
`MyApp.app/Contents/Resources/installer-ui`。`InstallerUi::assets_directory(exe)` 的查找顺序：

```text
RELAYUP_INSTALLER_ASSETS
  → Contents/Resources/installer-ui
  → exe 目录/installer-ui
```

页面不访问网络，CSP 只允许同目录样式与脚本。

## 5.5 本地预览

直接打开：

```text
assets/installer/index.html?demo=1
```

没有宿主时页面会自动进入演示模式，可用按钮走完“立即安装 → 下载 → 准备安装 → 安装”的交互。
本手册的界面截图就是这样实际渲染并截取的。

## 5.6 状态与接入提示

- 页面只是视图；检查、下载、验签、暂存仍由 `InstallerFlow` / `UpdateManager` 完成。
- `available` 到 `downloading` 的状态切换由宿主推送，页面不自行发起下载。
- 原生 WebView 的桥接、窗口生命周期、键盘可访问性未在本次验证。
- 页面文案当前为中文，未看到多语言资源文件；多语言需要宿主或后续页面版本支持（未验证）。
