(function () {
  "use strict";

  var PROTOCOL = 1;
  var ACTIONS = {
    ready: true,
    install: true,
    apply: true,
    skip: true,
    later: true,
    cancel: true,
    retry: true,
    "open-notes": true,
    dismiss: true
  };

  var el = {
    title: document.getElementById("title"),
    subtitle: document.getElementById("subtitle"),
    versions: document.getElementById("versions"),
    currentVersion: document.getElementById("currentVersion"),
    newVersion: document.getElementById("newVersion"),
    channel: document.getElementById("channel"),
    notesSection: document.getElementById("notesSection"),
    notes: document.getElementById("notes"),
    notesLink: document.getElementById("notesLink"),
    progressSection: document.getElementById("progressSection"),
    progressBar: document.getElementById("progressBar"),
    progressFill: document.getElementById("progressFill"),
    progressPercent: document.getElementById("progressPercent"),
    progressBytes: document.getElementById("progressBytes"),
    message: document.getElementById("message"),
    primary: document.getElementById("primary"),
    secondary: document.getElementById("secondary"),
    tertiary: document.getElementById("tertiary")
  };

  var PAGES = {
    checking: { title: "正在检查更新", subtitle: "正在连接更新服务…" },
    "up-to-date": { title: "已是最新版本", subtitle: "当前没有可用的更新" },
    available: { title: "发现新版本", subtitle: "建议在方便时完成更新" },
    downloading: { title: "正在下载更新", subtitle: "下载完成后会自动校验签名与完整性" },
    "ready-to-install": { title: "准备安装", subtitle: "更新已下载并校验完成，重启应用即可生效" },
    installed: { title: "正在安装", subtitle: "更新器已接管安装，应用即将重启" },
    skipped: { title: "已跳过此版本", subtitle: "该版本不会再提示，直到有更高版本" },
    deferred: { title: "稍后提醒", subtitle: "下次启动或手动检查时会再次提示" },
    failed: { title: "更新失败", subtitle: "本次更新没有完成，应用保持原状" }
  };

  var lastState = null;

  // 没有宿主（直接用浏览器打开）时进入演示模式，便于预览页面与交互。
  var DEMO = (function () {
    var params = new URLSearchParams(window.location.search);
    if (params.has("demo")) {
      return true;
    }
    return !hasHost();
  })();

  var demoTimer = null;

  function hasHost() {
    return Boolean(
      (window.relayupInstallerHost && window.relayupInstallerHost.postMessage) ||
        (window.webkit && window.webkit.messageHandlers &&
          window.webkit.messageHandlers.relayupInstaller) ||
        (window.chrome && window.chrome.webview && window.chrome.webview.postMessage)
    );
  }

  function post(action) {
    if (!ACTIONS[action]) {
      throw new Error("unknown installer action: " + action);
    }
    if (DEMO) {
      demo(action);
      return;
    }
    var text = JSON.stringify({
      relayup: PROTOCOL,
      action: action,
      locale: navigator.language || ""
    });
    if (window.relayupInstallerHost && window.relayupInstallerHost.postMessage) {
      window.relayupInstallerHost.postMessage(text);
      return;
    }
    if (window.webkit && window.webkit.messageHandlers &&
        window.webkit.messageHandlers.relayupInstaller) {
      window.webkit.messageHandlers.relayupInstaller.postMessage(text);
      return;
    }
    if (window.chrome && window.chrome.webview && window.chrome.webview.postMessage) {
      window.chrome.webview.postMessage(text);
    }
  }

  function text(value) {
    return value == null ? "" : String(value);
  }

  function setButton(button, label, action) {
    if (!label) {
      button.hidden = true;
      button.textContent = "";
      button.dataset.action = "";
      return;
    }
    button.textContent = label;
    button.dataset.action = action;
    button.hidden = false;
  }

  function formatBytes(value) {
    var bytes = Number(value) || 0;
    if (bytes >= 1024 * 1024 * 1024) {
      return (bytes / (1024 * 1024 * 1024)).toFixed(1) + " GB";
    }
    if (bytes >= 1024 * 1024) {
      return (bytes / (1024 * 1024)).toFixed(1) + " MB";
    }
    if (bytes >= 1024) {
      return Math.round(bytes / 1024) + " KB";
    }
    return bytes + " B";
  }

  function render(state) {
    state = state || {};
    var page = PAGES[state.page] ? state.page : "failed";
    var meta = PAGES[page];
    lastState = state;

    document.body.dataset.page = page;
    document.title = meta.title;
    el.title.textContent = meta.title;
    el.subtitle.textContent = text(state.message) || meta.subtitle;

    var current = text(state.current_version);
    var next = text(state.version);
    if (current || next) {
      el.versions.hidden = false;
      el.currentVersion.textContent = current
        ? "当前 " + current + (state.current_build ? " (" + state.current_build + ")" : "")
        : "";
      el.currentVersion.hidden = !current;
      el.newVersion.textContent = next;
      el.newVersion.hidden = !next;
      el.channel.textContent = text(state.channel);
      el.channel.hidden = !state.channel;
    } else {
      el.versions.hidden = true;
    }

    var showNotes = page === "available" || page === "downloading";
    el.notesSection.hidden = !(showNotes && text(state.release_notes));
    el.notes.textContent = text(state.release_notes);
    var hasLink = showNotes && Boolean(state.release_notes_url);
    el.notesLink.hidden = !hasLink;
    el.notesLink.dataset.url = hasLink ? state.release_notes_url : "";

    var downloading = page === "downloading";
    el.progressSection.hidden = !downloading;
    if (downloading) {
      var total = Number(state.total) || 0;
      var done = Number(state.downloaded) || 0;
      var percent = total > 0 ? Math.min(100, Math.floor((done * 100) / total)) : 0;
      el.progressFill.style.width = percent + "%";
      el.progressBar.setAttribute("aria-valuenow", String(percent));
      el.progressPercent.textContent = percent + "%";
      el.progressBytes.textContent = total > 0
        ? formatBytes(done) + " / " + formatBytes(total)
        : formatBytes(done);
    }

    el.message.hidden = page !== "failed" || !text(state.message);
    el.message.textContent = page === "failed" ? text(state.message) : "";

    setButton(el.primary, "", "");
    setButton(el.secondary, "", "");
    setButton(el.tertiary, "", "");

    switch (page) {
      case "available":
        setButton(el.primary, "立即安装", "install");
        setButton(el.secondary, "稍后提醒", "later");
        setButton(el.tertiary, "跳过此版本", "skip");
        break;
      case "downloading":
        setButton(el.secondary, "取消", "cancel");
        break;
      case "ready-to-install":
        setButton(el.primary, "立即安装并重启", "apply");
        setButton(el.secondary, "稍后", "later");
        break;
      case "failed":
        if (state.retryable) {
          setButton(el.primary, "重试", "retry");
        }
        setButton(el.secondary, "关闭", "dismiss");
        break;
      case "up-to-date":
      case "skipped":
      case "deferred":
        setButton(el.secondary, "关闭", "dismiss");
        break;
      default:
        break;
    }
  }

  function demo(action) {
    if (demoTimer) {
      clearInterval(demoTimer);
      demoTimer = null;
    }
    if (action === "dismiss") {
      render({ page: "up-to-date", current_version: "1.0.0", current_build: 1 });
      return;
    }
    if (action === "retry") {
      demoAvailable();
      return;
    }
    if (action === "install") {
      var done = 0;
      render({
        page: "downloading",
        current_version: "1.0.0",
        current_build: 1,
        version: "1.1.0",
        build: 2,
        downloaded: 0,
        total: 12.4 * 1024 * 1024
      });
      demoTimer = setInterval(function () {
        done = Math.min(done + 7, 100);
        var total = 12.4 * 1024 * 1024;
        render({
          page: "downloading",
          current_version: "1.0.0",
          current_build: 1,
          version: "1.1.0",
          build: 2,
          downloaded: Math.floor((total * done) / 100),
          total: total
        });
        if (done >= 100) {
          clearInterval(demoTimer);
          demoTimer = null;
          render({
            page: "ready-to-install",
            current_version: "1.0.0",
            current_build: 1,
            version: "1.1.0",
            build: 2,
            release_notes: "修复若干崩溃问题，提升启动速度。"
          });
        }
      }, 120);
      return;
    }
    if (action === "apply") {
      render({
        page: "installed",
        current_version: "1.0.0",
        current_build: 1,
        version: "1.1.0",
        build: 2
      });
      return;
    }
    if (action === "skip") {
      render({
        page: "skipped",
        current_version: "1.0.0",
        current_build: 1,
        version: "1.1.0",
        build: 2
      });
      return;
    }
    if (action === "later" || action === "cancel") {
      render({
        page: "deferred",
        current_version: "1.0.0",
        current_build: 1,
        version: "1.1.0",
        build: 2
      });
      return;
    }
    if (action === "open-notes") {
      return;
    }
  }

  function demoAvailable() {
    render({
      page: "available",
      current_version: "1.0.0",
      current_build: 1,
      version: "1.1.0",
      build: 2,
      channel: "stable",
      release_notes:
        "• 修复窗口在深色模式下对比度不足的问题\n• 提升大文件解包速度约 30%\n• 修复自动更新偶发重复提示\n• 更新内置证书与根证书链",
      release_notes_url: "https://example.com/releases/1.1.0"
    });
  }

  function actionFor(button) {
    return button.dataset.action || "";
  }

  function bind(button) {
    button.addEventListener("click", function () {
      var action = actionFor(button);
      if (action) {
        post(action);
      }
    });
  }

  bind(el.primary);
  bind(el.secondary);
  bind(el.tertiary);

  el.notesLink.addEventListener("click", function (event) {
    event.preventDefault();
    post("open-notes");
  });

  window.relayupInstaller = {
    protocol: PROTOCOL,
    render: render
  };

  if (DEMO) {
    demoAvailable();
  } else {
    post("ready");
  }
})();
