#include "relayup/ffi.h"

#include "relayup/health.h"
#include "relayup/http.h"
#include "relayup/provider.h"
#include "relayup/path_utf8.h"
#include "relayup/update_manager.h"
#include "relayup/verifier.h"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

static_assert(static_cast<int>(relayup::ErrorCode::Network) == RELAYUP_ERROR_NETWORK);
static_assert(static_cast<int>(relayup::ErrorCode::HttpStatus) == RELAYUP_ERROR_HTTP_STATUS);
static_assert(static_cast<int>(relayup::ErrorCode::HashMismatch) == RELAYUP_ERROR_HASH_MISMATCH);
static_assert(static_cast<int>(relayup::ErrorCode::SignatureInvalid) ==
              RELAYUP_ERROR_SIGNATURE_INVALID);
static_assert(static_cast<int>(relayup::ErrorCode::DiskFull) == RELAYUP_ERROR_DISK_FULL);
static_assert(static_cast<int>(relayup::ErrorCode::PermissionDenied) ==
              RELAYUP_ERROR_PERMISSION_DENIED);
static_assert(static_cast<int>(relayup::ErrorCode::FileLocked) == RELAYUP_ERROR_FILE_LOCKED);
static_assert(static_cast<int>(relayup::ErrorCode::Timeout) == RELAYUP_ERROR_TIMEOUT);
static_assert(static_cast<int>(relayup::ErrorCode::Cancelled) == RELAYUP_ERROR_CANCELLED);
static_assert(static_cast<int>(relayup::ErrorCode::DowngradeRejected) ==
              RELAYUP_ERROR_DOWNGRADE_REJECTED);
static_assert(static_cast<int>(relayup::ErrorCode::InvalidManifest) ==
              RELAYUP_ERROR_INVALID_MANIFEST);
static_assert(static_cast<int>(relayup::ErrorCode::InvalidJournal) ==
              RELAYUP_ERROR_INVALID_JOURNAL);
static_assert(static_cast<int>(relayup::ErrorCode::InvalidState) == RELAYUP_ERROR_INVALID_STATE);
static_assert(static_cast<int>(relayup::ErrorCode::NotFound) == RELAYUP_ERROR_NOT_FOUND);
static_assert(static_cast<int>(relayup::ErrorCode::AlreadyRunning) ==
              RELAYUP_ERROR_ALREADY_RUNNING);
static_assert(static_cast<int>(relayup::ErrorCode::Unsupported) == RELAYUP_ERROR_UNSUPPORTED);
static_assert(static_cast<int>(relayup::ErrorCode::Internal) == RELAYUP_ERROR_INTERNAL);
static_assert(static_cast<int>(relayup::ErrorCode::Security) == RELAYUP_ERROR_SECURITY);
static_assert(static_cast<int>(relayup::ErrorCode::PinMismatch) ==
              RELAYUP_ERROR_PIN_MISMATCH);
static_assert(static_cast<int>(relayup::ErrorCode::ProxyAuthRequired) ==
              RELAYUP_ERROR_PROXY_AUTH_REQUIRED);

static_assert(static_cast<int>(relayup::UpdateState::Idle) == RELAYUP_STATE_IDLE);
static_assert(static_cast<int>(relayup::UpdateState::Checking) == RELAYUP_STATE_CHECKING);
static_assert(static_cast<int>(relayup::UpdateState::UpToDate) == RELAYUP_STATE_UP_TO_DATE);
static_assert(static_cast<int>(relayup::UpdateState::Available) == RELAYUP_STATE_AVAILABLE);
static_assert(static_cast<int>(relayup::UpdateState::Staging) == RELAYUP_STATE_STAGING);
static_assert(static_cast<int>(relayup::UpdateState::Verifying) == RELAYUP_STATE_VERIFYING);
static_assert(static_cast<int>(relayup::UpdateState::Staged) == RELAYUP_STATE_STAGED);
static_assert(static_cast<int>(relayup::UpdateState::HandingOff) == RELAYUP_STATE_HANDING_OFF);
static_assert(static_cast<int>(relayup::UpdateState::Exited) == RELAYUP_STATE_EXITED);
static_assert(static_cast<int>(relayup::UpdateState::Failed) == RELAYUP_STATE_FAILED);
static_assert(static_cast<int>(relayup::UpdateState::Cancelled) == RELAYUP_STATE_CANCELLED);
static_assert(static_cast<int>(relayup::UpdateState::Closed) == RELAYUP_STATE_CLOSED);

std::string copy_string(const char *text)
{
    return text ? std::string(text) : std::string();
}

std::filesystem::path path_from_utf8(const char *text)
{
    // 命令行与 FFI 约定使用 UTF-8；实现见 relayup/path_utf8.h（Windows 走 u8string）。
    return text ? relayup::path_from_utf8(std::string_view(text)) : std::filesystem::path{};
}

std::string utf8_from_path(const std::filesystem::path &path)
{
    return relayup::path_to_utf8(path);
}

char *dup_cstr(std::string_view text)
{
    char *out = static_cast<char *>(std::malloc(text.size() + 1));
    if (!out)
        return nullptr;
    // 空 string_view 的 data() 可能是 nullptr；某些 CRT 的 memcpy 即使长度为 0
    // 也会读取源地址，不能无条件调用。
    if (!text.empty())
        std::memcpy(out, text.data(), text.size());
    out[text.size()] = '\0';
    return out;
}

void fill_error(relayup_error *out, relayup::ErrorCode code, std::string_view message,
                std::string_view stage = {}, bool retryable = false, int sys_error = 0)
{
    if (!out)
        return;
    out->code = static_cast<std::int32_t>(code);
    out->message = dup_cstr(message);
    out->stage = dup_cstr(stage);
    out->retryable = retryable ? 1 : 0;
    out->sys_error = sys_error;
}

std::int32_t fail(relayup_error *out, const relayup::Error &error)
{
    fill_error(out, error.code, error.message, error.stage, error.retryable, error.sys_error);
    return static_cast<std::int32_t>(error.code);
}

std::int32_t fail(relayup_error *out, relayup::ErrorCode code, std::string_view message,
                  std::string_view stage = {})
{
    fill_error(out, code, message, stage);
    return static_cast<std::int32_t>(code);
}

std::chrono::milliseconds milliseconds_or(int value, int fallback)
{
    return std::chrono::milliseconds(value > 0 ? value : fallback);
}

} // namespace

struct relayup_manager {
    std::unique_ptr<relayup::UpdateManager> updater;
    std::optional<relayup::CheckResult> last_check;
    std::optional<relayup::StagedUpdate> last_staged;
    // cancel 与每次调用的 stop_source 重置互斥；request_stop 本身线程安全。
    std::mutex cancel_mutex;
    std::stop_source stop_source;
    std::string journal_path_utf8;
};

namespace {

relayup_manager *create_manager(const relayup_options *options,
                                const relayup_provider_options *provider,
                                const std::vector<std::string> &public_keys,
                                relayup_error *error)
{
    if (error)
        *error = {};
    if (!options || !provider) {
        fail(error, relayup::ErrorCode::Internal, "options/provider 不能为空", "ffi");
        return nullptr;
    }
    // ABI 5 允许尾部追加字段：只要求 struct_size 覆盖新增字段之前的全部内容。
    if (options->abi_version != RELAYUP_ABI_VERSION ||
        options->struct_size <
            offsetof(relayup_options, allow_untrusted_platform_signature)) {
        fail(error, relayup::ErrorCode::Unsupported, "relayup_options ABI 版本不匹配", "ffi");
        return nullptr;
    }
    if (provider->abi_version != RELAYUP_ABI_VERSION ||
        provider->struct_size < offsetof(relayup_provider_options, spki_pins)) {
        fail(error, relayup::ErrorCode::Unsupported,
             "relayup_provider_options ABI 版本不匹配", "ffi");
        return nullptr;
    }
    if (public_keys.empty()) {
        fail(error, relayup::ErrorCode::InvalidManifest,
             "public_key 不能为空：必须提供内置 Ed25519 公钥", "ffi");
        return nullptr;
    }
    if (!options->work_root || options->work_root[0] == '\0') {
        fail(error, relayup::ErrorCode::Internal, "work_root 不能为空", "ffi");
        return nullptr;
    }

    try {
        relayup::UpdateOptions cpp;
        cpp.product = copy_string(options->product);
        cpp.work_root = path_from_utf8(options->work_root);
        if (options->state_file && options->state_file[0] != '\0')
            cpp.state_file = path_from_utf8(options->state_file);
        cpp.install_root = path_from_utf8(options->install_root);
        cpp.updater_exe = path_from_utf8(options->updater_exe);
        if (options->bootstrap_exe && options->bootstrap_exe[0] != '\0')
            cpp.bootstrap_exe = path_from_utf8(options->bootstrap_exe);
        cpp.relaunch_exe = copy_string(options->relaunch_exe);
        if (options->relaunch_args && options->relaunch_args_len > 0) {
            cpp.relaunch_args.reserve(options->relaunch_args_len);
            for (std::size_t i = 0; i < options->relaunch_args_len; ++i)
                cpp.relaunch_args.push_back(copy_string(options->relaunch_args[i]));
        }
        cpp.health_timeout = std::chrono::milliseconds(
            options->health_timeout_ms > 0 ? options->health_timeout_ms : 30000);
        cpp.keep_backups = options->keep_backups;
        if (options->max_payload_bytes > 0)
            cpp.max_payload_bytes = options->max_payload_bytes;
        if (options->max_payload_files > 0)
            cpp.max_payload_files = options->max_payload_files;
        if (options->updater_manifest && options->updater_manifest[0] != '\0')
            cpp.updater_manifest = path_from_utf8(options->updater_manifest);
        cpp.updater_version = copy_string(options->updater_version);
        cpp.updater_build = options->updater_build;
        cpp.channel = copy_string(options->channel);
        cpp.device_id = copy_string(options->device_id);
        cpp.require_platform_signature = options->require_platform_signature != 0;
        cpp.require_notarization = options->require_notarization != 0;
        cpp.require_signing_identity = options->require_signing_identity != 0;
        if (options->struct_size >= offsetof(relayup_options, allow_untrusted_platform_signature) +
                                       sizeof(options->allow_untrusted_platform_signature))
            cpp.allow_untrusted_platform_signature =
                options->allow_untrusted_platform_signature != 0;
        if (options->struct_size >=
                offsetof(relayup_options, preserved_paths) + sizeof(options->preserved_paths) +
                    sizeof(options->preserved_len) &&
            options->preserved_paths && options->preserved_len > 0) {
            cpp.preserved_paths.reserve(options->preserved_len);
            for (std::size_t i = 0; i < options->preserved_len; ++i)
                cpp.preserved_paths.push_back(copy_string(options->preserved_paths[i]));
        }
        // FFI 始终开启 journal 绑定：公钥同时用于清单验签与更新器复核。
        cpp.manifest_public_keys = public_keys;

        std::unique_ptr<relayup::UpdateProvider> cpp_provider;
        if (provider->kind == RELAYUP_PROVIDER_FILESYSTEM) {
            if (!provider->root || provider->root[0] == '\0') {
                fail(error, relayup::ErrorCode::Internal, "文件系统 Provider 缺少 root", "ffi");
                return nullptr;
            }
            cpp_provider = std::make_unique<relayup::FileSystemProvider>(
                path_from_utf8(provider->root));
        } else if (provider->kind == RELAYUP_PROVIDER_HTTP) {
            relayup::HttpProviderOptions http;
            http.manifest_url = copy_string(provider->manifest_url);
            if (provider->manifest_urls && provider->manifest_urls_len > 0) {
                http.manifest_urls.reserve(provider->manifest_urls_len);
                for (std::size_t i = 0; i < provider->manifest_urls_len; ++i)
                    http.manifest_urls.push_back(copy_string(provider->manifest_urls[i]));
            }
            if (http.manifest_url.empty() && http.manifest_urls.empty()) {
                fail(error, relayup::ErrorCode::InvalidManifest, "HTTP Provider 缺少清单地址",
                     "ffi");
                return nullptr;
            }
            if (!provider->cache_root || provider->cache_root[0] == '\0') {
                fail(error, relayup::ErrorCode::Internal, "HTTP Provider 缺少 cache_root", "ffi");
                return nullptr;
            }
            http.cache_root = path_from_utf8(provider->cache_root);
            http.tls.require_https = provider->require_https != 0;
            http.tls.allow_insecure_localhost = provider->allow_insecure_localhost != 0;
            if (provider->extra_headers && provider->extra_headers_len > 0) {
                http.extra_headers.reserve(provider->extra_headers_len);
                for (std::size_t i = 0; i < provider->extra_headers_len; ++i) {
                    relayup::HttpHeader header;
                    header.name = copy_string(provider->extra_headers[i].name);
                    header.value = copy_string(provider->extra_headers[i].value);
                    if (!header.name.empty())
                        http.extra_headers.push_back(std::move(header));
                }
            }
            http.max_attempts = provider->max_attempts > 0 ? provider->max_attempts : 4;
            http.retry_delay = milliseconds_or(provider->retry_delay_ms, 500);
            http.connect_timeout = milliseconds_or(provider->connect_timeout_ms, 15000);
            http.request_timeout = milliseconds_or(provider->request_timeout_ms, 120000);

            // ABI 5 追加字段：按 struct_size 判断调用方是否提供。
            auto has_field = [&](std::size_t end_offset) {
                return provider->struct_size >= end_offset;
            };
            if (has_field(offsetof(relayup_provider_options, spki_pins_len) +
                          sizeof(provider->spki_pins_len))) {
                if (provider->spki_pins && provider->spki_pins_len > 0) {
                    http.spki_pins.reserve(provider->spki_pins_len);
                    for (std::size_t i = 0; i < provider->spki_pins_len; ++i) {
                        const char *pin = provider->spki_pins[i];
                        if (pin && pin[0] != '\0')
                            http.spki_pins.push_back(pin);
                    }
                }
            }
            if (has_field(offsetof(relayup_provider_options, proxy_mode) +
                          sizeof(provider->proxy_mode))) {
                switch (provider->proxy_mode) {
                case 1:
                    http.proxy.mode = relayup::ProxyConfig::Mode::Explicit;
                    break;
                case 2:
                    http.proxy.mode = relayup::ProxyConfig::Mode::Direct;
                    break;
                default:
                    http.proxy.mode = relayup::ProxyConfig::Mode::Auto;
                    break;
                }
            }
            if (has_field(offsetof(relayup_provider_options, use_system_proxy) +
                          sizeof(provider->use_system_proxy)))
                http.proxy.use_system_proxy = provider->use_system_proxy != 0;
            if (has_field(offsetof(relayup_provider_options, http_proxy) +
                          sizeof(provider->http_proxy)))
                http.proxy.http_proxy = copy_string(provider->http_proxy);
            if (has_field(offsetof(relayup_provider_options, https_proxy) +
                          sizeof(provider->https_proxy)))
                http.proxy.https_proxy = copy_string(provider->https_proxy);
            if (has_field(offsetof(relayup_provider_options, no_proxy) +
                          sizeof(provider->no_proxy)))
                http.proxy.no_proxy = copy_string(provider->no_proxy);

            cpp_provider = std::make_unique<relayup::HttpProvider>(std::move(http));
        } else {
            fail(error, relayup::ErrorCode::Unsupported, "未知的 Provider 类型", "ffi");
            return nullptr;
        }

        auto keyring = relayup::make_ed25519_keyring(public_keys);
        if (!keyring) {
            fail(error, keyring.error());
            return nullptr;
        }
        auto verifier = std::make_shared<relayup::Ed25519Keyring>(keyring.take());

        auto *manager = new relayup_manager;
        manager->updater = std::make_unique<relayup::UpdateManager>(
            std::move(cpp), std::move(cpp_provider), std::move(verifier));
        return manager;
    } catch (const std::exception &ex) {
        fail(error, relayup::ErrorCode::Internal,
             std::string("创建 UpdateManager 失败：") + ex.what(), "ffi");
        return nullptr;
    } catch (...) {
        fail(error, relayup::ErrorCode::Internal, "创建 UpdateManager 失败：未知异常", "ffi");
        return nullptr;
    }
}

} // namespace

extern "C" {

relayup_manager *relayup_manager_create(const relayup_options *options,
                                        const relayup_provider_options *provider,
                                        const char *public_key_base64, relayup_error *error)
{
    if (error)
        *error = {};
    try {
        if (!public_key_base64 || public_key_base64[0] == '\0') {
            fail(error, relayup::ErrorCode::InvalidManifest,
                 "public_key 不能为空：必须提供内置 Ed25519 公钥", "ffi");
            return nullptr;
        }
        return create_manager(options, provider, {std::string(public_key_base64)}, error);
    } catch (const std::exception &ex) {
        fail(error, relayup::ErrorCode::Internal,
             std::string("复制公钥失败：") + ex.what(), "ffi");
        return nullptr;
    } catch (...) {
        fail(error, relayup::ErrorCode::Internal, "复制公钥失败：未知异常", "ffi");
        return nullptr;
    }
}

relayup_manager *relayup_manager_create_with_keys(const relayup_options *options,
                                                  const relayup_provider_options *provider,
                                                  const char *const *public_keys,
                                                  size_t public_keys_len, relayup_error *error)
{
    if (error)
        *error = {};
    try {
        if (!public_keys || public_keys_len == 0) {
            fail(error, relayup::ErrorCode::InvalidManifest,
                 "public_keys 不能为空：至少提供一把可信 Ed25519 公钥", "ffi");
            return nullptr;
        }
        std::vector<std::string> keys;
        keys.reserve(public_keys_len);
        for (size_t i = 0; i < public_keys_len; ++i) {
            if (!public_keys[i])
                continue;
            keys.emplace_back(public_keys[i]);
        }
        return create_manager(options, provider, keys, error);
    } catch (const std::exception &ex) {
        fail(error, relayup::ErrorCode::Internal,
             std::string("复制公钥列表失败：") + ex.what(), "ffi");
        return nullptr;
    } catch (...) {
        fail(error, relayup::ErrorCode::Internal, "复制公钥列表失败：未知异常", "ffi");
        return nullptr;
    }
}

void relayup_manager_destroy(relayup_manager *manager)
{
    delete manager;
}

std::int32_t relayup_manager_state(const relayup_manager *manager)
{
    if (!manager || !manager->updater)
        return RELAYUP_STATE_CLOSED;
    return static_cast<std::int32_t>(manager->updater->state());
}

void relayup_manager_cancel(relayup_manager *manager)
{
    if (!manager)
        return;
    std::lock_guard<std::mutex> lock(manager->cancel_mutex);
    manager->stop_source.request_stop();
}

std::int32_t relayup_manager_check(relayup_manager *manager, const char *current_version,
                                   std::int64_t current_build, relayup_check_result *out,
                                   relayup_error *error)
{
    if (error)
        *error = {};
    if (out)
        *out = {};
    if (!manager || !manager->updater || !current_version || !out) {
        return fail(error, relayup::ErrorCode::Internal, "check 参数非法", "ffi");
    }

    try {
        std::stop_token token;
        {
            std::lock_guard<std::mutex> lock(manager->cancel_mutex);
            // 上一次取消生效后，为新的调用换一个干净的 stop_source。
            if (manager->stop_source.stop_requested())
                manager->stop_source = std::stop_source{};
            token = manager->stop_source.get_token();
        }

        auto checked = manager->updater->check(current_version, current_build, token);
        if (!checked)
            return fail(error, checked.error());

        manager->last_check = checked.take();
        manager->last_staged.reset();
        manager->journal_path_utf8.clear();

        const relayup::CheckResult &result = *manager->last_check;
        out->available = result.available ? 1 : 0;
        out->version = dup_cstr(result.info.version);
        out->build = result.info.build;
        out->channel = dup_cstr(result.info.channel);
        out->rollout = result.info.rollout;
        out->artifact_sha256 = dup_cstr(result.info.artifact.sha256);
        out->release_notes = dup_cstr(result.info.release_notes);
        out->release_notes_url = dup_cstr(result.info.release_notes_url);
        out->unavailable_reason = dup_cstr(result.unavailable_reason);
        return RELAYUP_ERROR_NONE;
    } catch (const std::exception &ex) {
        return fail(error, relayup::ErrorCode::Internal,
                    std::string("check 异常：") + ex.what(), "ffi");
    } catch (...) {
        return fail(error, relayup::ErrorCode::Internal, "check 异常：未知异常", "ffi");
    }
}

std::int32_t relayup_manager_download_and_stage(relayup_manager *manager,
                                                relayup_progress_fn progress, void *user_data,
                                                relayup_error *error)
{
    if (error)
        *error = {};
    if (!manager || !manager->updater) {
        return fail(error, relayup::ErrorCode::Internal, "manager 为空", "ffi");
    }
    if (!manager->last_check) {
        return fail(error, relayup::ErrorCode::InvalidState, "尚未调用 check", "ffi");
    }
    if (!manager->last_check->available) {
        return fail(error, relayup::ErrorCode::InvalidState, "最近一次 check 没有可用更新",
                    "ffi");
    }

    try {
        relayup::ProgressCallback callback;
        if (progress) {
            callback = [progress, user_data](std::uint64_t done, std::uint64_t total) {
                progress(done, total, user_data);
            };
        }

        std::stop_token token;
        {
            std::lock_guard<std::mutex> lock(manager->cancel_mutex);
            if (manager->stop_source.stop_requested())
                manager->stop_source = std::stop_source{};
            token = manager->stop_source.get_token();
        }

        auto staged =
            manager->updater->download_and_stage(manager->last_check->info, token, callback);
        if (!staged)
            return fail(error, staged.error());

        manager->journal_path_utf8 = utf8_from_path(staged.value().journal_path);
        manager->last_staged = staged.take();
        return RELAYUP_ERROR_NONE;
    } catch (const std::exception &ex) {
        return fail(error, relayup::ErrorCode::Internal,
                    std::string("download_and_stage 异常：") + ex.what(), "ffi");
    } catch (...) {
        return fail(error, relayup::ErrorCode::Internal,
                    "download_and_stage 异常：未知异常", "ffi");
    }
}

std::int32_t relayup_manager_skip(relayup_manager *manager, std::int64_t build,
                                  const char *version, relayup_error *error)
{
    if (error)
        *error = {};
    if (!manager || !manager->updater) {
        return fail(error, relayup::ErrorCode::Internal, "manager 为空", "ffi");
    }

    try {
        const std::string version_text = copy_string(version);
        auto skipped = manager->updater->skip(build, version_text);
        if (!skipped)
            return fail(error, skipped.error());

        // 跳过会改变“是否可用”的判断，旧结果不能继续用于下载。
        manager->last_check.reset();
        manager->last_staged.reset();
        manager->journal_path_utf8.clear();
        return RELAYUP_ERROR_NONE;
    } catch (const std::exception &ex) {
        return fail(error, relayup::ErrorCode::Internal,
                    std::string("skip 异常：") + ex.what(), "ffi");
    } catch (...) {
        return fail(error, relayup::ErrorCode::Internal, "skip 异常：未知异常", "ffi");
    }
}

std::int32_t relayup_manager_apply_and_relaunch(relayup_manager *manager,
                                                std::uint64_t *updater_pid,
                                                relayup_error *error)
{
    if (error)
        *error = {};
    if (updater_pid)
        *updater_pid = 0;
    if (!manager || !manager->updater) {
        return fail(error, relayup::ErrorCode::Internal, "manager 为空", "ffi");
    }
    if (!manager->last_staged) {
        return fail(error, relayup::ErrorCode::InvalidState, "尚未完成 download_and_stage",
                    "ffi");
    }

    try {
        auto applied = manager->updater->apply_and_relaunch(*manager->last_staged);
        if (!applied)
            return fail(error, applied.error());
        if (updater_pid)
            *updater_pid = applied.value().updater_pid;
        return RELAYUP_ERROR_NONE;
    } catch (const std::exception &ex) {
        return fail(error, relayup::ErrorCode::Internal,
                    std::string("apply_and_relaunch 异常：") + ex.what(), "ffi");
    } catch (...) {
        return fail(error, relayup::ErrorCode::Internal,
                    "apply_and_relaunch 异常：未知异常", "ffi");
    }
}

void relayup_manager_shutdown(relayup_manager *manager)
{
    if (manager && manager->updater)
        manager->updater->shutdown();
}

const char *relayup_manager_journal_path(const relayup_manager *manager)
{
    if (!manager)
        return "";
    return manager->journal_path_utf8.c_str();
}

const char *relayup_version(void)
{
    return RELAYUP_VERSION;
}

int32_t relayup_abi_version(void)
{
    return RELAYUP_ABI_VERSION;
}

const char *relayup_build_info(void)
{
#ifdef RELAYUP_BUILD_COMPILER
    constexpr const char *compiler = RELAYUP_BUILD_COMPILER;
#else
    constexpr const char *compiler = "unknown";
#endif
#ifdef RELAYUP_BUILD_PLATFORM
    constexpr const char *platform = RELAYUP_BUILD_PLATFORM;
#else
    constexpr const char *platform = "unknown";
#endif
#ifdef RELAYUP_BUILD_ARCH
    constexpr const char *arch = RELAYUP_BUILD_ARCH;
#else
    constexpr const char *arch = "unknown";
#endif
    static const std::string info = std::string("relayup ") + RELAYUP_VERSION +
                                    " abi=" + std::to_string(RELAYUP_ABI_VERSION) +
                                    " compiler=" + compiler + " platform=" + platform +
                                    " arch=" + arch;
    return info.c_str();
}

std::int32_t relayup_report_update_ready(std::int64_t build, relayup_error *error)
{
    if (error)
        *error = {};
    try {
        auto reported = relayup::report_update_ready(build);
        return reported ? RELAYUP_ERROR_NONE : fail(error, reported.error());
    } catch (const std::exception &ex) {
        return fail(error, relayup::ErrorCode::Internal,
                    std::string("report_update_ready 异常：") + ex.what(), "ffi");
    } catch (...) {
        return fail(error, relayup::ErrorCode::Internal,
                    "report_update_ready 异常：未知异常", "ffi");
    }
}

std::int32_t relayup_report_update_failure(std::int64_t build, const char *reason,
                                           relayup_error *error)
{
    if (error)
        *error = {};
    try {
        auto reported = relayup::report_update_failure(build, copy_string(reason));
        return reported ? RELAYUP_ERROR_NONE : fail(error, reported.error());
    } catch (const std::exception &ex) {
        return fail(error, relayup::ErrorCode::Internal,
                    std::string("report_update_failure 异常：") + ex.what(), "ffi");
    } catch (...) {
        return fail(error, relayup::ErrorCode::Internal,
                    "report_update_failure 异常：未知异常", "ffi");
    }
}

void relayup_check_result_free(relayup_check_result *result)
{
    if (!result)
        return;
    std::free(result->version);
    std::free(result->channel);
    std::free(result->artifact_sha256);
    std::free(result->release_notes);
    std::free(result->release_notes_url);
    std::free(result->unavailable_reason);
    *result = {};
}

void relayup_error_free(relayup_error *error)
{
    if (!error)
        return;
    std::free(error->message);
    std::free(error->stage);
    *error = {};
}

} // extern "C"
