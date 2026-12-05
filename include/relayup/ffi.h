#ifndef RELAYUP_FFI_H
#define RELAYUP_FFI_H

// relayup 的稳定 C ABI：供 Rust（或其他语言）调用现有 C++ 核心。
//
// 约定：
// - 所有字符串均为 UTF-8、以 NUL 结尾；仅在调用期间借用，库内部会复制。
// - 不跨 ABI 抛异常；失败通过返回值和 relayup_error 报告。
// - relayup_manager 不是线程安全的；只有 relayup_manager_cancel 可在另一个
//   线程调用（内部用 stop_source，受互斥量保护）。
// - 路径字段在 Windows 上按 UTF-8 转成 std::filesystem::path。

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RELAYUP_ABI_VERSION 5

// 与 C++ ErrorCode 的值保持一致；新增值只能追加。
typedef enum relayup_error_code {
    RELAYUP_ERROR_NONE = 0,
    RELAYUP_ERROR_NETWORK = 1,
    RELAYUP_ERROR_HTTP_STATUS = 2,
    RELAYUP_ERROR_HASH_MISMATCH = 3,
    RELAYUP_ERROR_SIGNATURE_INVALID = 4,
    RELAYUP_ERROR_DISK_FULL = 5,
    RELAYUP_ERROR_PERMISSION_DENIED = 6,
    RELAYUP_ERROR_FILE_LOCKED = 7,
    RELAYUP_ERROR_TIMEOUT = 8,
    RELAYUP_ERROR_CANCELLED = 9,
    RELAYUP_ERROR_DOWNGRADE_REJECTED = 10,
    RELAYUP_ERROR_INVALID_MANIFEST = 11,
    RELAYUP_ERROR_INVALID_JOURNAL = 12,
    RELAYUP_ERROR_INVALID_STATE = 13,
    RELAYUP_ERROR_NOT_FOUND = 14,
    RELAYUP_ERROR_ALREADY_RUNNING = 15,
    RELAYUP_ERROR_UNSUPPORTED = 16,
    RELAYUP_ERROR_INTERNAL = 17,
    RELAYUP_ERROR_INVALID_PATCH = 18,
    RELAYUP_ERROR_SECURITY = 19,
    RELAYUP_ERROR_PIN_MISMATCH = 20,
    RELAYUP_ERROR_PROXY_AUTH_REQUIRED = 21,
} relayup_error_code;

// 与 C++ UpdateState 的值保持一致。
typedef enum relayup_state {
    RELAYUP_STATE_IDLE = 0,
    RELAYUP_STATE_CHECKING = 1,
    RELAYUP_STATE_UP_TO_DATE = 2,
    RELAYUP_STATE_AVAILABLE = 3,
    RELAYUP_STATE_STAGING = 4,
    RELAYUP_STATE_VERIFYING = 5,
    RELAYUP_STATE_STAGED = 6,
    RELAYUP_STATE_HANDING_OFF = 7,
    RELAYUP_STATE_EXITED = 8,
    RELAYUP_STATE_FAILED = 9,
    RELAYUP_STATE_CANCELLED = 10,
    RELAYUP_STATE_CLOSED = 11,
} relayup_state;

typedef enum relayup_provider_kind {
    RELAYUP_PROVIDER_FILESYSTEM = 0,
    RELAYUP_PROVIDER_HTTP = 1,
} relayup_provider_kind;

typedef struct relayup_error {
    int32_t code;      // relayup_error_code
    char *message;     // 需要 relayup_error_free
    char *stage;       // 需要 relayup_error_free
    int32_t retryable;
    int32_t sys_error;
} relayup_error;

typedef struct relayup_http_header {
    const char *name;
    const char *value;
} relayup_http_header;

typedef struct relayup_provider_options {
    uint32_t abi_version;
    uint32_t struct_size;
    relayup_provider_kind kind;

    // kind == FILESYSTEM：来源根目录（其下有 manifest.json 与产物）。
    const char *root;

    // kind == HTTP：主清单地址、备用清单地址、断点续传缓存目录。
    const char *manifest_url;
    const char *const *manifest_urls;
    size_t manifest_urls_len;
    const char *cache_root;

    int32_t require_https;             // 0/1，默认由调用方显式填写
    int32_t allow_insecure_localhost;  // 0/1，仅本地测试
    const relayup_http_header *extra_headers;
    size_t extra_headers_len;

    int32_t max_attempts;              // <=0 用默认 4
    int32_t retry_delay_ms;            // <=0 用默认 500
    int32_t connect_timeout_ms;        // <=0 用默认 15000
    int32_t request_timeout_ms;        // <=0 用默认 120000

    // 以下字段为 ABI 5 追加；旧调用方 struct_size 截止到 request_timeout_ms 仍兼容，
    // 库只读取 struct_size 覆盖的部分，缺失字段按默认值处理。

    // SPKI pin：base64 或 64 位 hex 的 SHA-256(DER SubjectPublicKeyInfo)。
    // 可配置多个（轮换期新旧并存），任一匹配即通过；空数组表示只依赖系统证书校验。
    // 校验失败返回 RELAYUP_ERROR_PIN_MISMATCH，不重试、不换源。
    const char *const *spki_pins;
    size_t spki_pins_len;

    // 代理模式：0=Auto（显式字段 > 环境变量 > 系统代理），1=Explicit（仅字段），
    // 2=Direct（强制直连）。缺失时按 0 处理。
    int32_t proxy_mode;
    // Auto 模式是否回退系统代理（macOS/Windows）；0/1，缺失时按 1 处理。
    int32_t use_system_proxy;
    // 显式代理地址（http://host:port，可含 user:password@）；空表示未配置。
    const char *http_proxy;
    const char *https_proxy;
    const char *no_proxy;
} relayup_provider_options;

typedef struct relayup_options {
    uint32_t abi_version;
    uint32_t struct_size;

    const char *product;
    const char *work_root;
    const char *state_file;      // 可空
    const char *install_root;
    const char *updater_exe;
    const char *relaunch_exe;    // 必填，相对于 install_root 的安全相对路径
    const char *const *relaunch_args;
    size_t relaunch_args_len;

    const char *updater_manifest; // 可空
    const char *updater_version;  // 可空
    int64_t updater_build;

    const char *channel;          // 可空
    const char *device_id;        // 可空，库会持久化到 work_root/device-id

    int32_t require_platform_signature; // 0/1
    int32_t require_notarization;       // 0/1，仅 macOS
    int32_t require_signing_identity;   // 0/1，要求新包签名身份与当前安装一致

    // 可空：稳定 bootstrapper 路径。非空时由它监督 updater_exe。
    // ABI 5 起 build 字段为 64 位；struct_size 必须覆盖调用方已知的全部字段，调用方应零初始化后逐字段填写。
    const char *bootstrap_exe;

    int32_t health_timeout_ms;       // <=0 用默认 30000
    int32_t keep_backups;            // <0 全部保留，0 清理，>0 保留数量
    uint64_t max_payload_bytes;      // 0 用默认 8 GiB
    uint64_t max_payload_files;      // 0 用默认 100000

    // 0.3.1 追加：平台签名降级开关。0=严格（默认），1=未签名/不受信只记录不拒绝。
    // 旧调用方 struct_size 截止到 max_payload_files 仍然兼容；库只读取 struct_size 覆盖的字段。
    int32_t allow_untrusted_platform_signature;

    // 0.5.0 追加：安装根内需跨换入保留的相对路径（UTF-8），语义同 C++ ApplyPolicy。
    // 数组与字符串仅在本调用期间借用，库内部会复制。NULL/0＝现有行为。
    // 同样按 struct_size 门控：旧调用方截止到 allow_untrusted_platform_signature 仍兼容。
    const char *const *preserved_paths;
    size_t preserved_len;
} relayup_options;

typedef struct relayup_manager relayup_manager;

typedef struct relayup_check_result {
    int32_t available;
    char *version;          // 需要 relayup_check_result_free
    int64_t build;
    char *channel;          // 需要 relayup_check_result_free
    int32_t rollout;
    char *artifact_sha256;  // 需要 relayup_check_result_free
    char *release_notes;    // 需要 relayup_check_result_free；可空字符串
    char *release_notes_url; // 需要 relayup_check_result_free；可空字符串
    char *unavailable_reason; // 需要 relayup_check_result_free；available=0 时的原因
} relayup_check_result;

typedef void (*relayup_progress_fn)(uint64_t done, uint64_t total, void *user_data);

// 创建管理器；失败返回 NULL 并填充 error。public_key 必须非空（base64 Ed25519），
// 同时用于清单验签与 journal 绑定。
relayup_manager *relayup_manager_create(const relayup_options *options,
                                        const relayup_provider_options *provider,
                                        const char *public_key_base64,
                                        relayup_error *error);

// 多公钥版本：每项为 "id=base64" 或 "base64"（"!" 前缀表示已吊销）。
// 用于密钥轮换期间同时信任新旧密钥；清单带 key_id 时只接受同 id 的密钥。
// 数组仅在本调用期间借用，库内部会复制。
relayup_manager *relayup_manager_create_with_keys(const relayup_options *options,
                                                  const relayup_provider_options *provider,
                                                  const char *const *public_keys,
                                                  size_t public_keys_len,
                                                  relayup_error *error);

void relayup_manager_destroy(relayup_manager *manager);

int32_t relayup_manager_state(const relayup_manager *manager);

// 可在另一个线程调用，用于取消正在进行的 check/download。
void relayup_manager_cancel(relayup_manager *manager);

// 返回 relayup_error_code；0 表示成功。out 会被清零并填充新结果。
int32_t relayup_manager_check(relayup_manager *manager, const char *current_version,
                              int64_t current_build, relayup_check_result *out,
                              relayup_error *error);

// 使用最近一次 check 的结果下载并落盘。progress 可为空。
int32_t relayup_manager_download_and_stage(relayup_manager *manager,
                                           relayup_progress_fn progress, void *user_data,
                                           relayup_error *error);

// 跳过指定 build：后续 check 不再提示该版本。version 可为空。
// 成功后最近一次 check/stage 结果失效，需重新 check 才能再次下载。
int32_t relayup_manager_skip(relayup_manager *manager, int64_t build, const char *version,
                             relayup_error *error);

// 使用最近一次 stage 的结果拉起更新器；成功后调用方必须尽快退出。
int32_t relayup_manager_apply_and_relaunch(relayup_manager *manager, uint64_t *updater_pid,
                                           relayup_error *error);

void relayup_manager_shutdown(relayup_manager *manager);

// 返回最近一次 stage 写出的 journal 路径（UTF-8）；未 stage 时返回空字符串。
// 指针在 manager 销毁或下一次 stage 前有效。
const char *relayup_manager_journal_path(const relayup_manager *manager);

const char *relayup_version(void);

// 返回编译进二进制的 ABI 版本；宿主应与头文件中的 RELAYUP_ABI_VERSION 比较。
int32_t relayup_abi_version(void);

// 返回 NUL 结尾的构建标识（版本、ABI、编译器、平台、架构），
// 供宿主校验 SDK 静态库与头文件/目标平台是否匹配。
const char *relayup_build_info(void);

// 更新后的宿主在真正可用后报告 ready；收到匹配 ack 才返回 RELAYUP_ERROR_NONE。
int32_t relayup_report_update_ready(int64_t build, relayup_error *error);
int32_t relayup_report_update_failure(int64_t build, const char *reason, relayup_error *error);

void relayup_check_result_free(relayup_check_result *result);
void relayup_error_free(relayup_error *error);

#ifdef __cplusplus
} // extern "C"
#endif

#endif // RELAYUP_FFI_H
