#pragma once

#include <expected>
#include <string>
#include <utility>

namespace relayup {

enum class ErrorCode {
    None = 0,
    Network,
    HttpStatus,
    HashMismatch,
    SignatureInvalid,
    DiskFull,
    PermissionDenied,
    FileLocked,
    Timeout,
    Cancelled,
    DowngradeRejected,
    InvalidManifest,
    InvalidJournal,
    InvalidState,
    NotFound,
    AlreadyRunning,
    Unsupported,
    Internal,
    InvalidPatch,
    // TLS 证书校验失败：确定性错误，永不重试（与瞬时 Network 故障区分）。
    Security,
    // SPKI pin 校验失败：确定性安全错误，永不重试、不换源，必须向上报告。
    PinMismatch,
    // 代理要求认证（407 / 登录失败）：确定性错误，不重试，避免退避循环。
    ProxyAuthRequired,
};

inline const char *to_string(ErrorCode code)
{
    switch (code) {
    case ErrorCode::None: return "None";
    case ErrorCode::Network: return "Network";
    case ErrorCode::HttpStatus: return "HttpStatus";
    case ErrorCode::HashMismatch: return "HashMismatch";
    case ErrorCode::SignatureInvalid: return "SignatureInvalid";
    case ErrorCode::DiskFull: return "DiskFull";
    case ErrorCode::PermissionDenied: return "PermissionDenied";
    case ErrorCode::FileLocked: return "FileLocked";
    case ErrorCode::Timeout: return "Timeout";
    case ErrorCode::Cancelled: return "Cancelled";
    case ErrorCode::DowngradeRejected: return "DowngradeRejected";
    case ErrorCode::InvalidManifest: return "InvalidManifest";
    case ErrorCode::InvalidJournal: return "InvalidJournal";
    case ErrorCode::InvalidState: return "InvalidState";
    case ErrorCode::NotFound: return "NotFound";
    case ErrorCode::AlreadyRunning: return "AlreadyRunning";
    case ErrorCode::Unsupported: return "Unsupported";
    case ErrorCode::Internal: return "Internal";
    case ErrorCode::InvalidPatch: return "InvalidPatch";
    case ErrorCode::Security: return "Security";
    case ErrorCode::PinMismatch: return "PinMismatch";
    case ErrorCode::ProxyAuthRequired: return "ProxyAuthRequired";
    }
    return "Unknown";
}

struct Error {
    ErrorCode code = ErrorCode::None;
    std::string message;
    std::string stage;
    bool retryable = false;
    int sys_error = 0;
};

inline Error make_error(ErrorCode code, std::string message, std::string stage = {},
                        bool retryable = false, int sys_error = 0)
{
    Error error;
    error.code = code;
    error.message = std::move(message);
    error.stage = std::move(stage);
    error.retryable = retryable;
    error.sys_error = sys_error;
    return error;
}

// 框架统一使用 C++23 std::expected；所有预期失败走返回值，不跨 API 抛异常。
template <class T>
class Result {
public:
    Result(T value) : value_(std::move(value)) {}
    Result(Error error) : value_(std::unexpect, std::move(error)) {}

    bool ok() const { return value_.has_value(); }
    explicit operator bool() const { return ok(); }

    T &value() { return value_.value(); }
    const T &value() const { return value_.value(); }
    T take() { return std::move(value_.value()); }
    const Error &error() const { return value_.error(); }

    T &operator*() { return value(); }
    const T &operator*() const { return value(); }

private:
    std::expected<T, Error> value_;
};

template <>
class Result<void> {
public:
    Result() = default;
    Result(Error error) : value_(std::unexpect, std::move(error)) {}

    bool ok() const { return value_.has_value(); }
    explicit operator bool() const { return ok(); }
    const Error &error() const { return value_.error(); }

private:
    std::expected<void, Error> value_;
};

} // namespace relayup
