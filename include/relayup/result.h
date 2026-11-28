#pragma once

#include <string>
#include <utility>

#if __has_include(<expected>)
#include <expected>
#endif

// C++23 且标准库提供 std::expected 时直接复用它；
// C++20 回退到本文件内的轻量 variant 实现，接口保持一致。
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#define RELAYUP_HAS_STD_EXPECTED 1
#else
#include <variant>
#endif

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

#ifdef RELAYUP_HAS_STD_EXPECTED

// 统一 API：ok()/value()/take()/error()，底层是 std::expected。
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

#else

template <class T>
class Result {
public:
    Result(T value) : value_(std::in_place_index<0>, std::move(value)) {}
    Result(Error error) : value_(std::in_place_index<1>, std::move(error)) {}

    bool ok() const { return value_.index() == 0; }
    explicit operator bool() const { return ok(); }

    T &value() { return std::get<0>(value_); }
    const T &value() const { return std::get<0>(value_); }
    T take() { return std::move(std::get<0>(value_)); }
    const Error &error() const { return std::get<1>(value_); }

    T &operator*() { return value(); }
    const T &operator*() const { return value(); }

private:
    std::variant<T, Error> value_;
};

template <>
class Result<void> {
public:
    Result() = default;
    Result(Error error) : error_(std::move(error)) {}

    bool ok() const { return error_.code == ErrorCode::None; }
    explicit operator bool() const { return ok(); }
    const Error &error() const { return error_; }

private:
    Error error_{};
};

#endif

} // namespace relayup
