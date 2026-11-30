#include "relayup/platform_signature.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <cctype>
#include <string>
#include <vector>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

#include <string>
#include <vector>
#endif

namespace relayup {

std::string format_windows_trust_code(std::uint32_t status)
{
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string text = "0x";
    for (int shift = 28; shift >= 0; shift -= 4)
        text.push_back(digits[(status >> shift) & 0x0F]);
    return text;
}

std::string classify_windows_trust_status(std::uint32_t status)
{
    switch (status) {
    case 0u: return "verified";
    case 0x800B0100u: return "unsigned";      // TRUST_E_NOSIGNATURE
    case 0x800B0109u: return "untrusted";     // CERT_E_UNTRUSTEDROOT
    case 0x800B0101u: return "expired";       // CERT_E_EXPIRED
    case 0x800B010Cu: return "revoked";       // CERT_E_REVOKED
    default: return "invalid";
    }
}

namespace {

std::string display_path(const std::filesystem::path &path)
{
#ifdef _WIN32
    const std::u8string text = path.u8string();
    return std::string(reinterpret_cast<const char *>(text.data()), text.size());
#else
    return path.string();
#endif
}

std::string lowercase(std::string text)
{
    for (char &ch : text)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return text;
}

} // namespace

#ifdef _WIN32

namespace {

// 读取 Embedded Authenticode 的签名证书 SHA-1 指纹（大写十六进制）。
Result<std::string> signer_thumbprint(const std::filesystem::path &path)
{
    HCERTSTORE store = nullptr;
    HCRYPTMSG message = nullptr;
    DWORD encoding = 0;
    DWORD content_type = 0;
    DWORD format_type = 0;

    if (!::CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                            CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &content_type,
                            &format_type, &store, &message, nullptr)) {
        return make_error(ErrorCode::SignatureInvalid,
                          "无法读取 Authenticode 签名：" + display_path(path),
                          "platform-signature");
    }

    PCCERT_CONTEXT certificate = nullptr;
    auto cleanup = [&] {
        if (certificate)
            ::CertFreeCertificateContext(certificate);
        if (message)
            ::CryptMsgClose(message);
        if (store)
            ::CertCloseStore(store, 0);
    };

    DWORD signer_size = 0;
    if (!::CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signer_size) ||
        signer_size == 0) {
        cleanup();
        return make_error(ErrorCode::SignatureInvalid, "签名缺少 signer 信息",
                          "platform-signature");
    }
    std::vector<BYTE> buffer(signer_size);
    if (!::CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, buffer.data(),
                            &signer_size)) {
        cleanup();
        return make_error(ErrorCode::SignatureInvalid, "读取 signer 信息失败",
                          "platform-signature");
    }

    auto *signer = reinterpret_cast<CMSG_SIGNER_INFO *>(buffer.data());
    CERT_INFO info{};
    info.Issuer = signer->Issuer;
    info.SerialNumber = signer->SerialNumber;
    certificate = ::CertFindCertificateInStore(
        store, encoding | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &info, nullptr);
    if (!certificate) {
        cleanup();
        return make_error(ErrorCode::SignatureInvalid, "找不到签名证书",
                          "platform-signature");
    }

    BYTE digest[64]{};
    DWORD digest_size = sizeof(digest);
    if (!::CertGetCertificateContextProperty(certificate, CERT_HASH_PROP_ID, digest,
                                             &digest_size)) {
        cleanup();
        return make_error(ErrorCode::SignatureInvalid, "读取证书指纹失败",
                          "platform-signature");
    }

    static constexpr char digits[] = "0123456789ABCDEF";
    std::string thumbprint;
    thumbprint.reserve(digest_size * 2);
    for (DWORD i = 0; i < digest_size; ++i) {
        thumbprint.push_back(digits[digest[i] >> 4]);
        thumbprint.push_back(digits[digest[i] & 0x0F]);
    }
    cleanup();
    return thumbprint;
}

} // namespace

Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options,
                                       PlatformSignatureReport *report)
{
    if (report)
        *report = {};
    if (!options.enabled)
        return {};
    if (!std::filesystem::is_regular_file(target))
        return make_error(ErrorCode::NotFound,
                          "平台签名校验目标不存在：" + display_path(target),
                          "platform-signature");

    const std::wstring path = target.wstring();

    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = ::WinVerifyTrust(nullptr, &policy, &data);

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)::WinVerifyTrust(nullptr, &policy, &data);

    if (status != ERROR_SUCCESS) {
        const auto code = static_cast<std::uint32_t>(status);
        const std::string status_name = classify_windows_trust_status(code);
        const std::string code_text = format_windows_trust_code(code);
        const std::string message =
            "WinVerifyTrust 返回 " + status_name + "（" + code_text + "）";
        if (report) {
            report->status = status_name;
            report->reason_code = code_text;
            report->message = message;
        }
        if (options.allow_untrusted)
            return {};
        return make_error(ErrorCode::SignatureInvalid, "平台签名校验失败：" + message,
                          "platform-signature");
    }
    if (report)
        report->status = "verified";

    if (!options.require_identity_match)
        return {};
    auto identity_failure = [&](ErrorCode code, const std::string &message) -> Result<void> {
        if (report) {
            report->status = "invalid";
            report->message = message;
        }
        return make_error(code, message, "platform-signature");
    };
    if (options.reference.empty())
        return identity_failure(ErrorCode::Unsupported, "缺少签名身份参照文件");
    if (!std::filesystem::is_regular_file(options.reference))
        return identity_failure(ErrorCode::NotFound,
                                "签名身份参照文件不存在：" + display_path(options.reference));

    auto target_thumbprint = signer_thumbprint(target);
    if (!target_thumbprint)
        return identity_failure(target_thumbprint.error().code,
                                target_thumbprint.error().message);
    auto reference_thumbprint = signer_thumbprint(options.reference);
    if (!reference_thumbprint)
        return identity_failure(ErrorCode::SignatureInvalid,
                                "无法读取旧版本签名证书：" + reference_thumbprint.error().message);
    if (target_thumbprint.value() != reference_thumbprint.value())
        return identity_failure(ErrorCode::SignatureInvalid,
                                "新版本签名证书与当前安装不一致");
    return {};
}

Result<std::string> read_signer_thumbprint(const std::filesystem::path &target)
{
    if (!std::filesystem::is_regular_file(target))
        return make_error(ErrorCode::NotFound,
                          "签名指纹目标不存在：" + display_path(target),
                          "platform-signature");
    return signer_thumbprint(target);
}

#elif defined(__APPLE__)

namespace {

struct CodeIdentity {
    std::string identifier;
    std::string team;
    bool adhoc = false;
};

Result<std::string> run_tool_capture(const std::string &exe,
                                     const std::vector<std::string> &args,
                                     std::string_view stage)
{
    if (!std::filesystem::is_regular_file(exe))
        return make_error(ErrorCode::NotFound, "找不到系统工具：" + exe, std::string(stage));

    int pipe_fds[2];
    if (::pipe(pipe_fds) != 0)
        return make_error(ErrorCode::Internal, "pipe 失败", std::string(stage), false, errno);

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipe_fds[0]);
        ::close(pipe_fds[1]);
        return make_error(ErrorCode::Internal, "fork 失败", std::string(stage), false, errno);
    }

    if (pid == 0) {
        ::close(pipe_fds[0]);
        (void)::dup2(pipe_fds[1], STDOUT_FILENO);
        (void)::dup2(pipe_fds[1], STDERR_FILENO);
        ::close(pipe_fds[1]);
        std::vector<char *> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char *>(exe.c_str()));
        for (const auto &arg : args)
            argv.push_back(const_cast<char *>(arg.c_str()));
        argv.push_back(nullptr);
        ::execv(exe.c_str(), argv.data());
        ::_exit(127);
    }

    ::close(pipe_fds[1]);
    std::string output;
    char buffer[4096];
    ssize_t read_bytes = 0;
    while ((read_bytes = ::read(pipe_fds[0], buffer, sizeof(buffer))) > 0)
        output.append(buffer, static_cast<std::size_t>(read_bytes));
    ::close(pipe_fds[0]);

    int status = 0;
    pid_t reaped = -1;
    do {
        reaped = ::waitpid(pid, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    if (reaped != pid)
        return make_error(ErrorCode::Internal, "等待签名工具失败", std::string(stage),
                          false, errno);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return make_error(ErrorCode::SignatureInvalid,
                          "无法读取签名信息：" + output.substr(0, 200), std::string(stage));
    return output;
}

Result<CodeIdentity> read_identity(const std::filesystem::path &target)
{
    auto output = run_tool_capture("/usr/bin/codesign",
                                   {"-d", "--verbose=4", target.string()},
                                   "platform-signature");
    if (!output)
        return output.error();

    CodeIdentity identity;
    std::istringstream stream(output.value());
    std::string line;
    while (std::getline(stream, line)) {
        if (line.rfind("Identifier=", 0) == 0) {
            identity.identifier = line.substr(11);
        } else if (line.rfind("TeamIdentifier=", 0) == 0) {
            const std::string value = line.substr(15);
            if (value != "not set")
                identity.team = value;
        } else if (line.rfind("Signature=adhoc", 0) == 0) {
            identity.adhoc = true;
        } else if (line.rfind("CodeDirectory ", 0) == 0 &&
                   line.find("adhoc") != std::string::npos) {
            identity.adhoc = true;
        }
    }
    if (identity.identifier.empty())
        return make_error(ErrorCode::SignatureInvalid,
                          "无法解析签名 Identifier：" + target.string(),
                          "platform-signature");
    return identity;
}

Result<void> run_tool(const std::string &exe, const std::vector<std::string> &args,
                      std::string_view stage)
{
    if (!std::filesystem::is_regular_file(exe))
        return make_error(ErrorCode::NotFound, "找不到系统工具：" + exe, std::string(stage));

    const pid_t pid = ::fork();
    if (pid < 0)
        return make_error(ErrorCode::Internal, "fork 失败", std::string(stage), false, errno);

    if (pid == 0) {
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)::dup2(devnull, STDIN_FILENO);
            (void)::dup2(devnull, STDOUT_FILENO);
            (void)::dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                ::close(devnull);
        }
        std::vector<char *> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char *>(exe.c_str()));
        for (const auto &arg : args)
            argv.push_back(const_cast<char *>(arg.c_str()));
        argv.push_back(nullptr);
        ::execv(exe.c_str(), argv.data());
        ::_exit(127);
    }

    int status = 0;
    pid_t reaped = -1;
    do {
        reaped = ::waitpid(pid, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    if (reaped != pid)
        return make_error(ErrorCode::Internal, "等待签名校验进程失败", std::string(stage),
                          false, errno);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return {};

    return make_error(ErrorCode::SignatureInvalid,
                      "平台签名校验失败：" + std::string(stage), std::string(stage));
}

Result<std::string> read_cd_hash(const std::filesystem::path &target)
{
    auto output = run_tool_capture("/usr/bin/codesign",
                                   {"-dvvv", target.string()},
                                   "platform-notarization");
    if (!output)
        return output.error();
    std::istringstream stream(output.value());
    std::string line;
    while (std::getline(stream, line)) {
        if (line.rfind("CDHash=", 0) != 0)
            continue;
        std::string hash = lowercase(line.substr(7));
        const bool hex = !hash.empty() &&
                         hash.find_first_not_of("0123456789abcdef") == std::string::npos;
        if (hex)
            return hash;
    }
    return make_error(ErrorCode::SignatureInvalid,
                      "无法读取载荷 CDHash：" + target.string(),
                      "platform-notarization");
}

Result<void> verify_notarized_cdhash(const std::filesystem::path &target,
                                     const std::filesystem::path &record,
                                     PlatformSignatureReport *report)
{
    auto cdhash = read_cd_hash(target);
    if (!cdhash) {
        if (report) {
            report->status = "invalid";
            report->message = cdhash.error().message;
        }
        return cdhash.error();
    }
    if (record.empty()) {
        const std::string message = "未配置公证 CDHash 记录";
        if (report) {
            report->status = "invalid";
            report->message = message;
        }
        return make_error(ErrorCode::Unsupported, message, "platform-notarization");
    }
    std::ifstream input(record);
    if (!input) {
        const std::string message = "无法读取公证 CDHash 记录：" + record.string();
        if (report) {
            report->status = "invalid";
            report->message = message;
        }
        return make_error(ErrorCode::NotFound, message, "platform-notarization");
    }
    std::string line;
    while (std::getline(input, line)) {
        const auto begin = line.find_first_not_of(" \t\r\n");
        if (begin == std::string::npos)
            continue;
        const auto end = line.find_last_not_of(" \t\r\n");
        if (lowercase(line.substr(begin, end - begin + 1)) == cdhash.value())
            return {};
    }
    const std::string message = "载荷 CDHash 不在公证记录中：" + cdhash.value();
    if (report) {
        report->status = "invalid";
        report->message = message;
    }
    return make_error(ErrorCode::SignatureInvalid, message, "platform-notarization");
}

} // namespace

Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options,
                                       PlatformSignatureReport *report)
{
    if (report)
        *report = {};
    if (!options.enabled)
        return {};
    if (!std::filesystem::is_regular_file(target))
        return make_error(ErrorCode::NotFound,
                          "平台签名校验目标不存在：" + target.string(),
                          "platform-signature");

    auto codesign = run_tool("/usr/bin/codesign",
                             {"--verify", "--deep", "--strict", target.string()},
                             "platform-signature");
    if (!codesign) {
        if (report) {
            report->status = "unsigned";
            report->message = codesign.error().message;
        }
        if (options.allow_untrusted)
            return {};
        return codesign;
    }
    if (report)
        report->status = "verified";

    if (options.require_notarization) {
        auto notarized = verify_notarized_cdhash(target, options.notarized_cdhashes, report);
        if (!notarized) {
            if (options.allow_untrusted)
                return {};
            return notarized;
        }
    }

    auto identity_failure = [&](ErrorCode code, const std::string &message) -> Result<void> {
        if (report) {
            report->status = "invalid";
            report->message = message;
        }
        return make_error(code, message, "platform-signature");
    };
    if (!options.require_identity_match)
        return {};
    if (options.reference.empty())
        return identity_failure(ErrorCode::Unsupported, "缺少签名身份参照文件");
    if (!std::filesystem::is_regular_file(options.reference))
        return identity_failure(ErrorCode::NotFound,
                                "签名身份参照文件不存在：" + options.reference.string());

    auto target_identity = read_identity(target);
    if (!target_identity)
        return identity_failure(target_identity.error().code,
                                target_identity.error().message);
    auto reference_identity = read_identity(options.reference);
    if (!reference_identity)
        return identity_failure(ErrorCode::SignatureInvalid,
                                "无法读取旧版本签名身份：" + reference_identity.error().message);

    if (target_identity.value().adhoc != reference_identity.value().adhoc)
        return identity_failure(ErrorCode::SignatureInvalid,
                                "新版本签名类型与当前安装不一致（ad-hoc/正式签名）");
    if (target_identity.value().identifier != reference_identity.value().identifier)
        return identity_failure(ErrorCode::SignatureInvalid,
                                "新版本签名 Identifier 与当前安装不一致");
    // 正式签名还要求 TeamIdentifier 一致；ad-hoc 没有 Team，只比较 Identifier。
    if (!reference_identity.value().adhoc) {
        if (reference_identity.value().team.empty() ||
            target_identity.value().team.empty() ||
            target_identity.value().team != reference_identity.value().team)
            return identity_failure(ErrorCode::SignatureInvalid,
                                    "新版本签名 TeamIdentifier 与当前安装不一致");
    }
    return {};
}

Result<std::string> read_signer_thumbprint(const std::filesystem::path &)
{
    return make_error(ErrorCode::Unsupported,
                      "当前平台不支持读取 Authenticode 签名指纹",
                      "platform-signature");
}

#else // Linux

// Linux 没有统一的系统级可执行文件签名校验机制。
// 安全性由清单 Ed25519 签名与产物 SHA-256 保证；开启平台签名时按失败处理。
Result<void> verify_platform_signature(const std::filesystem::path &target,
                                       const PlatformSignatureOptions &options,
                                       PlatformSignatureReport *report)
{
    if (report)
        *report = {};
    if (!options.enabled)
        return {};
    if (!std::filesystem::is_regular_file(target))
        return make_error(ErrorCode::NotFound,
                          "平台签名校验目标不存在：" + target.string(),
                          "platform-signature");
    const std::string message = "Linux 不支持平台签名校验；请使用清单 Ed25519 签名";
    if (report) {
        report->status = "unsupported";
        report->message = message;
    }
    if (options.allow_untrusted)
        return {};
    return make_error(ErrorCode::SignatureInvalid, message, "platform-signature");
}

Result<std::string> read_signer_thumbprint(const std::filesystem::path &)
{
    return make_error(ErrorCode::Unsupported,
                      "当前平台不支持读取 Authenticode 签名指纹",
                      "platform-signature");
}

#endif

} // namespace relayup
