#include "relayup/helper_protocol.h"

#ifdef _WIN32
#include "relayup/isolation.h"
#endif

#include <cstdint>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <aclapi.h>
#include <sddl.h>
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace relayup {
namespace {

constexpr std::size_t kMaxConfigSize = 1024 * 1024;

#ifdef _WIN32

struct HandleGuard {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~HandleGuard()
    {
        if (value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
};

Result<std::vector<unsigned char>> current_token_user()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return make_error(ErrorCode::PermissionDenied, "打开助手配置调用方令牌失败", "helper",
                          false, static_cast<int>(GetLastError()));
    DWORD size = 0;
    (void)GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> storage(size);
    const BOOL ok = size != 0 &&
                    GetTokenInformation(token, TokenUser, storage.data(), size, &size);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (!ok)
        return make_error(ErrorCode::PermissionDenied, "读取助手配置调用方 SID 失败", "helper",
                          false, static_cast<int>(error));
    return storage;
}

bool is_well_known_sid(const SID *sid, WELL_KNOWN_SID_TYPE type)
{
    unsigned char storage[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(storage);
    return CreateWellKnownSid(type, nullptr, storage, &size) &&
           EqualSid(const_cast<SID *>(sid), storage);
}

bool is_trusted_installer_sid(const SID *sid)
{
    // TrustedInstaller 不在 WELL_KNOWN_SID_TYPE 枚举中，需按字符串构造。
    PSID trusted = nullptr;
    if (!ConvertStringSidToSidW(
            L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &trusted))
        return false;
    const bool match = EqualSid(const_cast<SID *>(sid), trusted) != FALSE;
    LocalFree(trusted);
    return match;
}

bool is_admin_or_system(const SID *sid)
{
    return is_well_known_sid(sid, WinBuiltinAdministratorsSid) ||
           is_well_known_sid(sid, WinLocalSystemSid) || is_trusted_installer_sid(sid);
}

Result<void> validate_config_security(HANDLE file, bool directory,
                                      const SID *trusted_sid = nullptr)
{
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attributes, sizeof(attributes)))
        return make_error(ErrorCode::PermissionDenied, "读取助手配置属性失败", "helper", false,
                          static_cast<int>(GetLastError()));
    const bool is_directory = (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || is_directory != directory)
        return make_error(ErrorCode::PermissionDenied, "助手安全路径类型或链接属性非法", "helper");

    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD status = GetSecurityInfo(file, SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                         &owner, nullptr, &dacl, nullptr, &descriptor);
    if (status != ERROR_SUCCESS)
        return make_error(ErrorCode::PermissionDenied, "读取助手配置安全描述符失败", "helper",
                          false, static_cast<int>(status));

    auto current = current_token_user();
    if (!current) {
        LocalFree(descriptor);
        return current.error();
    }
    const auto *token_user = reinterpret_cast<const TOKEN_USER *>(current.value().data());
    const SID *current_sid = static_cast<const SID *>(token_user->User.Sid);
    const bool elevated = is_process_elevated();
    const bool trusted_owner =
        is_admin_or_system(static_cast<const SID *>(owner)) ||
        (!elevated && EqualSid(owner, const_cast<SID *>(current_sid))) ||
        (trusted_sid != nullptr && EqualSid(owner, const_cast<SID *>(trusted_sid)));
    if (!trusted_owner) {
        LocalFree(descriptor);
        return make_error(ErrorCode::PermissionDenied,
                          "助手配置必须由 Administrators/SYSTEM 所有", "helper");
    }

    if (dacl != nullptr) {
        ACL_SIZE_INFORMATION acl_info{};
        if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
            const DWORD error = GetLastError();
            LocalFree(descriptor);
            return make_error(ErrorCode::PermissionDenied, "读取助手配置 DACL 失败", "helper",
                              false, static_cast<int>(error));
        }
        constexpr ACCESS_MASK write_mask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                           FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER | DELETE |
                                           GENERIC_WRITE | GENERIC_ALL;
        for (DWORD index = 0; index < acl_info.AceCount; ++index) {
            void *entry = nullptr;
            if (!GetAce(dacl, index, &entry)) {
                const DWORD error = GetLastError();
                LocalFree(descriptor);
                return make_error(ErrorCode::PermissionDenied, "遍历助手配置 DACL 失败", "helper",
                                  false, static_cast<int>(error));
            }
            const auto *header = static_cast<const ACE_HEADER *>(entry);
            if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(entry);
                const auto *sid = reinterpret_cast<const SID *>(&ace->SidStart);
                const bool trusted = is_admin_or_system(sid) ||
                                     (!elevated && (EqualSid(owner, const_cast<SID *>(sid)) ||
                                                    EqualSid(const_cast<SID *>(current_sid),
                                                             const_cast<SID *>(sid)))) ||
                                     (trusted_sid != nullptr &&
                                      EqualSid(const_cast<SID *>(sid),
                                               const_cast<SID *>(trusted_sid)));
                if ((ace->Mask & write_mask) != 0 && !trusted) {
                    LocalFree(descriptor);
                    return make_error(ErrorCode::PermissionDenied,
                                      "助手配置允许非特权 SID 写入", "helper");
                }
            } else if (header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                       header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
                       header->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE) {
                const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(entry);
                if ((ace->Mask & write_mask) != 0) {
                    LocalFree(descriptor);
                    return make_error(ErrorCode::PermissionDenied,
                                      "助手配置含无法验证的写 ACE", "helper");
                }
            }
        }
    }
    LocalFree(descriptor);
    return {};
}

Result<std::string> read_config_text(const std::filesystem::path &path)
{
    HandleGuard file{CreateFileW(path.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                 OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (file.value == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::NotFound, "无法打开助手配置", "helper", false,
                          static_cast<int>(GetLastError()));
    auto trusted = validate_config_security(file.value, false);
    if (!trusted)
        return trusted.error();

    std::string output;
    char buffer[8192];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(file.value, buffer, sizeof(buffer), &got, nullptr))
            return make_error(ErrorCode::Internal, "读取助手配置失败", "helper", false,
                              static_cast<int>(GetLastError()));
        if (got == 0)
            break;
        if (output.size() + got > kMaxConfigSize)
            return make_error(ErrorCode::InvalidState, "助手配置过大", "helper");
        output.append(buffer, got);
    }
    return output;
}

#else

Result<std::string> read_config_text(const std::filesystem::path &path)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return make_error(ErrorCode::NotFound, "无法安全打开助手配置", "helper", false, errno);
    struct stat status {};
    if (::fstat(fd, &status) != 0) {
        const int error = errno;
        ::close(fd);
        return make_error(ErrorCode::PermissionDenied, "读取助手配置属性失败", "helper", false,
                          error);
    }
    if (!S_ISREG(status.st_mode) || status.st_uid != ::geteuid() ||
        (status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        ::close(fd);
        return make_error(ErrorCode::PermissionDenied,
                          "助手配置必须由当前特权用户所有且禁止组/其他用户写入", "helper");
    }

    std::string output;
    char buffer[8192];
    for (;;) {
        const ssize_t got = ::read(fd, buffer, sizeof(buffer));
        if (got < 0) {
            if (errno == EINTR)
                continue;
            const int error = errno;
            ::close(fd);
            return make_error(ErrorCode::Internal, "读取助手配置失败", "helper", false, error);
        }
        if (got == 0)
            break;
        if (output.size() + static_cast<std::size_t>(got) > kMaxConfigSize) {
            ::close(fd);
            return make_error(ErrorCode::InvalidState, "助手配置过大", "helper");
        }
        output.append(buffer, static_cast<std::size_t>(got));
    }
    ::close(fd);
    return output;
}

#endif

} // namespace

Result<HelperConfig> read_helper_config(const std::filesystem::path &path)
{
    auto text = read_config_text(path);
    if (!text)
        return text.error();
    return parse_helper_config(text.value());
}

Result<void> validate_helper_directory(const std::filesystem::path &path,
                                       std::string_view trusted_sid)
{
#ifdef _WIN32
    HandleGuard directory{CreateFileW(path.wstring().c_str(), GENERIC_READ,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                                      nullptr)};
    if (directory.value == INVALID_HANDLE_VALUE)
        return make_error(ErrorCode::PermissionDenied, "无法打开助手安全目录", "helper", false,
                          static_cast<int>(GetLastError()));
    PSID trusted = nullptr;
    if (!trusted_sid.empty()) {
        const std::wstring wide(trusted_sid.begin(), trusted_sid.end());
        if (!ConvertStringSidToSidW(wide.c_str(), &trusted))
            return make_error(ErrorCode::InvalidState, "助手可信 SID 非法", "helper");
    }
    auto result = validate_config_security(directory.value, true,
                                           static_cast<const SID *>(trusted));
    if (trusted != nullptr)
        LocalFree(trusted);
    return result;
#else
    (void)trusted_sid;
    struct stat status {};
    if (::lstat(path.c_str(), &status) != 0)
        return make_error(ErrorCode::PermissionDenied, "读取助手安全目录失败", "helper", false,
                          errno);
    if (!S_ISDIR(status.st_mode) || status.st_uid != ::geteuid() ||
        (status.st_mode & S_IWOTH) != 0)
        return make_error(ErrorCode::PermissionDenied,
                          "助手目录必须由当前特权用户所有且禁止其他用户写入", "helper");
    if ((status.st_mode & S_IWGRP) != 0) {
        bool trusted_group = status.st_gid == 0;
#ifdef __APPLE__
        trusted_group = trusted_group || status.st_gid == 80;
#endif
        if (!trusted_group)
            return make_error(ErrorCode::PermissionDenied, "助手目录允许非可信组写入", "helper");
    }
    return {};
#endif
}

} // namespace relayup
