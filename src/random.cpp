#include "relayup/random.h"

#include <cstdlib>
#include <string>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#elif defined(__linux__)
#include <cerrno>
#include <sys/random.h>
#else
#include <stdlib.h>
#endif

// TweetNaCl 在生成密钥时调用 randombytes。使用系统 CSPRNG，不在库里自造随机源。
extern "C" void randombytes(unsigned char *out, unsigned long long length)
{
#ifdef _WIN32
    if (length == 0)
        return;
    if (BCryptGenRandom(nullptr, out, static_cast<ULONG>(length),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        std::abort();
    }
#elif defined(__linux__)
    std::size_t filled = 0;
    while (filled < static_cast<std::size_t>(length)) {
        const ssize_t written =
            ::getrandom(out + filled, static_cast<std::size_t>(length) - filled, 0);
        if (written < 0) {
            if (errno == EINTR)
                continue;
            std::abort();
        }
        filled += static_cast<std::size_t>(written);
    }
#else
    arc4random_buf(out, static_cast<size_t>(length));
#endif
}

namespace relayup {

std::string random_hex(std::size_t bytes)
{
    std::string raw(bytes, '\0');
    if (bytes > 0)
        randombytes(reinterpret_cast<unsigned char *>(raw.data()),
                    static_cast<unsigned long long>(bytes));

    static constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(bytes * 2);
    for (const unsigned char byte : raw) {
        output.push_back(digits[byte >> 4]);
        output.push_back(digits[byte & 0x0F]);
    }
    return output;
}

} // namespace relayup
