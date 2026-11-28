#include <cstdlib>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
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
#else
    arc4random_buf(out, static_cast<size_t>(length));
#endif
}
