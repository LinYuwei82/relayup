// fuzz harness 公共小工具：进程内唯一临时目录前缀。
#pragma once

#if defined(_WIN32)
#include <process.h>
namespace relayup_fuzz {
inline int fuzz_pid() { return ::_getpid(); }
}
#else
#include <unistd.h>
namespace relayup_fuzz {
inline int fuzz_pid() { return ::getpid(); }
}
#endif
