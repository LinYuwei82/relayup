#pragma once

#include <cstddef>
#include <string>

namespace relayup {

// 使用系统 CSPRNG 生成小写十六进制随机串；失败直接终止进程（沿用 TweetNaCl 约定）。
std::string random_hex(std::size_t bytes);

} // namespace relayup
