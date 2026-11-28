#pragma once

#include "relayup/result.h"

#include <string>
#include <string_view>
#include <vector>

namespace relayup {

// 标准 base64（带填充）。编码用于公钥/签名输出，解码用于验签。
Result<std::string> base64_encode(std::string_view bytes);
Result<std::vector<unsigned char>> base64_decode(std::string_view text);

} // namespace relayup
