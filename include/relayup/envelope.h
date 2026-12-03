#pragma once

#include "relayup/result.h"

#include <string>
#include <string_view>

namespace relayup {

// v3 统一信封：应用清单与更新器清单都以同一 JSON 信封流转。
// 线格式：{"relayup":1,"payload_b64":"...","signature_b64":"...","key_id":"..."}
// - 签名域严格是 payload_b64 解码后的原始字节（Ed25519，base64 文本承载）；
// - payload/signature 都要求规范 base64（解码再编码后与输入一致），杜绝线面拼写歧义；
// - key_id 可选：声明后验签只接受同 id 的可信公钥。
inline constexpr int kEnvelopeVersion = 1;

struct Envelope {
    std::string payload;       // 解码后的清单原始字节
    std::string signature_b64; // 规范 base64 签名字符串（直接交给 SignatureVerifier）
    std::string key_id;
};

// 解析并校验信封文本；不对签名本身做验证，验签由调用方持 keyring 完成。
Result<Envelope> parse_envelope(std::string_view text);

// 组装信封文本；signature_b64 会被规范化为无空白的标准 base64。
Result<std::string> serialize_envelope(std::string_view payload,
                                       std::string_view signature_b64,
                                       std::string_view key_id = {});

} // namespace relayup
