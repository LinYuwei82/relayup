#include "relayup/base64.h"

namespace relayup {
namespace {

constexpr char kAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

} // namespace

Result<std::string> base64_encode(std::string_view bytes)
{
    std::string output;
    output.reserve((bytes.size() + 2) / 3 * 4);
    std::size_t index = 0;
    while (index + 2 < bytes.size()) {
        const unsigned int value =
            (static_cast<unsigned char>(bytes[index]) << 16) |
            (static_cast<unsigned char>(bytes[index + 1]) << 8) |
            static_cast<unsigned char>(bytes[index + 2]);
        output.push_back(kAlphabet[(value >> 18) & 0x3f]);
        output.push_back(kAlphabet[(value >> 12) & 0x3f]);
        output.push_back(kAlphabet[(value >> 6) & 0x3f]);
        output.push_back(kAlphabet[value & 0x3f]);
        index += 3;
    }
    if (index + 1 == bytes.size()) {
        const unsigned int value = static_cast<unsigned char>(bytes[index]) << 16;
        output.push_back(kAlphabet[(value >> 18) & 0x3f]);
        output.push_back(kAlphabet[(value >> 12) & 0x3f]);
        output.push_back('=');
        output.push_back('=');
    } else if (index + 2 == bytes.size()) {
        const unsigned int value = (static_cast<unsigned char>(bytes[index]) << 16) |
                                   (static_cast<unsigned char>(bytes[index + 1]) << 8);
        output.push_back(kAlphabet[(value >> 18) & 0x3f]);
        output.push_back(kAlphabet[(value >> 12) & 0x3f]);
        output.push_back(kAlphabet[(value >> 6) & 0x3f]);
        output.push_back('=');
    }
    return output;
}

Result<std::vector<unsigned char>> base64_decode(std::string_view text)
{
    std::string cleaned;
    cleaned.reserve(text.size());
    for (const char c : text) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
            continue;
        cleaned.push_back(c);
    }
    if (cleaned.empty() || cleaned.size() % 4 != 0)
        return make_error(ErrorCode::SignatureInvalid, "不是合法 base64", "base64");

    std::vector<unsigned char> output;
    output.reserve(cleaned.size() / 4 * 3);
    for (std::size_t i = 0; i < cleaned.size(); i += 4) {
        const char c0 = cleaned[i];
        const char c1 = cleaned[i + 1];
        const char c2 = cleaned[i + 2];
        const char c3 = cleaned[i + 3];
        if (c0 == '=' || c1 == '=')
            return make_error(ErrorCode::SignatureInvalid, "base64 填充非法", "base64");

        const int v0 = base64_value(c0);
        const int v1 = base64_value(c1);
        const int v2 = c2 == '=' ? 0 : base64_value(c2);
        const int v3 = c3 == '=' ? 0 : base64_value(c3);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0)
            return make_error(ErrorCode::SignatureInvalid, "base64 含非法字符", "base64");

        output.push_back(static_cast<unsigned char>((v0 << 2) | (v1 >> 4)));
        if (c2 != '=')
            output.push_back(static_cast<unsigned char>(((v1 & 0x0f) << 4) | (v2 >> 2)));
        if (c3 != '=')
            output.push_back(static_cast<unsigned char>(((v2 & 0x03) << 6) | v3));
        if ((c2 == '=' || c3 == '=') && i + 4 != cleaned.size())
            return make_error(ErrorCode::SignatureInvalid, "base64 填充位置非法", "base64");
    }
    return output;
}

} // namespace relayup
