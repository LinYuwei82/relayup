#include "relayup/mini_json.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <locale.h>
#include <sstream>

namespace relayup::json {

Value Value::make_object()
{
    Value value;
    value.type = Type::Object;
    return value;
}

Value Value::make_array()
{
    Value value;
    value.type = Type::Array;
    return value;
}

Value Value::make_string(std::string text)
{
    Value value;
    value.type = Type::String;
    value.string = std::move(text);
    return value;
}

Value Value::make_number(double number)
{
    Value value;
    value.type = Type::Number;
    value.number = number;
    return value;
}

Value Value::make_bool(bool input)
{
    Value value;
    value.type = Type::Bool;
    value.boolean = input;
    return value;
}

const Value *Value::find(std::string_view member) const
{
    if (type != Type::Object)
        return nullptr;
    for (const auto &child : children) {
        if (child.key == member)
            return &child;
    }
    return nullptr;
}

Value *Value::find(std::string_view member)
{
    if (type != Type::Object)
        return nullptr;
    for (auto &child : children) {
        if (child.key == member)
            return &child;
    }
    return nullptr;
}

std::string Value::as_string(std::string_view fallback) const
{
    return type == Type::String ? string : std::string(fallback);
}

double Value::as_number(double fallback) const
{
    return type == Type::Number ? number : fallback;
}

std::uint64_t Value::as_u64(std::uint64_t fallback) const
{
    if (type != Type::Number || number < 0)
        return fallback;
    return static_cast<std::uint64_t>(number);
}

bool Value::as_bool(bool fallback) const
{
    return type == Type::Bool ? boolean : fallback;
}

void Value::set(std::string member, Value value)
{
    for (auto &child : children) {
        if (child.key == member) {
            child = std::move(value);
            child.key = std::move(member);
            return;
        }
    }
    value.key = std::move(member);
    children.push_back(std::move(value));
}

namespace {

// 清单和 journal 的嵌套层级远小于此值；限制递归深度，避免未验签的远端
// 清单用深嵌套 JSON 打爆调用栈。
constexpr int kMaxNestingDepth = 64;

class Parser {
public:
    explicit Parser(std::string_view text) : text_(text) {}

    Result<Value> run()
    {
        skip_space();
        auto value = parse_value(0);
        if (!value)
            return value.error();
        skip_space();
        if (pos_ != text_.size())
            return fail("JSON 结尾存在多余内容");
        return value;
    }

private:
    Error fail(std::string message)
    {
        return make_error(ErrorCode::InvalidManifest,
                          std::move(message) + "（偏移 " + std::to_string(pos_) + "）",
                          "json");
    }

    void skip_space()
    {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
                break;
            ++pos_;
        }
    }

    bool consume(char expected)
    {
        if (pos_ < text_.size() && text_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    Result<Value> parse_value(int depth)
    {
        if (depth > kMaxNestingDepth)
            return fail("JSON 嵌套层级超过上限");
        if (pos_ >= text_.size())
            return fail("JSON 意外结束");
        const char c = text_[pos_];
        switch (c) {
        case '{': return parse_object(depth + 1);
        case '[': return parse_array(depth + 1);
        case '"': return parse_string_value();
        case 't':
            if (text_.substr(pos_, 4) == "true") {
                pos_ += 4;
                return Value::make_bool(true);
            }
            return fail("非法字面量");
        case 'f':
            if (text_.substr(pos_, 5) == "false") {
                pos_ += 5;
                return Value::make_bool(false);
            }
            return fail("非法字面量");
        case 'n':
            if (text_.substr(pos_, 4) == "null") {
                pos_ += 4;
                return Value{};
            }
            return fail("非法字面量");
        default:
            if (c == '-' || (c >= '0' && c <= '9'))
                return parse_number();
            return fail("无法识别的 JSON 值");
        }
    }

    Result<Value> parse_object(int depth)
    {
        ++pos_; // '{'
        Value object = Value::make_object();
        skip_space();
        if (consume('}'))
            return object;
        while (true) {
            skip_space();
            if (pos_ >= text_.size() || text_[pos_] != '"')
                return fail("对象成员名必须是字符串");
            auto key = parse_string();
            if (!key)
                return key.error();
            skip_space();
            if (!consume(':'))
                return fail("对象成员缺少冒号");
            skip_space();
            auto value = parse_value(depth);
            if (!value)
                return value.error();
            object.set(key.take(), value.take());
            skip_space();
            if (consume('}'))
                return object;
            if (!consume(','))
                return fail("对象成员之间缺少逗号");
        }
    }

    Result<Value> parse_array(int depth)
    {
        ++pos_; // '['
        Value array = Value::make_array();
        skip_space();
        if (consume(']'))
            return array;
        while (true) {
            skip_space();
            auto value = parse_value(depth);
            if (!value)
                return value.error();
            array.children.push_back(value.take());
            skip_space();
            if (consume(']'))
                return array;
            if (!consume(','))
                return fail("数组元素之间缺少逗号");
        }
    }

    Result<Value> parse_string_value()
    {
        auto text = parse_string();
        if (!text)
            return text.error();
        return Value::make_string(text.take());
    }

    Result<std::string> parse_string()
    {
        if (!consume('"'))
            return fail("字符串缺少起始引号");
        std::string output;
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"')
                return output;
            if (c != '\\') {
                output.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= text_.size())
                return fail("字符串转义不完整");
            const char escaped = text_[pos_++];
            switch (escaped) {
            case '"': output.push_back('"'); break;
            case '\\': output.push_back('\\'); break;
            case '/': output.push_back('/'); break;
            case 'b': output.push_back('\b'); break;
            case 'f': output.push_back('\f'); break;
            case 'n': output.push_back('\n'); break;
            case 'r': output.push_back('\r'); break;
            case 't': output.push_back('\t'); break;
            case 'u': {
                unsigned codepoint = 0;
                if (!read_hex4(codepoint))
                    return fail("\\u 转义非法");
                // RFC 8259 代理对：非 BMP 字符以 \uXXXX\uXXXX 成对出现，
                // 必须合并为合法 4 字节 UTF-8；孤立代理是非法 JSON。
                if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
                    if (pos_ + 1 >= text_.size() || text_[pos_] != '\\' ||
                        text_[pos_ + 1] != 'u')
                        return fail("\\u 高代理未成对");
                    pos_ += 2;
                    unsigned low = 0;
                    if (!read_hex4(low) || low < 0xDC00 || low > 0xDFFF)
                        return fail("\\u 代理对低位非法");
                    codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
                } else if (codepoint >= 0xDC00 && codepoint <= 0xDFFF) {
                    return fail("\\u 孤立低代理");
                }
                append_utf8(output, codepoint);
                break;
            }
            default:
                return fail("未知的字符串转义");
            }
        }
        return fail("字符串缺少结束引号");
    }

    bool read_hex4(unsigned &out)
    {
        if (pos_ + 4 > text_.size())
            return false;
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            value <<= 4;
            if (c >= '0' && c <= '9')
                value |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f')
                value |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                value |= static_cast<unsigned>(c - 'A' + 10);
            else
                return false;
        }
        out = value;
        return true;
    }

    static void append_utf8(std::string &out, unsigned codepoint)
    {
        if (codepoint <= 0x7F) {
            out.push_back(static_cast<char>(codepoint));
        } else if (codepoint <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
            out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        } else if (codepoint <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
            out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
            out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        }
    }

    Result<Value> parse_number()
    {
        const std::size_t begin = pos_;
        if (text_[pos_] == '-')
            ++pos_;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9')
            ++pos_;
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9')
                ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-'))
                ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9')
                ++pos_;
        }
        const std::string token(text_.substr(begin, pos_ - begin));
        double value = 0;
        {
            char *end = nullptr;
            // 数字解析不得受进程全局 locale 影响：宿主 GUI 常执行
            // setlocale(LC_ALL, "")，逗号小数 locale 下 strtod 会拒绝
            // 所有小数。POSIX 用线程本地 uselocale 临时切换；Windows 用
            // _strtod_l 显式指定 C locale。
#if defined(_WIN32)
            static const _locale_t c_locale = _create_locale(LC_NUMERIC, "C");
            value = c_locale ? _strtod_l(token.c_str(), &end, c_locale)
                             : std::strtod(token.c_str(), &end);
#else
            static const locale_t c_locale = newlocale(LC_NUMERIC_MASK, "C", nullptr);
            if (c_locale) {
                const locale_t saved = uselocale(c_locale);
                value = std::strtod(token.c_str(), &end);
                uselocale(saved);
            } else {
                value = std::strtod(token.c_str(), &end);
            }
#endif
            if (end == token.c_str() || *end != '\0')
                return fail("非法数字");
        }
        return Value::make_number(value);
    }

    std::string_view text_;
    std::size_t pos_ = 0;
};

void dump_string(std::string &out, std::string_view text)
{
    out.push_back('"');
    for (const unsigned char c : text) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                std::ostringstream escaped;
                escaped << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<unsigned>(c);
                out += escaped.str();
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    out.push_back('"');
}

void dump_value(std::string &out, const Value &value, int indent, int depth)
{
    const std::string pad(static_cast<std::size_t>(indent * depth), ' ');
    const std::string child_pad(static_cast<std::size_t>(indent * (depth + 1)), ' ');

    switch (value.type) {
    case Value::Type::Null:
        out += "null";
        break;
    case Value::Type::Bool:
        out += value.boolean ? "true" : "false";
        break;
    case Value::Type::Number: {
        std::ostringstream number;
        if (std::isfinite(value.number) &&
            value.number == std::floor(value.number) &&
            std::abs(value.number) < 9.0e15) {
            number << static_cast<long long>(value.number);
        } else {
            number << std::setprecision(17) << value.number;
        }
        out += number.str();
        break;
    }
    case Value::Type::String:
        dump_string(out, value.string);
        break;
    case Value::Type::Array: {
        if (value.children.empty()) {
            out += "[]";
            break;
        }
        out += "[\n";
        for (std::size_t i = 0; i < value.children.size(); ++i) {
            out += child_pad;
            dump_value(out, value.children[i], indent, depth + 1);
            if (i + 1 < value.children.size())
                out += ",";
            out += "\n";
        }
        out += pad + "]";
        break;
    }
    case Value::Type::Object: {
        if (value.children.empty()) {
            out += "{}";
            break;
        }
        std::vector<const Value *> members;
        members.reserve(value.children.size());
        for (const auto &child : value.children)
            members.push_back(&child);
        std::sort(members.begin(), members.end(),
                  [](const Value *a, const Value *b) { return a->key < b->key; });

        out += "{\n";
        for (std::size_t i = 0; i < members.size(); ++i) {
            out += child_pad;
            dump_string(out, members[i]->key);
            out += ": ";
            dump_value(out, *members[i], indent, depth + 1);
            if (i + 1 < members.size())
                out += ",";
            out += "\n";
        }
        out += pad + "}";
        break;
    }
    }
}

} // namespace

Result<Value> parse(std::string_view text)
{
    return Parser(text).run();
}

std::string dump(const Value &value, int indent)
{
    std::string output;
    dump_value(output, value, indent < 0 ? 0 : indent, 0);
    output.push_back('\n');
    return output;
}

} // namespace relayup::json
