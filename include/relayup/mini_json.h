#pragma once

#include "relayup/result.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace relayup::json {

// 极简 JSON（对象 / 数组 / 字符串 / 数字 / 布尔 / null）。
// 只用于更新清单和 journal；不追求完整 JSON 规范，生产环境可换成成熟解析库。
struct Value {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string string;
    std::vector<Value> children; // Array 元素；Object 成员
    std::string key;             // 仅 Object 成员使用

    static Value make_object();
    static Value make_array();
    static Value make_string(std::string text);
    static Value make_number(double number);
    static Value make_bool(bool value);

    bool is_object() const { return type == Type::Object; }
    bool is_array() const { return type == Type::Array; }
    bool is_string() const { return type == Type::String; }

    const Value *find(std::string_view member) const;
    Value *find(std::string_view member);

    std::string as_string(std::string_view fallback = {}) const;
    double as_number(double fallback = 0.0) const;
    std::uint64_t as_u64(std::uint64_t fallback = 0) const;
    bool as_bool(bool fallback = false) const;

    void set(std::string member, Value value);
};

Result<Value> parse(std::string_view text);
std::string dump(const Value &value, int indent = 2);

} // namespace relayup::json
