#pragma once

#include "relayup/result.h"

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

namespace relayup::delta_detail {

inline constexpr std::string_view kMagic = "RLDP2";
inline constexpr std::uint8_t kOpEof = 0x00;
inline constexpr std::uint8_t kOpCopy = 0x01;
inline constexpr std::uint8_t kOpInsert = 0x02;
inline constexpr std::size_t kIoSize = 64 * 1024;
inline constexpr std::size_t kWindowSize = 64;
inline constexpr std::size_t kLiteralSize = 64 * 1024;
inline constexpr std::size_t kIndexProbeLimit = 8;
inline constexpr std::uint64_t kHashBase = 0x100000001b3ULL;

using Buffer = std::array<char, kIoSize>;

void append_varint(std::string &out, std::uint64_t value);
Result<void> write_varint(std::ofstream &output, std::uint64_t value);
Result<std::uint64_t> read_varint(std::ifstream &input);
Result<void> read_exact(std::ifstream &input, char *data, std::size_t size,
                        std::string_view message);
Result<void> read_at(std::ifstream &input, std::uint64_t offset, char *data, std::size_t size);
Result<std::uint64_t> file_size(const std::filesystem::path &path, std::ifstream &input);
Result<void> prepare_output(const std::filesystem::path &path);
Result<void> replace_file(const std::filesystem::path &temp,
                          const std::filesystem::path &destination);
Result<std::array<std::uint8_t, 32>> hex_to_digest(std::string_view hex);
std::string digest_to_hex(const std::array<std::uint8_t, 32> &digest);
std::uint64_t window_hash(const std::uint8_t *data, std::size_t size);
Error invalid_patch(std::string message);
Error io_error(std::string message);

} // namespace relayup::delta_detail
