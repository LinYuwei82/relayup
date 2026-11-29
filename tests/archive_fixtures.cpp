#include "test_support.h"

#include <zlib.h>

#include <array>
#include <cstdio>
#include <cstring>

namespace relayup_tests {
namespace {

void le16(std::string &out, std::uint16_t value)
{
    out.push_back(static_cast<char>(value & 0xff));
    out.push_back(static_cast<char>(value >> 8));
}

void le32(std::string &out, std::uint32_t value)
{
    for (int i = 0; i < 4; ++i)
        out.push_back(static_cast<char>((value >> (i * 8)) & 0xff));
}

std::uint32_t file_mode(const TestArchiveEntry &entry)
{
    if (entry.mode != 0)
        return 0100000u | (entry.mode & 0777u);
    switch (entry.type) {
    case '2': return 0120777;
    case '5': return 040755;
    case '6': return 010644;
    default: return 0100644;
    }
}

bool deflate_data(std::string_view input, int window_bits, std::string &output)
{
    z_stream stream{};
    if (deflateInit2(&stream, Z_BEST_COMPRESSION, Z_DEFLATED, window_bits, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK)
        return false;
    output.resize(deflateBound(&stream, static_cast<uLong>(input.size())));
    stream.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(input.data()));
    stream.avail_in = static_cast<uInt>(input.size());
    stream.next_out = reinterpret_cast<Bytef *>(output.data());
    stream.avail_out = static_cast<uInt>(output.size());
    const int status = deflate(&stream, Z_FINISH);
    const bool ok = status == Z_STREAM_END;
    output.resize(stream.total_out);
    deflateEnd(&stream);
    return ok;
}

struct ZipCentral {
    TestArchiveEntry entry;
    std::string compressed;
    std::uint32_t crc = 0;
    std::uint32_t offset = 0;
    std::uint8_t method = 0;
};

void write_bytes(const std::filesystem::path &path, std::string_view bytes)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

void octal_field(char *field, std::size_t size, std::uint64_t value)
{
    std::snprintf(field, size, "%0*llo", static_cast<int>(size - 1),
                  static_cast<unsigned long long>(value));
}

void tar_string(char *field, std::size_t size, std::string_view value)
{
    std::memcpy(field, value.data(), std::min(size, value.size()));
}

std::string tar_block(const TestArchiveEntry &entry)
{
    std::array<char, 512> header{};
    tar_string(header.data(), 100, entry.path);
    octal_field(header.data() + 100, 8,
                entry.mode != 0 ? entry.mode : (entry.type == '5' ? 0755 : 0644));
    octal_field(header.data() + 108, 8, 0);
    octal_field(header.data() + 116, 8, 0);
    octal_field(header.data() + 124, 12,
                entry.type == '0' || entry.type == '\0' ? entry.data.size() : 0);
    octal_field(header.data() + 136, 12, 0);
    std::memset(header.data() + 148, ' ', 8);
    header[156] = entry.type == '\0' ? '0' : entry.type;
    tar_string(header.data() + 157, 100, entry.link);
    tar_string(header.data() + 257, 6, std::string_view("ustar\0", 6));
    tar_string(header.data() + 263, 2, "00");
    unsigned checksum = 0;
    for (const char c : header)
        checksum += static_cast<unsigned char>(c);
    std::snprintf(header.data() + 148, 8, "%06o", checksum);
    header[154] = '\0';
    header[155] = ' ';

    std::string result(header.data(), header.size());
    if (entry.type == '0' || entry.type == '\0') {
        result += entry.data;
        const std::size_t padding = (512 - result.size() % 512) % 512;
        result.append(padding, '\0');
    }
    return result;
}

} // namespace

bool make_zip_entries(const std::filesystem::path &archive,
                      const std::vector<TestArchiveEntry> &entries, bool deflate)
{
    std::string output;
    std::vector<ZipCentral> central;
    for (const auto &entry : entries) {
        if (entry.path.size() > 65535 || entry.data.size() > 0xffffffffULL)
            return false;
        ZipCentral record;
        record.entry = entry;
        record.crc = static_cast<std::uint32_t>(
            crc32(0, reinterpret_cast<const Bytef *>(entry.data.data()), entry.data.size()));
        record.method = deflate ? 8 : 0;
        record.compressed = entry.data;
        if (deflate && !deflate_data(entry.data, -MAX_WBITS, record.compressed))
            return false;
        record.offset = static_cast<std::uint32_t>(output.size());
        le32(output, 0x04034b50);
        le16(output, 20);
        le16(output, 0);
        le16(output, record.method);
        le16(output, 0);
        le16(output, 0);
        le32(output, record.crc);
        le32(output, static_cast<std::uint32_t>(record.compressed.size()));
        le32(output, static_cast<std::uint32_t>(entry.data.size()));
        le16(output, static_cast<std::uint16_t>(entry.path.size()));
        le16(output, 0);
        output += entry.path;
        output += record.compressed;
        central.push_back(std::move(record));
    }

    const std::uint32_t central_offset = static_cast<std::uint32_t>(output.size());
    for (const auto &record : central) {
        le32(output, 0x02014b50);
        le16(output, 0x0314);
        le16(output, 20);
        le16(output, 0);
        le16(output, record.method);
        le16(output, 0);
        le16(output, 0);
        le32(output, record.crc);
        le32(output, static_cast<std::uint32_t>(record.compressed.size()));
        le32(output, static_cast<std::uint32_t>(record.entry.data.size()));
        le16(output, static_cast<std::uint16_t>(record.entry.path.size()));
        le16(output, 0);
        le16(output, 0);
        le16(output, 0);
        le16(output, 0);
        le32(output, file_mode(record.entry) << 16);
        le32(output, record.offset);
        output += record.entry.path;
    }
    const std::uint32_t central_size = static_cast<std::uint32_t>(output.size()) - central_offset;
    le32(output, 0x06054b50);
    le16(output, 0);
    le16(output, 0);
    le16(output, static_cast<std::uint16_t>(central.size()));
    le16(output, static_cast<std::uint16_t>(central.size()));
    le32(output, central_size);
    le32(output, central_offset);
    le16(output, 0);
    write_bytes(archive, output);
    return true;
}

bool make_tar_entries(const std::filesystem::path &archive,
                      const std::vector<TestArchiveEntry> &entries, bool gzip)
{
    std::string output;
    for (const auto &entry : entries) {
        if (entry.path.size() > 100 || entry.link.size() > 100)
            return false;
        output += tar_block(entry);
    }
    output.append(1024, '\0');
    if (gzip) {
        std::string compressed;
        if (!deflate_data(output, 15 + 16, compressed))
            return false;
        output = std::move(compressed);
    }
    write_bytes(archive, output);
    return true;
}

} // namespace relayup_tests
