// A differential download, whatever the index, the seeds and the bytes of the ranges: an index is read or
// refused; a plan puts every chunk of the file once, in order; the assembler never writes more than the file,
// never a chunk whose SHA-256 is not the index's, and a file it calls whole is the file.
#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <lantern/lantern.hpp>

namespace
{

using Bytes = std::vector<std::byte>;

class Collect final : public lantern::DownloadSink
{
  public:
    lantern::Result<void> write(std::span<const std::byte> bytes) override
    {
        data.insert(data.end(), bytes.begin(), bytes.end());
        return {};
    }
    lantern::Result<void> restart() override
    {
        data.clear();
        return {};
    }
    Bytes data;
};

void check(bool ok)
{
    if (!ok)
        __builtin_trap();
}

// 4 KiB of bytes named by `id`, the same whenever the id is the same
Bytes block(std::uint8_t id)
{
    Bytes out(4096);
    std::uint32_t x = 0x9E3779B9U * (static_cast<std::uint32_t>(id) + 1U);
    for (auto& byte : out)
    {
        x ^= x << 13U;
        x ^= x >> 17U;
        x ^= x << 5U;
        byte = static_cast<std::byte>(x & 0xFFU);
    }
    return out;
}

Bytes assemble_blocks(FuzzedDataProvider& in, std::size_t most)
{
    Bytes out;
    const std::size_t count = in.ConsumeIntegralInRange<std::size_t>(0, most);
    for (std::size_t i = 0; i < count && in.remaining_bytes() > 0; ++i)
    {
        const auto piece = block(static_cast<std::uint8_t>(in.ConsumeIntegral<std::uint8_t>() % 24U));
        out.insert(out.end(), piece.begin(), piece.end());
    }
    if (in.ConsumeBool())
    {
        const auto tail = in.ConsumeBytes<std::byte>(in.ConsumeIntegralInRange<std::size_t>(0, 300));
        out.insert(out.end(), tail.begin(), tail.end());
    }
    return out;
}

// An index document, any bytes, for a file whose size and SHA-256 come from the input too
void read_index(FuzzedDataProvider& in)
{
    lantern::Digest digest {};
    const auto raw_digest = in.ConsumeBytes<std::uint8_t>(32);
    std::copy(raw_digest.begin(), raw_digest.end(), digest.begin());
    const auto size       = in.ConsumeIntegral<std::uint64_t>();
    const std::string raw = in.ConsumeRemainingBytesAsString();
    const auto read       = lantern::read_chunk_index(raw, nullptr, digest, size);
    if (read && read->has_value())
    {
        const auto& index   = **read;
        std::uint64_t total = 0;
        for (const auto& chunk : index.chunks)
        {
            check(chunk.length > 0);
            total += chunk.length;
        }
        check(total == index.size);
        const std::array<lantern::Seed, 0> none {};
        const auto plan = lantern::plan_delta(index, none);
        if (plan)
            check(plan->to_read == index.size);
    }
}

void download(FuzzedDataProvider& in)
{
    const Bytes file = assemble_blocks(in, 40);
    if (file.empty())
        return;
    const Bytes seed_a = assemble_blocks(in, 40);
    const Bytes seed_b = assemble_blocks(in, 10);
    const std::array<lantern::Seed, 2> seeds { lantern::Seed(seed_a), lantern::Seed(seed_b) };

    const std::uint64_t chunker = std::uint64_t { 65536 } << in.ConsumeIntegralInRange<unsigned>(0, 6);
    const auto cuts             = lantern::cdc_cut(file, chunker);
    if (!cuts)
        return;
    lantern::ChunkIndex index;
    index.size         = file.size();
    index.sha256       = lantern::Sha256::of(std::span<const std::byte>(file));
    index.chunker_size = chunker;
    std::uint64_t at   = 0;
    for (const auto& cut : *cuts)
    {
        check(cut.offset == at && cut.length > 0);
        lantern::IndexedChunk chunk;
        chunk.length = cut.length;
        chunk.sha256 = lantern::Sha256::of(std::span<const std::byte>(file).subspan(cut.offset, cut.length));
        index.chunks.push_back(chunk);
        at += cut.length;
    }
    check(at == file.size());

    // An index that lies: a chunk's digest or its length, or the file's digest, changed
    const bool lie = in.ConsumeBool();
    if (lie && !index.chunks.empty())
    {
        auto& chunk = index.chunks[in.ConsumeIntegralInRange<std::size_t>(0, index.chunks.size() - 1)];
        chunk.sha256[0] ^= 1U;
    }
    if (in.ConsumeBool())
        index.sha256[0] ^= 1U;

    const auto plan = lantern::plan_delta(index, seeds);
    if (!plan)
        return;
    std::uint64_t seeded = 0;
    std::uint64_t read   = 0;
    std::uint64_t next   = 0;
    for (const auto& step : plan->steps)
    {
        check(step.offset == next);
        next += step.length;
        (step.from_seed() ? seeded : read) += step.length;
        if (step.from_seed())
        {
            check(static_cast<std::size_t>(step.seed) < seeds.size());
            check(step.seed_offset + step.length <= seeds[static_cast<std::size_t>(step.seed)].size());
        }
    }
    check(seeded == plan->seeded && read == plan->to_read && next == file.size());

    const auto ranges = lantern::delta_ranges(*plan, in.ConsumeIntegralInRange<std::uint64_t>(0, 70000));
    for (const auto& range : ranges)
        check(range.first <= range.last && range.last < file.size());

    Collect sink;
    lantern::DeltaAssembler assembler(index, *plan, seeds, sink);
    if (!assembler.start())
    {
        check(sink.data.size() <= file.size());
        return;
    }
    bool failed = false;
    for (const auto& range : ranges)
    {
        if (!assembler.begin_range(range))
        {
            failed = true;
            break;
        }
        Bytes body(file.begin() + static_cast<std::ptrdiff_t>(range.first),
            file.begin() + static_cast<std::ptrdiff_t>(range.last) + 1);
        if (in.ConsumeBool() && !body.empty())
            body[in.ConsumeIntegralInRange<std::size_t>(0, body.size() - 1)] ^= std::byte { 1 };
        std::size_t cut_short = body.size();
        if (in.ConsumeBool() && !body.empty())
            cut_short = in.ConsumeIntegralInRange<std::size_t>(0, body.size());
        for (std::size_t from = 0; from < cut_short;)
        {
            const std::size_t piece
                = std::min<std::size_t>(cut_short - from, in.ConsumeIntegralInRange<std::size_t>(1, 9000));
            if (!assembler.feed(std::span<const std::byte>(body).subspan(from, piece)))
            {
                failed = true;
                break;
            }
            from += piece;
        }
        if (failed || !assembler.end_range())
        {
            failed = true;
            break;
        }
        check(sink.data.size() <= file.size());
    }
    check(sink.data.size() <= file.size());
    check(assembler.written() <= file.size());
    if (!failed && assembler.finish())
        check(sink.data == file);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    FuzzedDataProvider in(data, size);
    if (in.ConsumeBool())
        read_index(in);
    else
        download(in);
    return 0;
}
