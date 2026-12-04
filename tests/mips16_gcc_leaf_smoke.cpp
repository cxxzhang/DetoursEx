#define DETOURS_INTERNAL
#include "detours.h"

#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <initializer_list>
#include <link.h>
#include <sys/mman.h>
#include <type_traits>

using Unary = long (*)(long);
using Unsigned = unsigned long (*)(unsigned long);
using Binary = unsigned long (*)(unsigned long, unsigned long);
using Store = long (*)(volatile long *, long);
using Load = long (*)(volatile long *);
using Callback = long (*)(Unary, long);
static PVOID original;

static long replaceUnary(long value)
{
    return reinterpret_cast<Unary>(original)(value) + 100;
}

static long replaceStore(volatile long *word, long value)
{
    return reinterpret_cast<Store>(original)(word, value) + 100;
}

static long replaceLoad(volatile long *word)
{
    return reinterpret_cast<Load>(original)(word) + 100;
}

static unsigned long replaceUnsigned(unsigned long value)
{
    return reinterpret_cast<Unsigned>(original)(value) + 100;
}

static unsigned long replaceBinary(unsigned long left, unsigned long right)
{
    return reinterpret_cast<Binary>(original)(left, right) + 100;
}

static long replaceCallback(Unary callback, long value)
{
    return reinterpret_cast<Callback>(original)(callback, value) + 100;
}

struct CallbackStep { unsigned calls; long result; ULONG_PTR target, link; };

extern "C" long mips16_test_sink(long address)
{
    auto &step = *reinterpret_cast<CallbackStep *>(address);
    __asm__ volatile("move %0,$25" : "=r"(step.target));
    step.link = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    ++step.calls;
    return step.result;
}

static bool checkVeneer(PBYTE entry, PBYTE sink)
{
    PVOID target = nullptr;
    LONG extra = -1;
    if (DetourCopyInstruction(nullptr, nullptr, entry + 6, &target, &extra) != entry + 10 || extra || !target ||
        static_cast<PBYTE>(target) + 8 != sink) return false;
    const auto code = static_cast<PBYTE>(target);
    uint32_t words[2];
    unsigned char saved[28];
    std::memcpy(words, code, sizeof(words));
    std::memcpy(saved, entry - 1, sizeof(saved));
    if ((words[0] >> 16) != 0x3c19 || (words[1] >> 16) != 0x2739) return false;
    DWORD previous, unused;
    if (!VirtualProtect(code, sizeof(words), PAGE_EXECUTE_READWRITE, &previous)) return false;
    const uint32_t wrongAddress = words[1] ^ 4;
    std::memcpy(code + 4, &wrongAddress, sizeof(wrongAddress));
    PVOID rejected = entry;
    PVOID *failed = nullptr;
    const bool refused = !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) &&
        DetourAttach(&rejected, reinterpret_cast<PVOID>(replaceUnary)) == ERROR_INVALID_BLOCK &&
        DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &rejected && rejected == entry &&
        !std::memcmp(saved, entry - 1, sizeof(saved));
    std::memcpy(code, words, sizeof(words));
    return VirtualProtect(code, sizeof(words), previous, &unused) && FlushInstructionCache(GetCurrentProcess(), code, sizeof(words)) && refused;
}

template <typename Function, typename Check>
static bool checkHook(void *module, const char *name, unsigned size, unsigned patch, Function replacement, Check check)
{
    const auto entry = static_cast<PBYTE>(dlsym(module, name));
    Dl_info info{};
    void *symbol = nullptr;
    if (!(reinterpret_cast<ULONG_PTR>(entry) & 1) || !dladdr1(entry, &info, &symbol, RTLD_DL_SYMENT) ||
        !symbol || static_cast<Elf64_Sym *>(symbol)->st_size != size) return false;
    const auto code = entry - 1;
    unsigned char saved[32];
    if (size > sizeof(saved) || patch > size) return false;
    std::memcpy(saved, code, size);
    const auto invoke = reinterpret_cast<Function>(entry);
    original = entry;
    const auto hook = reinterpret_cast<PVOID>(replacement);
    if (!check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread())) return false;
    const auto attached = DetourAttach(&original, hook);
    const auto committed = DetourTransactionCommit();
    if (attached || committed) {
        std::fprintf(stderr, "%s: attach=%ld commit=%ld\n", name, long(attached), long(committed));
        return false;
    }
    const uint16_t normalPrefix[] = {0x653a, 0x675f};
    const uint16_t padding = 0x6500;
    const bool installed = original != entry && (patch < 10 || !std::memcmp(code, normalPrefix, sizeof(normalPrefix))) &&
        (patch != 12 || !std::memcmp(code + 10, &padding, sizeof(padding))) && !std::memcmp(code + patch, saved + patch, size - patch) &&
        check(invoke, 100) && check(reinterpret_cast<Function>(original), 0);
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&original, hook) &&
        !DetourTransactionCommit() && installed && original == entry && !std::memcmp(code, saved, size) && check(invoke, 0);
}

template <typename Element, typename Value>
using NarrowStore = long (*)(Element *, Value);

template <typename Element, typename Value>
static long replaceNarrow(Element *words, Value value)
{
    return reinterpret_cast<NarrowStore<Element, Value>>(original)(words, value) + 100;
}

template <typename Element, typename Value = Element>
static bool checkNarrow(void *module, const char *name, int loadIndex, int storeIndex, unsigned size, unsigned patch)
{
    return checkHook(module, name, size, patch, replaceNarrow<Element, Value>, [&](NarrowStore<Element, Value> call, long add) {
        using Storage = typename std::remove_volatile<Element>::type;
        Storage words[84], expected[84];
        const Value value = static_cast<Value>(0x123456788765c3a5L);
        const long signBit = sizeof(Storage) == 1 ? 128 : 32768;
        for (long pattern : {0L, signBit - 1, signBit, -2L}) {
            for (unsigned index = 0; index < 84; ++index) words[index] = static_cast<Storage>(index + 1);
            const auto previous = static_cast<Storage>(pattern);
            words[4 + loadIndex] = previous;
            std::memcpy(expected, words, sizeof(words));
            expected[4 + storeIndex] = static_cast<Storage>(value);
            if (call(words + 4, value) != static_cast<long>(previous) + add || std::memcmp(expected, words, sizeof(words))) return false;
        }
        return true;
    });
}

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    const auto module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!module) {
        std::fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    const char *rooms[] = {"mips16_room_before", "mips16_room_after"};
    for (auto name : rooms) {
        const auto room = dlsym(module, name);
        if (!room || munmap(room, 0x20000)) return 5;
    }
    constexpr long value = 0x100000002L, literal = 0x1234567887654321L;
    const struct { const char *name; unsigned size; long expected; } fixtures[] = {
        {"complement_long", 4, ~value}, {"scale_by_131072", 6, value * 131072}, {"literal_long", 16, literal},
        {"add_literal_long", 16, literal + value}, {"scale_literal_long", 16, (literal + value) * 2}};
    for (const auto &fixture : fixtures) {
        if (!checkHook(module, fixture.name, fixture.size, 4, replaceUnary, [&](Unary call, long add) {
            const long result = call(value);
            if (result != fixture.expected + add) std::fprintf(stderr, "%s: got %lx expected %lx\n", fixture.name, result, fixture.expected + add);
            return result == fixture.expected + add;
        })) {
            std::fprintf(stderr, "%s: hook check failed\n", fixture.name);
            return 3;
        }
    }
    if (!checkHook(module, "store_literal_long", 16, 4, replaceStore, [=](Store call, long add) {
        long words[] = {11, 0, 22};
        return call(words + 1, value) == literal + value + add && words[0] == 11 && words[1] == literal && words[2] == 22;
    })) {
        std::fprintf(stderr, "store_literal_long: hook check failed\n");
        return 4;
    }
    const auto storeEntry = static_cast<PBYTE>(dlsym(module, "store_then_literal"));
    if (!storeEntry) return 17;
    auto pool = reinterpret_cast<volatile long *>(storeEntry - 1 + 8);
    if (*pool != literal || !checkHook(module, "store_then_literal", 16, 4, replaceStore, [&](Store call, long add) {
        long words[] = {11, 0, 22};
        if (call(words + 1, value) != literal + add || words[0] != 11 || words[1] != value || words[2] != 22) return false;
        if (!add) return true;
        DWORD previous, unused;
        auto data = const_cast<long *>(pool);
        if (!VirtualProtect(data, sizeof(*data), PAGE_EXECUTE_READWRITE, &previous)) return false;
        const bool live = call(pool, value) == value + add && *pool == value && reinterpret_cast<Store>(original)(words + 1, value) == value;
        *pool = literal;
        return VirtualProtect(data, sizeof(*data), previous, &unused) && live;
    }) || !checkHook(module, "load_plus_literal", 16, 4, replaceLoad, [&](Load call, long add) {
        long word = -value;
        return call(&word) == literal - value + add && word == -value;
    })) return 17;
    const auto shift = reinterpret_cast<Unsigned>(dlsym(module, "shift_left_40"));
    const unsigned long patterns[] = {0, 1, 0x123456789abcdef0UL, ~0UL};
    if (!checkHook(module, "fold_bits", 16, 12, replaceUnsigned, [&](Unsigned call, long add) {
        for (auto input : patterns) {
            auto folded = input ^ (input << 7);
            folded ^= folded << 3;
            if (call(input) != (folded ^ (folded << 17)) + add) return false;
        }
        return true;
    }) || !checkHook(module, "mix_bits", 18, 10, replaceBinary, [&](Binary call, long add) {
        for (auto left : patterns) for (auto right : patterns) {
            if (call(left, right) != (((~left ^ right) + (left & right)) ^ (right << 3)) + add) return false;
        }
        return true;
    })) return 11;
    for (bool loop : {false, true}) {
        const char *name = loop ? "loop_bits" : "conditional_bits";
        const unsigned size = loop ? 12 : 10;
        if (!checkHook(module, name, size, size, replaceBinary, [&](Binary call, long add) {
            for (auto input : {0UL, 1UL << 63, 1UL, 0x123456789abcdef0UL}) {
                unsigned long seed = 0xfedcba9876543210UL;
                const auto result = call(input, seed);
                if (loop) {
                    for (auto remaining = input; remaining; remaining <<= 1) seed ^= remaining;
                } else if (input) seed ^= input << 7;
                if (result != ~seed + add) return false;
            }
            return true;
        })) {
            std::fprintf(stderr, "%s: internal branch check failed\n", name);
            return 12;
        }
    }
    for (bool threeReturns : {false, true}) {
        const char *name = threeReturns ? "select_bits" : "select_shift";
        if (!checkHook(module, name, threeReturns ? 18 : 12, 10, replaceBinary, [&](Binary call, long add) {
            for (auto left : patterns) for (auto right : patterns) {
                const auto expected = !left ? ~right : !threeReturns ? right << 17 : right ? left ^ right : left << 4;
                if (call(left, right) != expected + add) return false;
            }
            return true;
        })) {
            std::fprintf(stderr, "%s: early return check failed\n", name);
            return 13;
        }
    }
    if (!checkHook(module, "min_unsigned", 10, 10, replaceBinary, [&](Binary call, long add) {
        for (auto left : patterns) for (auto right : patterns) {
            if (call(left, right) != (left < right ? left : right) + add) return false;
        }
        return true;
    })) return 14;
    for (bool wide : {false, true}) {
        const auto limit = wide ? static_cast<unsigned long>(-31) : 255UL;
        if (!checkHook(module, wide ? "below_unsigned_limit" : "below_byte_limit", wide ? 8 : 6, 4, replaceUnsigned,
            [&](Unsigned call, long add) {
                for (auto input : {0UL, limit - 1, limit, limit + 1, ~0UL}) {
                    if (call(input) != static_cast<unsigned long>((input < limit) + add)) return false;
                }
                return true;
            })) return 14;
    }
    if (!checkHook(module, "below_signed_limit", 8, 4, replaceUnary, [](Unary call, long add) {
        for (auto input : {-0x100000002L, -32L, -31L, -30L, 0L, 0x100000002L}) {
            if (call(input) != (input < -31) + add) return false;
        }
        return true;
    })) return 14;
    if (!shift) return 6;
    if (!checkNarrow<signed char>(module, "exchange_signed_byte", 1, 2, 6, 4) ||
        !checkNarrow<unsigned short>(module, "exchange_unsigned_half", 3, 4, 6, 4) ||
        !checkNarrow<short>(module, "exchange_signed_half", -3, 69, 10, 10) ||
        !checkNarrow<unsigned char>(module, "exchange_unsigned_byte", 75, -3, 10, 10) ||
        !checkNarrow<volatile signed char, long>(module, "write_signed_byte", 1, 2, 12, 12) ||
        !checkNarrow<volatile unsigned char, long>(module, "write_unsigned_byte", 1, 2, 12, 12) ||
        !checkNarrow<volatile short, long>(module, "write_signed_half", 3, 4, 12, 12) ||
        !checkNarrow<volatile unsigned short, long>(module, "write_unsigned_half", 3, 4, 12, 12)) return 15;
    if (!checkHook(module, "truncate_word", 6, 4, replaceUnary, [](Unary call, long add) {
        for (auto input : {0x1234567880000000L, 0x123456787fffffffL, -0x100000000L}) {
            if (call(input) != static_cast<long>(static_cast<int>(input)) + add) return false;
        }
        return true;
    })) return 16;
    const auto baseline = shift(1);
    if ((baseline != (1UL << 40) && baseline != 256) || !checkHook(module, "shift_left_40", 6, 4, replaceUnsigned,
        [&](Unsigned call, long add) { return call(1) == baseline + add; })) return 6;
    const struct { const char *name; unsigned size; long result, stored; } tiny[] = {
        {"read_long", 4, -13, -13}, {"exchange_long", 6, -13, value}, {"accumulate_long", 8, value - 13, value - 13}};
    for (const auto &fixture : tiny) {
        if (!checkHook(module, fixture.name, fixture.size, 4, replaceStore, [&](Store call, long add) {
            long words[] = {11, -13, 22};
            return call(words + 1, value) == fixture.result + add && words[0] == 11 && words[1] == fixture.stored && words[2] == 22;
        })) return 7;
    }
    for (bool extended : {false, true}) {
        if (!checkHook(module, extended ? "update_longs_extended" : "update_longs", 16, extended ? 12 : 10, replaceStore, [&](Store call, long add) {
            long words[134], expected[134];
            for (unsigned index = 0; index < 134; ++index) words[index] = value + index;
            std::memcpy(expected, words, sizeof(words));
            const long previous = words[extended ? 1 : 4];
            expected[5] = extended ? previous - value : previous + value;
            if (!extended) expected[6] = previous - value;
            expected[132] = extended ? previous + value : value;
            return call(words + 4, value) == previous + add && !std::memcmp(words, expected, sizeof(words));
        })) return 8;
    }
    const auto complement = reinterpret_cast<Unary>(dlsym(module, "complement_long"));
    if (!complement) return 9;
    for (bool twice : {false, true}) {
        const char *name = twice ? "callback_twice" : "callback_once";
        if (!checkHook(module, name, twice ? 32 : 18, twice ? 10 : 4, replaceCallback, [&](Callback call, long add) {
            CallbackStep second{0, -21}, first{0, reinterpret_cast<long>(&second)};
            const auto address = reinterpret_cast<long>(&first);
            return call(mips16_test_sink, address) == (twice ? address + second.result : first.result + 7) + add &&
                first.calls == 1 && second.calls == unsigned(twice) &&
                call(complement, value) == (twice ? value * 2 : (~value) + 7) + add;
        })) {
            std::fprintf(stderr, "%s: callback hook check failed\n", name);
            return 9;
        }
    }
    const auto direct = static_cast<PBYTE>(dlsym(RTLD_DEFAULT, "mips16_test_direct"));
    const auto sink = static_cast<PBYTE>(dlsym(RTLD_DEFAULT, "mips16_test_sink"));
    if (!direct || !sink || !checkVeneer(direct, sink) || !checkHook(RTLD_DEFAULT, "mips16_test_direct", 28, 12, replaceUnary, [&](Unary call, long add) {
        CallbackStep second{0, -21}, first{0, reinterpret_cast<long>(&second)};
        const auto address = reinterpret_cast<long>(&first);
        return call(address) == address + second.result + add && first.calls == 1 && second.calls == 1 &&
            first.target == reinterpret_cast<ULONG_PTR>(sink) && second.target == first.target &&
            first.link == reinterpret_cast<ULONG_PTR>(direct + 12) && second.link == reinterpret_cast<ULONG_PTR>(direct + 18);
    })) {
        std::fprintf(stderr, "mips16_test_direct: linked call check failed\n");
        return 10;
    }
    return 0;
}
