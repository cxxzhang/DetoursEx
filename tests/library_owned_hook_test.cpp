#include <detours.h>
#include <cstdio>

extern "C" int DetoursTestLibraryOwnedHook(PVOID);

static __attribute__((noinline)) int target(int value)
{
    volatile char buffer[32]{};
    buffer[value & 31] = static_cast<char>(value);
    return buffer[value & 31] + 3;
}

int main()
{
    const auto error = DetoursTestLibraryOwnedHook(reinterpret_cast<PVOID>(target));
    if (error) std::fprintf(stderr, "Library-owned hook fixture failed at line %d\n", error);
    return error ? 1 : 0;
}
