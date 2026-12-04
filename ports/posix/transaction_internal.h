#pragma once

bool DetourOwnsTransaction();
#if defined(DETOURS_X86) || defined(DETOURS_X64)
PBYTE detour_copy_x86_bounded(PBYTE destination, PBYTE limit, PBYTE source, PBYTE patchStart, PVOID *target, LONG *extra);
#endif
LONG DetourSetOperationCompletion(PVOID *pointer, BOOL removing,
                                  void (*completion)(void *, BOOL),
                                  void *context, LONG error);
#ifdef DETOURS_ARM64
LONG DetourAttachArm64Notify(PVOID *pointer, PVOID detour, PDETOUR_TRAMPOLINE *trampoline, PVOID *resume);
#endif
