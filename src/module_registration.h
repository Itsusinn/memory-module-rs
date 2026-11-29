// MMPP-style registration for the memory-mapped DLL, Windows 10/11 x64.
#pragma once
#include <windows.h>

void *MemoryRegisterModule(void *base, PIMAGE_NT_HEADERS headers, LPCWSTR name);
void MemoryModuleInitialized(void *registration);
BOOL MemoryUnregisterModule(void *registration);
