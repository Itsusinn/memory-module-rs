#include <windows.h>
static HMODULE owner;
#ifdef STATIC_TLS
__declspec(thread) int threadValue = 7;
#endif
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    UNREFERENCED_PARAMETER(reserved);
    if (reason == DLL_PROCESS_ATTACH) {
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)&DllMain, &owner)) owner = NULL;
#ifdef FAIL_ATTACH
        return FALSE;
#endif
    }
    return TRUE;
}
__declspec(dllexport) HMODULE FixtureOwner(void) { return owner; }
__declspec(dllexport) int FixtureAdd(int a, int b) {
#ifdef STATIC_TLS
    return a + b + threadValue;
#else
    return a + b;
#endif
}
