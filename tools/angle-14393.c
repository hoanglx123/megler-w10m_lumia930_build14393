/* Desktop entry points used by ANGLE/mozglue outside Mobile's API sets.
 * ARM32 Windows has one calling convention. Keep optional crash reporting
 * out of the loader's static dependency list. */
typedef unsigned long DWORD;
typedef unsigned long long Mask;
typedef unsigned short WCHAR;
#define IMPORT __declspec(dllimport)
#define EXPORT __declspec(dllexport)
IMPORT void *GetModuleHandleW(const WCHAR *);
IMPORT void *GetProcAddress(void *, const char *);
IMPORT DWORD GetTempPathW(DWORD, WCHAR *);
IMPORT int WideCharToMultiByte(DWORD, DWORD, const WCHAR *, int, char *, int, const char *, int *);

EXPORT DWORD GetTempPathA(DWORD size, char *out) {
    WCHAR path[262];
    DWORD n = GetTempPathW(262, path);
    if (!n || n >= 262) return n;
    int bytes = WideCharToMultiByte(0, 0, path, -1, 0, 0, 0, 0);
    if (!bytes || (DWORD)bytes > size) return bytes;
    return WideCharToMultiByte(0, 0, path, -1, out, bytes, 0, 0) ? bytes - 1 : 0;
}

EXPORT Mask VerSetConditionMask(Mask mask, DWORD type, unsigned char condition) {
    /* VER_MINORVERSION through VER_PRODUCT_TYPE occupy three bits each. */
    for (int i = 7; i >= 0; --i)
        if (type & (1u << i)) return mask | ((Mask)(condition & 7) << (3 * i));
    return mask;
}

EXPORT int VerifyVersionInfoW(void *info, DWORD type, Mask mask) {
    typedef long (*Verify)(void *, DWORD, Mask);
    Verify verify = (Verify)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlVerifyVersionInfo");
    return verify && verify(info, type, mask) == 0;
}

static long report(const char *name, const WCHAR *module, void *context) {
    typedef long (*Report)(const WCHAR *, void *);
    void *base = GetModuleHandleW(L"kernelbase.dll");
    Report fn = base ? (Report)GetProcAddress(base, name) : 0;
    return fn ? fn(module, context) : (long)0x80004001; /* E_NOTIMPL */
}

EXPORT long WerRegisterRuntimeExceptionModule(const WCHAR *module, void *context) {
    return report("WerRegisterRuntimeExceptionModule", module, context);
}
EXPORT long WerUnregisterRuntimeExceptionModule(const WCHAR *module, void *context) {
    return report("WerUnregisterRuntimeExceptionModule", module, context);
}
