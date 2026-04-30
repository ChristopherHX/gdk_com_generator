#include <windows.h>
#include <excpt.h>
#include <stdio.h>

extern "C" HRESULT XGameRuntimeInitialize();

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("error: expected at least one function name.\n");
        return 1;
    }

    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);

    printf("loading xgameruntime.thunks.dll\n");
    fflush(stdout);

    HRESULT hr = XGameRuntimeInitialize();
    if (FAILED(hr))
    {
        printf("error: couldn't initialize the Gaming Runtime service.\n");
        return 1;
    }

    HMODULE module = GetModuleHandleA(NULL);
    if (module == nullptr) {
        DWORD error = GetLastError();
        printf("error: failed to load xgameruntime (GetLastError=%lu)\n", error);
        return 1;
    }

    using ThunkFunction = HRESULT (*)();

    int exitCode = 0;
    for (int i = 1; i < argc; ++i) {
        const char* functionName = argv[i];
        printf("@@BEGIN@@ %s\n", functionName);
        printf("%s: start\n", functionName);
        fflush(stdout);
        FARPROC proc = GetProcAddress(module, functionName);
        if (proc == nullptr) {
            DWORD error = GetLastError();
            printf("%s: missing export (GetLastError=%u)\n", functionName, error);
            printf("@@END@@ %s\n", functionName);
            fflush(stdout);
            continue;
        }

        ThunkFunction function = reinterpret_cast<ThunkFunction>(proc);
        __try {
            HRESULT hr = function();
            printf("%s: 0x%08lX\n", functionName, static_cast<unsigned long>(hr));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DWORD code = static_cast<DWORD>(GetExceptionCode());
            printf("%s: exception 0x%08X\n", functionName, static_cast<unsigned int>(code));
            exitCode = 1;
        }
        printf("@@END@@ %s\n", functionName);
        fflush(stdout);
    }

    FreeLibrary(module);
    return exitCode;
}
