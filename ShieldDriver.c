#include <ntddk.h>

// Deklarasi manual biar nggak butuh ntifs.h
NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
    HANDLE ProcessHandle,
    PVOID *BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewProtect,
    PULONG OldProtect
);

PVOID pNtShutdownSystem = NULL;
PVOID pNtSetSystemInformation = NULL;

NTSTATUS Hooked_NtShutdownSystem(int Action) {
    DbgPrint("[V] Blocked NtShutdownSystem!\n");
    return STATUS_ACCESS_DENIED;
}

NTSTATUS Hooked_NtSetSystemInformation(int Class, PVOID Info, ULONG Len) {
    if (Class == 94) { // SystemShutdownInformation
        DbgPrint("[V] Blocked Shutdown via SetSystemInfo!\n");
        return STATUS_ACCESS_DENIED;
    }
    typedef NTSTATUS(*t)(int, PVOID, ULONG);
    return ((t)pNtSetSystemInformation)(Class, Info, Len);
}

VOID WriteJmp(PVOID target, PVOID dest) {
    BYTE jmp[12] = { 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0 };
    *(PVOID*)&jmp[2] = dest;
    PMDL mdl = IoAllocateMdl(target, 12, FALSE, FALSE, NULL);
    if (mdl) {
        MmProbeAndLockPages(mdl, KernelMode, IoModifyAccess);
        PVOID mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
        if (mapped) {
            ULONG old;
            SIZE_T size = 12;
            ZwProtectVirtualMemory(NtCurrentProcess(), &target, &size, PAGE_EXECUTE_READWRITE, &old);
            RtlCopyMemory(mapped, jmp, 12);
            MmUnmapLockedPages(mapped, mdl);
        }
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
    }
}

NTSTATUS DriverEntry(PVOID pDriver, PVOID pReg) {
    DbgPrint("[V] GOD MODE KERNEL LOADED!\n");
    UNICODE_STRING n;
    RtlInitUnicodeString(&n, L"NtShutdownSystem");
    pNtShutdownSystem = MmGetSystemRoutineAddress(&n);
    RtlInitUnicodeString(&n, L"NtSetSystemInformation");
    pNtSetSystemInformation = MmGetSystemRoutineAddress(&n);
    if (pNtShutdownSystem) WriteJmp(pNtShutdownSystem, Hooked_NtShutdownSystem);
    if (pNtSetSystemInformation) WriteJmp(pNtSetSystemInformation, Hooked_NtSetSystemInformation);
    return STATUS_SUCCESS;
}
