#include <ntifs.h>
#include <ntddk.h>

// Alamat asli dari fungsi kernel
PVOID pNtShutdownSystem = NULL;
PVOID pNtSetSystemInformation = NULL;

// Fungsi hook untuk ngeblokir Shutdown
NTSTATUS Hooked_NtShutdownSystem(int Action) {
    DbgPrint("[V] Blocked NtShutdownSystem attempt!\n");
    return STATUS_ACCESS_DENIED; 
}

// Fungsi hook untuk ngeblokir Restart/Shutdown via SetSystemInformation
NTSTATUS Hooked_NtSetSystemInformation(int SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength) {
    // Class 94 = SystemShutdownInformation
    if (SystemInformationClass == 94) {
        DbgPrint("[V] Blocked NtSetSystemInformation (Shutdown) attempt!\n");
        return STATUS_ACCESS_DENIED;
    }
    // Panggil fungsi aslinya kalau bukan perintah shutdown
    typedef NTSTATUS(*t_NtSetSystemInformation)(int, PVOID, ULONG);
    return ((t_NtSetSystemInformation)pNtSetSystemInformation)(SystemInformationClass, SystemInformation, SystemInformationLength);
}

// Fungsi buat nge-patch awal memori fungsi (Inline Hooking)
VOID WriteJmp(PVOID target, PVOID dest) {
    BYTE jmp[12] = { 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0 };
    *(PVOID*)&jmp[2] = dest;

    PMDL pMdl = IoAllocateMdl(target, 12, FALSE, FALSE, NULL);
    if (pMdl) {
        MmProbeAndLockPages(pMdl, KernelMode, IoModifyAccess);
        PVOID mapped = MmMapLockedPagesSpecifyCache(pMdl, KernelMode, MmNonCached, NULL, FALSE, NormalPagePriority);
        if (mapped) {
            // Matikan proteksi read-only biar bisa ditulis
            DWORD oldProtect;
            ZwProtectVirtualMemory(NtCurrentProcess(), &target, (PSIZE_T)&(ULONG){12}, PAGE_EXECUTE_READWRITE, &oldProtect);
            RtlCopyMemory(mapped, jmp, 12);
            MmUnmapLockedPages(mapped, pMdl);
        }
        MmUnlockPages(pMdl);
        IoFreeMdl(pMdl);
    }
}

NTSTATUS DriverEntry(PVOID pDriverObject, PVOID pRegistryPath) {
    DbgPrint("[V] GOD MODE KERNEL DRIVER LOADED!\n");

    UNICODE_STRING funcName;
    
    // Cari alamat NtShutdownSystem
    RtlInitUnicodeString(&funcName, L"NtShutdownSystem");
    pNtShutdownSystem = MmGetSystemRoutineAddress(&funcName);
    
    // Cari alamat NtSetSystemInformation
    RtlInitUnicodeString(&funcName, L"NtSetSystemInformation");
    pNtSetSystemInformation = MmGetSystemRoutineAddress(&funcName);

    if (pNtShutdownSystem) WriteJmp(pNtShutdownSystem, Hooked_NtShutdownSystem);
    if (pNtSetSystemInformation) WriteJmp(pNtSetSystemInformation, Hooked_NtSetSystemInformation);

    return STATUS_SUCCESS;
}
