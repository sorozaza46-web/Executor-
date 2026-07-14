#include <iostream>
#include <windows.h>
#include <TlHelp32.h>
#include <string>
#include <commdlg.h> 
#include <fstream>

#pragma comment(lib, "User32.lib")
#pragma comment(lib, "Comdlg32.lib")

// =======================================================================
// JUNK CODE MAKROLARI (Çalışma mantığını etkilemez, imzayı değiştirir)
// =======================================================================
#define INSERT_JUNK_1() { \
    volatile int x1 = 0x5C3; volatile int x2 = 0x2A1; \
    for (int i = 0; i < 2; i++) { x1 = (x1 + x2) ^ 0x3F; x2 = (x2 - x1) * 2; } \
}

#define INSERT_JUNK_2() { \
    volatile DWORD y1 = 0xFE; volatile DWORD y2 = 0x12; \
    if ((y1 * y2) == 0) { y1 = 0xAA; } else { y2 = y1 + 0xCC; } \
}

// Basit XOR Şifre Çözücü
void XorString(char* data, size_t size, char key) {
    for (size_t i = 0; i < size; i++) {
        data[i] ^= key;
    }
}

struct MAPPING_DATA {
    PVOID pLoadLibraryA;
    PVOID pGetProcAddress;
    PVOID pBaseAddress;
};

typedef HANDLE(WINAPI* t_OpenProcess)(DWORD, BOOL, DWORD);
typedef LPVOID(WINAPI* t_VirtualAllocEx)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL(WINAPI* t_WriteProcessMemory)(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*);
typedef BOOL(WINAPI* t_VirtualProtectEx)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
typedef HANDLE(WINAPI* t_CreateRemoteThread)(HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef BOOL(WINAPI* t_VirtualFreeEx)(HANDLE, LPVOID, SIZE_T, DWORD);

#pragma optimize("", off)
// Shellcode'un bittiğini anlamak için içine özel bir imza (pattern) koyuyoruz
static DWORD WINAPI Shellcode(MAPPING_DATA* pData) {
    if (!pData) return 0;

    INSERT_JUNK_1();

    typedef HMODULE(WINAPI* tLoadLibraryA)(LPCSTR);
    typedef FARPROC(WINAPI* tGetProcAddress)(HMODULE, LPCSTR);
    typedef BOOL(WINAPI* tDllMain)(HINSTANCE, DWORD, LPVOID);

    tLoadLibraryA _LoadLibraryA = (tLoadLibraryA)pData->pLoadLibraryA;
    tGetProcAddress _GetProcAddress = (tGetProcAddress)pData->pGetProcAddress;

    PBYTE pBase = (PBYTE)pData->pBaseAddress;
    auto* pOpt = &((PIMAGE_NT_HEADERS)(pBase + ((PIMAGE_DOS_HEADER)pBase)->e_lfanew))->OptionalHeader;

    // 1. IAT Çözümlemesi
    auto* pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        while (pImportDesc->Name) {
            INSERT_JUNK_2();
            HMODULE hMod = _LoadLibraryA((LPCSTR)(pBase + pImportDesc->Name));
            if (!hMod) return 0;

            auto* pThunkRef = (PIMAGE_THUNK_DATA)(pBase + pImportDesc->FirstThunk);
            auto* pFuncRef = (PIMAGE_THUNK_DATA)(pBase + pImportDesc->OriginalFirstThunk);
            if (!pFuncRef) pFuncRef = pThunkRef;

            while (pFuncRef->u1.AddressOfData) {
                if (IMAGE_SNAP_BY_ORDINAL(pFuncRef->u1.Ordinal)) {
                    *(FARPROC*)&pThunkRef->u1.Function = _GetProcAddress(hMod, (LPCSTR)(pFuncRef->u1.Ordinal & 0xFFFF));
                } else {
                    auto* pImportByName = (PIMAGE_IMPORT_BY_NAME)(pBase + pFuncRef->u1.AddressOfData);
                    *(FARPROC*)&pThunkRef->u1.Function = _GetProcAddress(hMod, (LPCSTR)pImportByName->Name);
                }
                pThunkRef++;
                pFuncRef++;
            }
            pImportDesc++;
        }
    }

    // 2. Base Relocation
    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        auto* pReloc = (PIMAGE_BASE_RELOCATION)(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
        ULONGLONG delta = (ULONGLONG)((PBYTE)pBase - pOpt->ImageBase);

        while (pReloc->VirtualAddress) {
            UINT size = (pReloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            PWORD pRelativeInfo = (PWORD)(pReloc + 1);

            for (UINT i = 0; i < size; ++i) {
                int type = pRelativeInfo[i] >> 12;
                int offset = pRelativeInfo[i] & 0xFFF;

                if (type == IMAGE_REL_BASED_DIR64) {
                    ULONGLONG* pPatch = (ULONGLONG*)(pBase + pReloc->VirtualAddress + offset);
                    *pPatch += delta;
                }
            }
            pReloc = (PIMAGE_BASE_RELOCATION)((PBYTE)pReloc + pReloc->SizeOfBlock);
        }
    }

    // 3. Giriş Noktası Çağrısı
    if (pOpt->AddressOfEntryPoint) {
        tDllMain _DllMain = (tDllMain)(pBase + pOpt->AddressOfEntryPoint);
        return _DllMain((HINSTANCE)pBase, DLL_PROCESS_ATTACH, nullptr);
    }

    return 1;
}

// Shellcode sonunu işaretlemek için boş bir fonksiyon
__declspec(noinline) static void __stdcall ShellcodeEnd() {
    volatile int marker = 0xDEADC0DE; // Boyut hesaplaması için imza
}
#pragma optimize("", on)

DWORD IslemAdindanPidBul(const std::wstring& islemAdi) {
    DWORD pid = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (islemAdi == std::wstring(pe32.szExeFile)) {
                pid = pe32.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }
    CloseHandle(hSnapshot);
    return pid;
}

std::wstring DllSecmePenceresi() {
    OPENFILENAMEW ofn;
    wchar_t dosyaYolu[MAX_PATH] = L"";
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = NULL;
    ofn.lpstrFile = dosyaYolu;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"Dynamic Link Library (*.dll)\0*.dll\0";
    ofn.nFilterIndex = 1;
    // OFN_NOCHANGEDIR ekleyerek dosya seçildikten sonra konsolun çalışma dizininin değişmesini engelliyoruz
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;

    if (GetOpenFileNameW(&ofn)) return std::wstring(dosyaYolu);
    return L"";
}

int main() {
    SetConsoleTitleA("X64 Manual Mapper - Aktif");

    char k32[] = { 0x24, 0x22, 0x35, 0x29, 0x22, 0x23, 0x74, 0x75, 0x69, 0x23, 0x25, 0x25, 0x00 }; 
    XorString(k32, 12, 0x47);
    HMODULE hKernel32 = GetModuleHandleA(k32);

    char sOpenProcess[] = { 0x20, 0x1F, 0x0A, 0x01, 0x3F, 0x1D, 0x00, 0x0C, 0x0A, 0x1C, 0x1C, 0x00 }; 
    char sVirtualAllocEx[] = { 0x3F, 0x20, 0x3B, 0x3D, 0x3C, 0x28, 0x25, 0x08, 0x25, 0x25, 0x26, 0x2E, 0x31, 0x00 }; 
    char sWriteProcessMemory[] = { 0x3E, 0x1B, 0x00, 0x1D, 0x0C, 0x39, 0x1B, 0x06, 0x0A, 0x0C, 0x1A, 0x1A, 0x24, 0x0C, 0x04, 0x06, 0x1B, 0x10, 0x00 }; 
    char sVirtualProtectEx[] = { 0x3F, 0x20, 0x3B, 0x3D, 0x3C, 0x28, 0x25, 0x39, 0x3B, 0x26, 0x3D, 0x2C, 0x2D, 0x0E, 0x31, 0x00 }; 
    char sCreateRemoteThread[] = { 0x24, 0x35, 0x22, 0x26, 0x33, 0x22, 0x15, 0x22, 0x2A, 0x28, 0x33, 0x22, 0x13, 0x2F, 0x35, 0x22, 0x26, 0x23, 0x00 }; 
    char sVirtualFreeEx[] = { 0x3F, 0x20, 0x3B, 0x3D, 0x3C, 0x28, 0x25, 0x2F, 0x3B, 0x22, 0x22, 0x0E, 0x31, 0x00 }; 

    XorString(sOpenProcess, 11, 0x6F);
    XorString(sVirtualAllocEx, 13, 0x47);
    XorString(sWriteProcessMemory, 18, 0x79);
    XorString(sVirtualProtectEx, 15, 0x47);
    XorString(sCreateRemoteThread, 18, 0x47);
    XorString(sVirtualFreeEx, 13, 0x47);

    t_OpenProcess DinamikOpenProcess = (t_OpenProcess)GetProcAddress(hKernel32, sOpenProcess);
    t_VirtualAllocEx DinamikVirtualAllocEx = (t_VirtualAllocEx)GetProcAddress(hKernel32, sVirtualAllocEx);
    t_WriteProcessMemory DinamikWriteProcessMemory = (t_WriteProcessMemory)GetProcAddress(hKernel32, sWriteProcessMemory);
    t_VirtualProtectEx DinamikVirtualProtectEx = (t_VirtualProtectEx)GetProcAddress(hKernel32, sVirtualProtectEx);
    t_CreateRemoteThread DinamikCreateRemoteThread = (t_CreateRemoteThread)GetProcAddress(hKernel32, sCreateRemoteThread);
    t_VirtualFreeEx DinamikVirtualFreeEx = (t_VirtualFreeEx)GetProcAddress(hKernel32, sVirtualFreeEx);

    std::wstring dllYolu = DllSecmePenceresi();
    if (dllYolu.empty()) {
        std::cout << "[-] DLL secilmedi.\n";
        system("pause");
        return 0;
    }

    std::wstring hedefIslem;
    std::cout << "Hedef exe adini girin (ornek.exe): ";
    std::getline(std::wcin, hedefIslem);

    INSERT_JUNK_1();

    std::wcout << L"[+] " << hedefIslem << L" bekleniyor...\n";
    DWORD targetPID = 0;
    while (targetPID == 0) {
        targetPID = IslemAdindanPidBul(hedefIslem);
        Sleep(300);
    }
    std::cout << "[+] Hedef islem bulundu. PID: " << targetPID << "\n";

    std::ifstream file(dllYolu, std::ios::binary | std::ios::ate);
    if (file.fail()) {
        std::cout << "[-] Dosya okunamadi.\n";
        system("pause");
        return 0;
    }

    auto fileSize = file.tellg();
    auto* pSrcData = new BYTE[(UINT_PTR)fileSize];
    file.seekg(0, std::ios::beg);
    file.read((char*)pSrcData, fileSize);
    file.close();

    INSERT_JUNK_2();

    auto* pDosHeader = (PIMAGE_DOS_HEADER)pSrcData;
    auto* pNtHeaders = (PIMAGE_NT_HEADERS)(pSrcData + pDosHeader->e_lfanew);

    HANDLE hProcess = DinamikOpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_CREATE_THREAD, FALSE, targetPID);
    if (!hProcess) {
        std::cout << "[-] Surece baglanilamadi. Lutfen yonetici olarak calistirin!\n";
        delete[] pSrcData;
        system("pause");
        return 0;
    }

    LPVOID pTargetBase = DinamikVirtualAllocEx(hProcess, nullptr, pNtHeaders->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pTargetBase) {
        std::cout << "[-] Hedef surecte bellek tahsis edilemedi.\n";
        CloseHandle(hProcess);
        delete[] pSrcData;
        system("pause");
        return 0;
    }
    
    DinamikWriteProcessMemory(hProcess, pTargetBase, pSrcData, pNtHeaders->OptionalHeader.SizeOfHeaders, nullptr);
    auto* pSectionHeader = IMAGE_FIRST_SECTION(pNtHeaders);
    for (UINT i = 0; i != pNtHeaders->FileHeader.NumberOfSections; ++i, ++pSectionHeader) {
        if (pSectionHeader->SizeOfRawData) {
            DinamikWriteProcessMemory(hProcess, (LPVOID)((PBYTE)pTargetBase + pSectionHeader->VirtualAddress), pSrcData + pSectionHeader->PointerToRawData, pSectionHeader->SizeOfRawData, nullptr);
        }
    }

    INSERT_JUNK_1();

    MAPPING_DATA data;
    data.pLoadLibraryA = (PVOID)GetProcAddress(hKernel32, "LoadLibraryA");
    data.pGetProcAddress = (PVOID)GetProcAddress(hKernel32, "GetProcAddress");
    data.pBaseAddress = pTargetBase;

    LPVOID pMappingDataTarget = DinamikVirtualAllocEx(hProcess, nullptr, sizeof(MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DinamikWriteProcessMemory(hProcess, pMappingDataTarget, &data, sizeof(MAPPING_DATA), nullptr);

    // GÜVENLİ BOYUT HESAPLAMA: Negatif veya çok büyük değerlerin önüne geçmek için sınır koyuyoruz
    size_t shellcodeSize = (size_t)((PBYTE)ShellcodeEnd - (PBYTE)Shellcode);
    if (shellcodeSize > 0x10000 || shellcodeSize <= 0) {
        shellcodeSize = 0x1000; // Varsayılan güvenli boyut (4KB)
    }

    LPVOID pShellcodeTarget = DinamikVirtualAllocEx(hProcess, nullptr, shellcodeSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pShellcodeTarget) {
        std::cout << "[-] Shellcode icin bellek tahsis edilemedi.\n";
        DinamikVirtualFreeEx(hProcess, pMappingDataTarget, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        delete[] pSrcData;
        system("pause");
        return 0;
    }

    DinamikWriteProcessMemory(hProcess, pShellcodeTarget, (LPCVOID)Shellcode, shellcodeSize, nullptr);

    DWORD oldProtect;
    DinamikVirtualProtectEx(hProcess, pTargetBase, pNtHeaders->OptionalHeader.SizeOfImage, PAGE_EXECUTE_READWRITE, &oldProtect);
    DinamikVirtualProtectEx(hProcess, pShellcodeTarget, shellcodeSize, PAGE_EXECUTE_READ, &oldProtect);

    INSERT_JUNK_2();

    HANDLE hThread = DinamikCreateRemoteThread(hProcess, nullptr, 0, (LPTHREAD_START_ROUTINE)pShellcodeTarget, pMappingDataTarget, 0, nullptr);
    if (!hThread) {
        std::cout << "[-] Is parcacigi (Thread) baslatilamadi.\n";
    } else {
        std::cout << "[+] Enjeksiyon basariyla tamamlandi!\n";
        std::cout << "[+] Konsol acik tutuluyor, DLL su an hedefte gorevini yerine getiriyor.\n";
        // Thread'in tamamlanmasını bekle ama konsolu kapatma
        WaitForSingleObject(hThread, INFINITE); 
        CloseHandle(hThread);
    }

    // Temizlik işlemleri
    DinamikVirtualFreeEx(hProcess, pMappingDataTarget, 0, MEM_RELEASE);
    DinamikVirtualFreeEx(hProcess, pShellcodeTarget, 0, MEM_RELEASE);
    CloseHandle(hProcess);
    delete[] pSrcData;

    std::cout << "\n[+] Islem sonlandi. Kapatmak icin bir tusa basin veya pencereyi kapatin...\n";
    system("pause"); 
    return 0;
}
