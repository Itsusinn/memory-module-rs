/*
 * Memory DLL module registration, adapted from the module-list and base-address
 * registration approach in bb107/MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
 * See LICENSE-MMPP. No API or TLS hooks are installed.
 */
#include "module_registration.h"
#include <winternl.h>
#include <stddef.h>
#include <stdio.h>

// Private Windows 10/11 x64 layouts. Validate the live ntdll entry and both
// indexes before making any changes; an unsupported layout fails closed.
typedef struct TunBalancedNode {
    struct TunBalancedNode *Left;
    struct TunBalancedNode *Right;
    ULONG_PTR ParentValue;
} TunBalancedNode;

typedef struct {
    LIST_ENTRY modules;
    void *serviceTags;
    ULONG loadCount;
    ULONG loadWhileUnloadingCount;
    ULONG lowestLink;
    void *dependencies;
    void *incomingDependencies;
    LONG state;
    SINGLE_LIST_ENTRY condenseLink;
    ULONG preorderNumber;
} TunDdag;

typedef struct {
    LIST_ENTRY loadLinks;
    LIST_ENTRY memoryLinks;
    LIST_ENTRY initLinks;
    void *base;
    void *entryPoint;
    ULONG imageSize;
    UNICODE_STRING fullName;
    UNICODE_STRING baseName;
    ULONG flags;
    USHORT obsoleteLoadCount;
    USHORT tlsIndex;
    LIST_ENTRY hashLinks;
    ULONG timestamp;
    void *activationContext;
    void *lock;
    TunDdag *ddag;
    LIST_ENTRY nodeModuleLink;
    void *loadContext;
    void *parentBase;
    void *switchBackContext;
    TunBalancedNode baseIndexNode;
    TunBalancedNode mappingIndexNode;
    ULONG_PTR originalBase;
    LARGE_INTEGER loadTime;
    ULONG baseNameHash;
    ULONG loadReason;
    ULONG implicitPathOptions;
    ULONG referenceCount;
    ULONG dependentLoadFlags;
    UCHAR signingLevel;
    ULONG checksum;
    void *activePatchBase;
    ULONG hotPatchState;
} TunLdrEntry;

typedef struct {
    ULONG length;
    BOOLEAN initialized;
    void *ssHandle;
    LIST_ENTRY loadList;
    LIST_ENTRY memoryList;
    LIST_ENTRY initList;
} TunLdrData;

typedef struct {
    TunBalancedNode * root;
    TunBalancedNode * minimum;
} TunRbTree;

typedef struct {
    void *exceptions;
    void *base;
    ULONG imageSize;
    ULONG exceptionSize;
} TunImageEntry;

typedef struct {
    ULONG count;
    ULONG capacity;
    ULONG epoch;
    ULONG overflow;
    TunImageEntry entries[512];
} TunImageTable;

typedef NTSTATUS (NTAPI *LockLoader)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS (NTAPI *UnlockLoader)(ULONG, ULONG_PTR);
typedef void (NTAPI *InsertRbNode)(TunRbTree *, TunBalancedNode *, BOOLEAN, TunBalancedNode *);
typedef void (NTAPI *RemoveRbNode)(TunRbTree *, TunBalancedNode *);
typedef NTSTATUS (NTAPI *HashName)(const UNICODE_STRING *, BOOLEAN, ULONG, ULONG *);

typedef struct {
    TunLdrEntry entry;
    TunDdag ddag;
    TunRbTree *tree;
    UnlockLoader unlock;
    LockLoader lockLoader;
    RemoveRbNode removeNode;
    TunImageTable *images;
    SRWLOCK *imageLock;
    WCHAR name[256];
    WCHAR fullName[32768];
} TunRegistration;

C_ASSERT(offsetof(TunLdrEntry, base) == 0x30);
C_ASSERT(offsetof(TunLdrEntry, hashLinks) == 0x70);
C_ASSERT(offsetof(TunLdrEntry, ddag) == 0x98);
C_ASSERT(offsetof(TunLdrEntry, baseIndexNode) == 0xc8);
C_ASSERT(offsetof(TunLdrEntry, baseNameHash) == 0x108);
C_ASSERT(offsetof(TunLdrEntry, referenceCount) == 0x114);
C_ASSERT(offsetof(TunLdrEntry, checksum) == 0x120);
C_ASSERT(offsetof(TunDdag, state) == 0x38);
C_ASSERT(sizeof(TunImageEntry) == 24);

static void AppendList(LIST_ENTRY *head, LIST_ENTRY *entry)
{
    entry->Blink = head->Blink;
    entry->Flink = head;
    head->Blink->Flink = entry;
    head->Blink = entry;
}

static void RemoveList(LIST_ENTRY *entry)
{
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
}

static BOOL Inside(const void *address, const void *base, SIZE_T size, SIZE_T needed)
{
    return (ULONG_PTR)address >= (ULONG_PTR)base && needed <= size &&
        (ULONG_PTR)address - (ULONG_PTR)base <= size - needed;
}

static TunLdrEntry *FindEntry(TunLdrData *ldr, void *base)
{
    LIST_ENTRY *link;
    ULONG count = 0;
    for (link = ldr->loadList.Flink; link != &ldr->loadList && count++ < 4096; link = link->Flink) {
        TunLdrEntry *entry = CONTAINING_RECORD(link, TunLdrEntry, loadLinks);
        if (entry->base == base) return entry;
    }
    return NULL;
}

// Discover the tree from ntdll's already registered node, as MMPP does.
// Only accept a unique .data candidate with a valid minimum and lookup path.
static TunRbTree *FindTree(void *data, SIZE_T size, TunLdrEntry *ntdll)
{
    TunBalancedNode *root = &ntdll->baseIndexNode, *node, *minimum;
    TunRbTree *found = NULL;
    ULONG depth = 0;
    SIZE_T offset;
    while ((root->ParentValue & ~(ULONG_PTR)7) != 0) {
        if (++depth > 128) return NULL;
        root = (TunBalancedNode *)(root->ParentValue & ~(ULONG_PTR)7);
    }
    minimum = root;
    for (depth = 0; minimum->Left != NULL; ++depth) {
        if (depth > 128) return NULL;
        minimum = minimum->Left;
    }
    for (offset = 0; offset + sizeof(TunRbTree) <= size; offset += sizeof(void *)) {
        TunRbTree *candidate = (TunRbTree *)((BYTE *)data + offset);
        if (candidate->root != root || candidate->minimum != minimum) continue;
        node = root;
        for (depth = 0; node != NULL && depth < 128; ++depth) {
            TunLdrEntry *entry = CONTAINING_RECORD(node, TunLdrEntry, baseIndexNode);
            if (entry == ntdll) break;
            node = (ULONG_PTR)ntdll->base < (ULONG_PTR)entry->base ? node->Left : node->Right;
        }
        if (node != &ntdll->baseIndexNode || found != NULL) return NULL;
        found = candidate;
    }
    return found;
}

static BOOL ValidHashTable(LIST_ENTRY *table, TunLdrData *ldr, HashName hash)
{
    ULONG bucket;
    for (bucket = 0; bucket < 32; ++bucket) {
        LIST_ENTRY *head = &table[bucket], *link, *previous = head;
        ULONG count = 0;
        for (link = head->Flink; link != head; link = link->Flink) {
            TunLdrEntry *entry = CONTAINING_RECORD(link, TunLdrEntry, hashLinks);
            ULONG value;
            if (++count > 4096 || link->Blink != previous || FindEntry(ldr, entry->base) != entry ||
                hash(&entry->baseName, TRUE, 0, &value) < 0 || (value & 31) != bucket) return FALSE;
            previous = link;
        }
        if (head->Blink != previous) return FALSE;
    }
    return TRUE;
}

static LIST_ENTRY *FindHashTable(void *data, SIZE_T size, TunLdrData *ldr, HashName hash)
{
    LIST_ENTRY *link;
    ULONG count = 0;
    for (link = ldr->initList.Flink; link != &ldr->initList && count++ < 4096; link = link->Flink) {
        TunLdrEntry *entry = CONTAINING_RECORD(link, TunLdrEntry, initLinks);
        LIST_ENTRY *bucket = entry->hashLinks.Flink;
        ULONG value;
        if (!Inside(bucket, data, size, sizeof(*bucket)) || bucket->Flink != &entry->hashLinks ||
            hash(&entry->baseName, TRUE, 0, &value) < 0) continue;
        {
            LIST_ENTRY *table = (LIST_ENTRY *)((BYTE *)bucket - (value & 31) * sizeof(*bucket));
            if (Inside(table, data, size, 32 * sizeof(*table)) && ValidHashTable(table, ldr, hash)) return table;
        }
    }
    return NULL;
}

static TunImageTable *FindImageTable(HMODULE ntdll, PIMAGE_NT_HEADERS headers)
{
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(headers);
    IMAGE_DATA_DIRECTORY exceptions = headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    TunImageEntry expected = { (BYTE *)ntdll + exceptions.VirtualAddress, ntdll,
        headers->OptionalHeader.SizeOfImage, exceptions.Size };
    TunImageTable *found = NULL;
    WORD i;
    for (i = 0; i < headers->FileHeader.NumberOfSections; ++i, ++section) {
        SIZE_T offset;
        BYTE *data = (BYTE *)ntdll + section->VirtualAddress;
        if (memcmp(section->Name, ".mrdata\0", 8) != 0) continue;
        for (offset = 0; offset + sizeof(TunImageTable) <= section->Misc.VirtualSize; offset += sizeof(void *)) {
            TunImageTable *candidate = (TunImageTable *)(data + offset);
            ULONG j;
            if (candidate->capacity != 512 || candidate->count == 0 || candidate->count >= 512 ||
                candidate->overflow != 0 || memcmp(&candidate->entries[0], &expected, sizeof(expected)) != 0) continue;
            for (j = 1; j < candidate->count; ++j) {
                TunImageEntry *item = &candidate->entries[j];
                PIMAGE_NT_HEADERS image;
                if (item->base == NULL || ((PIMAGE_DOS_HEADER)item->base)->e_magic != IMAGE_DOS_SIGNATURE) break;
                image = (PIMAGE_NT_HEADERS)((BYTE *)item->base + ((PIMAGE_DOS_HEADER)item->base)->e_lfanew);
                if (image->Signature != IMAGE_NT_SIGNATURE || image->OptionalHeader.SizeOfImage != item->imageSize ||
                    (j > 1 && (ULONG_PTR)candidate->entries[j - 1].base >= (ULONG_PTR)item->base)) break;
            }
            if (j != candidate->count || found != NULL) return NULL;
            found = candidate;
        }
    }
    return found;
}

// The native image-table readers take a private SRW lock independently of the
// loader lock. Resolve that lock from the live RtlPcToFileHeader lookup path,
// requiring both a reference to our validated table and a matching lock use.
// Unknown instruction layouts are rejected before any loader state is changed.
static BOOL UnwindChainsTo(HMODULE image, PIMAGE_NT_HEADERS headers, PRUNTIME_FUNCTION function, DWORD begin)
{
    ULONG depth;
    for (depth = 0; depth < 16; ++depth) {
        BYTE *unwind = (BYTE *)image + function->UnwindData;
        SIZE_T parentOffset;
        if (!Inside(unwind, image, headers->OptionalHeader.SizeOfImage, 4) || (unwind[0] & 0x20) == 0) return FALSE;
        parentOffset = 4 + 2 * (((SIZE_T)unwind[2] + 1) & ~(SIZE_T)1);
        function = (PRUNTIME_FUNCTION)(unwind + parentOffset);
        if (!Inside(function, image, headers->OptionalHeader.SizeOfImage, sizeof(*function))) return FALSE;
        if (function->BeginAddress == begin) return TRUE;
    }
    return FALSE;
}

static SIZE_T FunctionSpan(HMODULE image, PIMAGE_NT_HEADERS headers, BYTE *code, SIZE_T limit)
{
    DWORD64 imageBase;
    PRUNTIME_FUNCTION function = RtlLookupFunctionEntry((DWORD64)code, &imageBase, NULL);
    DWORD first, end;
    if (function == NULL || imageBase != (DWORD64)image) return 0;
    first = function->BeginAddress;
    end = function->EndAddress;
    // Optimized Windows 10 builds split the lookup's prologue and body into
    // adjacent chained-unwind fragments. They remain one logical function.
    while ((SIZE_T)((BYTE *)image + end - code) < limit) {
        PRUNTIME_FUNCTION next = RtlLookupFunctionEntry((DWORD64)((BYTE *)image + end), &imageBase, NULL);
        if (next == NULL || next->BeginAddress != end || next->EndAddress <= end ||
            !UnwindChainsTo(image, headers, next, first)) break;
        end = next->EndAddress;
    }
    return min((SIZE_T)((BYTE *)image + end - code), limit);
}

static SRWLOCK *FindImageLock(HMODULE ntdll, PIMAGE_NT_HEADERS headers, TunImageTable *table)
{
    BYTE *wrapper = (BYTE *)GetProcAddress(ntdll, "RtlPcToFileHeader");
    BYTE *shared = (BYTE *)GetProcAddress(ntdll, "RtlAcquireSRWLockShared");
    SIZE_T length, i;
    SRWLOCK *found = NULL;
    length = FunctionSpan(ntdll, headers, wrapper, 256);
    for (i = 0; i + 5 <= length; ++i) {
        BYTE *lookup;
        SIZE_T lookupSize, j, firstTableReference = 0;
        if (wrapper[i] != 0xe8) continue;
        lookup = wrapper + i + 5 + *(LONG *)(wrapper + i + 1);
        if (!Inside(lookup, ntdll, headers->OptionalHeader.SizeOfImage, 512)) continue;
        lookupSize = FunctionSpan(ntdll, headers, lookup, 1024);
        // Locate a RIP-relative reference to the table header or entries.
        for (j = 0; j + 7 <= lookupSize; ++j) {
            BYTE *target;
            if ((lookup[j] & 0xf8) != 0x48 || (lookup[j + 2] & 0xc7) != 0x05) continue;
            if (lookup[j + 1] != 0x8b && lookup[j + 1] != 0x8d) continue;
            target = lookup + j + 7 + *(LONG *)(lookup + j + 3);
            if (Inside(target, table, sizeof(*table), 1)) { firstTableReference = j; break; }
        }
        if (firstTableReference == 0) continue;
        // Windows 10 can acquire and release the same RIP-relative lock
        // entirely inline, without first loading its address into a register.
        for (j = 0; j + 9 <= firstTableReference; ++j) {
            BYTE *target;
            SIZE_T k;
            WORD sectionIndex;
            BOOL writableData = FALSE;
            PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(headers);
            if (lookup[j] != 0xf0 || (lookup[j + 1] & 0xf8) != 0x48 ||
                lookup[j + 2] != 0x0f || lookup[j + 3] != 0xb1 || (lookup[j + 4] & 0xc7) != 0x05) continue;
            target = lookup + j + 9 + *(LONG *)(lookup + j + 5);
            if (((ULONG_PTR)target & 7) != 0) continue;
            for (sectionIndex = 0; sectionIndex < headers->FileHeader.NumberOfSections; ++sectionIndex, ++section) {
                if (memcmp(section->Name, ".data\0\0\0", 8) == 0 &&
                    (section->Characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
                    Inside(target, (BYTE *)ntdll + section->VirtualAddress, section->Misc.VirtualSize, sizeof(SRWLOCK))) {
                    writableData = TRUE;
                }
            }
            if (!writableData) continue;
            for (k = firstTableReference; k + 9 <= lookupSize; ++k) {
                if (lookup[k] == 0xf0 && (lookup[k + 1] & 0xf8) == 0x48 && lookup[k + 2] == 0x0f &&
                    lookup[k + 3] == 0xb1 && (lookup[k + 4] & 0xc7) == 0x05 &&
                    lookup + k + 9 + *(LONG *)(lookup + k + 5) == target) {
                    if (found != NULL && found != (SRWLOCK *)target) return NULL;
                    found = (SRWLOCK *)target;
                    break;
                }
            }
        }
        for (j = 0; j + 7 <= firstTableReference; ++j) {
            BYTE *target;
            SIZE_T k;
            BOOL used = FALSE;
            if ((lookup[j] & 0xf8) != 0x48 || lookup[j + 1] != 0x8d || (lookup[j + 2] & 0xc7) != 0x05) continue;
            target = lookup + j + 7 + *(LONG *)(lookup + j + 3);
            if (!Inside(target, ntdll, headers->OptionalHeader.SizeOfImage, sizeof(SRWLOCK)) ||
                ((ULONG_PTR)target & 7) != 0 || Inside(target, table, sizeof(*table), 1)) continue;
            for (k = j + 7; k + 9 <= firstTableReference; ++k) {
                // Inlined shared acquire: lock cmpxchg qword ptr [rip+disp], reg.
                if (lookup[k] == 0xf0 && lookup[k + 1] == 0x48 && lookup[k + 2] == 0x0f &&
                    lookup[k + 3] == 0xb1 && (lookup[k + 4] & 0xc7) == 0x05 &&
                    lookup + k + 9 + *(LONG *)(lookup + k + 5) == target) used = TRUE;
                // Non-inlined shared acquire, with the lock loaded into rcx.
                if (lookup[j] == 0x48 && lookup[j + 2] == 0x0d && k - j <= 32 &&
                    lookup[k] == 0xe8 && lookup + k + 5 + *(LONG *)(lookup + k + 1) == shared) used = TRUE;
            }
            if (used) {
                if (found != NULL && found != (SRWLOCK *)target) return NULL;
                found = (SRWLOCK *)target;
            }
        }
    }
    return found;
}

static BOOL ChangeImageTable(TunRegistration *registration, BOOL insert)
{
    TunImageTable *table = registration->images;
    DWORD oldProtect, ignored;
    ULONG index, previousCount;
    TunImageEntry item;
    AcquireSRWLockExclusive(registration->imageLock);
    previousCount = table->count;
    if (insert && previousCount >= table->capacity) {
        ReleaseSRWLockExclusive(registration->imageLock);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (index = 1; index < previousCount; ++index) {
        if ((ULONG_PTR)table->entries[index].base >= (ULONG_PTR)registration->entry.base) break;
    }
    if (!insert && (index == previousCount || table->entries[index].base != registration->entry.base)) {
        ReleaseSRWLockExclusive(registration->imageLock);
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (!VirtualProtect(table, sizeof(*table), PAGE_READWRITE, &oldProtect)) {
        ReleaseSRWLockExclusive(registration->imageLock);
        return FALSE;
    }
    if (insert) {
        PIMAGE_NT_HEADERS headers = (PIMAGE_NT_HEADERS)((BYTE *)registration->entry.base +
            ((PIMAGE_DOS_HEADER)registration->entry.base)->e_lfanew);
        IMAGE_DATA_DIRECTORY exceptions = headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        item.base = registration->entry.base;
        item.imageSize = registration->entry.imageSize;
        item.exceptions = (BYTE *)item.base + exceptions.VirtualAddress;
        item.exceptionSize = exceptions.Size;
        memmove(&table->entries[index + 1], &table->entries[index], (previousCount - index) * sizeof(item));
        table->entries[index] = item;
        table->count++;
    } else {
        item = table->entries[index];
        memmove(&table->entries[index], &table->entries[index + 1], (previousCount - index - 1) * sizeof(item));
        table->count--;
    }
    table->epoch++;
    if (!VirtualProtect(table, sizeof(*table), oldProtect, &ignored)) {
        DWORD error = GetLastError();
        // Roll back while the native reader lock is still held.
        if (insert) {
            memmove(&table->entries[index], &table->entries[index + 1], (previousCount - index) * sizeof(item));
        } else {
            memmove(&table->entries[index + 1], &table->entries[index], (previousCount - index - 1) * sizeof(item));
            table->entries[index] = item;
        }
        table->count = previousCount;
        table->epoch++;
        VirtualProtect(table, sizeof(*table), oldProtect, &ignored);
        ReleaseSRWLockExclusive(registration->imageLock);
        SetLastError(error);
        return FALSE;
    }
    ReleaseSRWLockExclusive(registration->imageLock);
    return TRUE;
}

static BOOL DiscoverIndexes(HMODULE ntdll, TunLdrData *ldr, HashName hash,
    TunRbTree **tree, LIST_ENTRY **hashTable)
{
    TunLdrEntry *entry = FindEntry(ldr, ntdll);
    PIMAGE_NT_HEADERS headers;
    PIMAGE_SECTION_HEADER section;
    ULONG nameHash;
    WORD i;
    if (entry == NULL) return FALSE;
    headers = (PIMAGE_NT_HEADERS)((BYTE *)ntdll + ((PIMAGE_DOS_HEADER)ntdll)->e_lfanew);
    if (entry->imageSize != headers->OptionalHeader.SizeOfImage ||
        hash(&entry->baseName, TRUE, 0, &nameHash) < 0 || entry->baseNameHash != nameHash) return FALSE;
    section = IMAGE_FIRST_SECTION(headers);
    for (i = 0; i < headers->FileHeader.NumberOfSections; ++i, ++section) {
        if (memcmp(section->Name, ".data\0\0\0", 8) == 0 &&
            (section->Characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
            void *data = (BYTE *)ntdll + section->VirtualAddress;
            SIZE_T size = section->Misc.VirtualSize;
            *tree = FindTree(data, size, entry);
            *hashTable = FindHashTable(data, size, ldr, hash);
            return *tree != NULL && *hashTable != NULL;
        }
    }
    return FALSE;
}

void *MemoryRegisterModule(void *base, PIMAGE_NT_HEADERS headers, LPCWSTR name)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    typedef NTSTATUS (NTAPI *GetVersion)(OSVERSIONINFOW *);
    GetVersion version;
    OSVERSIONINFOW os = { sizeof(os) };
    LockLoader lockLoader;
    UnlockLoader unlock;
    InsertRbNode insert;
    RemoveRbNode remove;
    HashName hash;
    TunRegistration *registration;
    TunLdrData *ldr;
    TunRbTree *tree = NULL;
    LIST_ENTRY *hashTable = NULL;
    TunBalancedNode *parent, *node;
    ULONG disposition;
    ULONG_PTR cookie;
    BOOLEAN right = FALSE;
    BOOL compatible = FALSE;
    PIMAGE_NT_HEADERS ntdllHeaders;
    WCHAR virtualPath[320];
    DWORD pathLength;

    if (ntdll == NULL) return NULL;
    version = (GetVersion)GetProcAddress(ntdll, "RtlGetVersion");
    lockLoader = (LockLoader)GetProcAddress(ntdll, "LdrLockLoaderLock");
    unlock = (UnlockLoader)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    insert = (InsertRbNode)GetProcAddress(ntdll, "RtlRbInsertNodeEx");
    remove = (RemoveRbNode)GetProcAddress(ntdll, "RtlRbRemoveNode");
    hash = (HashName)GetProcAddress(ntdll, "RtlHashUnicodeString");
    if (version == NULL || lockLoader == NULL || unlock == NULL || insert == NULL ||
        remove == NULL || hash == NULL || version(&os) < 0 || os.dwMajorVersion != 10) {
        SetLastError(ERROR_NOT_SUPPORTED);
        return NULL;
    }
    registration = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*registration));
    if (registration == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    if (lockLoader(0, &disposition, &cookie) < 0) {
        HeapFree(GetProcessHeap(), 0, registration);
        SetLastError(ERROR_LOCK_FAILED);
        return NULL;
    }
    ldr = (TunLdrData *)NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;
    ntdllHeaders = (PIMAGE_NT_HEADERS)((BYTE *)ntdll + ((PIMAGE_DOS_HEADER)ntdll)->e_lfanew);
    // Fault containment is limited to read-only layout discovery. Never try to
    // recover and continue after a partially mutated loader structure.
    __try {
        compatible = DiscoverIndexes(ntdll, ldr, hash, &tree, &hashTable);
        registration->images = FindImageTable(ntdll, ntdllHeaders);
        if (registration->images != NULL) {
            registration->imageLock = FindImageLock(ntdll, ntdllHeaders, registration->images);
        }
        compatible = compatible && registration->images != NULL && registration->imageLock != NULL;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        compatible = FALSE;
    }
    if (!compatible) {
        unlock(0, cookie);
        HeapFree(GetProcessHeap(), 0, registration);
        SetLastError(ERROR_NOT_SUPPORTED);
        return NULL;
    }
    registration->tree = tree;
    registration->lockLoader = lockLoader;
    registration->unlock = unlock;
    registration->removeNode = remove;
    swprintf_s(registration->name, ARRAYSIZE(registration->name), L"%s-%p.dll", name, base);
    swprintf_s(virtualPath, ARRAYSIZE(virtualPath), L"\\Memory\\%s", registration->name);
    pathLength = GetFullPathNameW(virtualPath, ARRAYSIZE(registration->fullName), registration->fullName, NULL);
    if (pathLength == 0 || pathLength >= ARRAYSIZE(registration->fullName)) {
        unlock(0, cookie);
        HeapFree(GetProcessHeap(), 0, registration);
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return NULL;
    }
    registration->entry.base = base;
    registration->entry.entryPoint = headers->OptionalHeader.AddressOfEntryPoint ? (BYTE *)base + headers->OptionalHeader.AddressOfEntryPoint : NULL;
    registration->entry.imageSize = headers->OptionalHeader.SizeOfImage;
    registration->entry.fullName.Buffer = registration->fullName;
    registration->entry.fullName.Length = (USHORT)(wcslen(registration->fullName) * sizeof(WCHAR));
    registration->entry.fullName.MaximumLength = registration->entry.fullName.Length + sizeof(WCHAR);
    registration->entry.baseName.Buffer = registration->name;
    registration->entry.baseName.Length = (USHORT)(wcslen(registration->name) * sizeof(WCHAR));
    registration->entry.baseName.MaximumLength = registration->entry.baseName.Length + sizeof(WCHAR);
    // ImageDll, InLegacyLists, InIndexes, EntryProcessed, DontCallForThreads.
    // Thread notifications and static TLS allocation are outside this loader.
    registration->entry.flags = 0x4 | 0x40 | 0x80 | 0x4000 | 0x40000;
    registration->entry.obsoleteLoadCount = 1;
    registration->entry.referenceCount = 1;
    registration->entry.timestamp = headers->FileHeader.TimeDateStamp;
    registration->entry.originalBase = headers->OptionalHeader.ImageBase;
    registration->entry.checksum = headers->OptionalHeader.CheckSum;
    registration->entry.loadReason = 4; // LoadReasonDynamicLoad.
    GetSystemTimeAsFileTime((FILETIME *)&registration->entry.loadTime);
    hash(&registration->entry.baseName, TRUE, 0, &registration->entry.baseNameHash);
    registration->ddag.loadCount = 1;
    registration->ddag.state = 9; // LdrModulesReadyToRun.
    registration->ddag.modules.Flink = registration->ddag.modules.Blink = &registration->entry.nodeModuleLink;
    registration->entry.nodeModuleLink.Flink = registration->entry.nodeModuleLink.Blink = &registration->ddag.modules;
    registration->entry.ddag = &registration->ddag;

    if (!ChangeImageTable(registration, TRUE)) {
        DWORD error = GetLastError();
        unlock(0, cookie);
        HeapFree(GetProcessHeap(), 0, registration);
        SetLastError(error);
        return NULL;
    }
    registration->entry.flags |= 0x200; // InExceptionTable.

    parent = NULL;
    node = tree->root;
    while (node != NULL) {
        TunLdrEntry *entry = CONTAINING_RECORD(node, TunLdrEntry, baseIndexNode);
        parent = node;
        right = (ULONG_PTR)base > (ULONG_PTR)entry->base;
        node = right ? node->Right : node->Left;
    }
    insert(tree, parent, right, &registration->entry.baseIndexNode);
    AppendList(&hashTable[registration->entry.baseNameHash & 31], &registration->entry.hashLinks);
    AppendList(&ldr->loadList, &registration->entry.loadLinks);
    AppendList(&ldr->memoryList, &registration->entry.memoryLinks);
    AppendList(&ldr->initList, &registration->entry.initLinks);
    unlock(0, cookie);
    return registration;
}

void MemoryModuleInitialized(void *value)
{
    TunRegistration *registration = value;
    ULONG disposition;
    ULONG_PTR cookie;
    if (registration != NULL && registration->lockLoader(0, &disposition, &cookie) >= 0) {
        registration->entry.flags |= 0x80000; // ProcessAttachCalled.
        registration->unlock(0, cookie);
    }
}

BOOL MemoryUnregisterModule(void *value)
{
    TunRegistration *registration = value;
    ULONG disposition;
    ULONG_PTR cookie;
    if (registration == NULL) return TRUE;
    if (registration->lockLoader(0, &disposition, &cookie) < 0) {
        SetLastError(ERROR_LOCK_FAILED);
        return FALSE;
    }
    if (!ChangeImageTable(registration, FALSE)) {
        registration->unlock(0, cookie);
        return FALSE;
    }
    registration->removeNode(registration->tree, &registration->entry.baseIndexNode);
    RemoveList(&registration->entry.hashLinks);
    RemoveList(&registration->entry.loadLinks);
    RemoveList(&registration->entry.memoryLinks);
    RemoveList(&registration->entry.initLinks);
    registration->unlock(0, cookie);
    HeapFree(GetProcessHeap(), 0, registration);
    return TRUE;
}
