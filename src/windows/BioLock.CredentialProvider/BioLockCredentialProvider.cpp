#define WINVER 0x0A00
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000000
#define WIN32_LEAN_AND_MEAN
#define INITGUID
#include <windows.h>
#include <unknwn.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <shlwapi.h>
#include <cwchar>
#include <new>
#include <string>

// {7E9B4E21-3C4A-4B5E-9A1D-8F0C2D3E4B5A}
DEFINE_GUID(CLSID_BioLockCredentialProvider,
    0x7e9b4e21, 0x3c4a, 0x4b5e, 0x9a, 0x1d, 0x8f, 0x0c, 0x2d, 0x3e, 0x4b, 0x5a);

static const wchar_t* kProviderClsidStr = L"{7E9B4E21-3C4A-4B5E-9A1D-8F0C2D3E4B5A}";
static const wchar_t* kProviderName = L"BioLock Phone Unlock";
static const wchar_t* kLogonPipePath = L"\\\\.\\pipe\\BioLock.Logon.Pipe";

static LONG g_dllRefCount = 0;
static HINSTANCE g_hInstance = nullptr;

static void DllAddRef() { InterlockedIncrement(&g_dllRefCount); }
static void DllRelease() { InterlockedDecrement(&g_dllRefCount); }

static HRESULT AllocCoTaskString(const wchar_t* src, PWSTR* outStr) {
    if (!outStr) return E_INVALIDARG;
    *outStr = nullptr;
    if (!src) return S_OK;
    size_t len = wcslen(src) + 1;
    PWSTR buf = static_cast<PWSTR>(CoTaskMemAlloc(len * sizeof(wchar_t)));
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, src, len * sizeof(wchar_t));
    *outStr = buf;
    return S_OK;
}

static void InitUnicodeString(UNICODE_STRING* target, PWSTR buffer, USHORT byteLen) {
    target->Length = byteLen;
    target->MaximumLength = byteLen;
    target->Buffer = buffer;
}

static HRESULT PackKerbUnlockLogon(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const std::wstring& fullUsername,
    const std::wstring& password,
    BYTE** outRgb,
    ULONG* outSize) {

    std::wstring domain;
    std::wstring user = fullUsername;
    size_t slash = fullUsername.find(L'\\');
    if (slash != std::wstring::npos) {
        domain = fullUsername.substr(0, slash);
        user = fullUsername.substr(slash + 1);
        if (domain == L".") {
            wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = {};
            DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
            if (GetComputerNameW(compName, &compLen)) {
                domain = compName;
            }
        }
    } else if (fullUsername.find(L'@') == std::wstring::npos) {
        wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(compName, &compLen)) {
            domain = compName;
        }
    }

    USHORT domainBytes = static_cast<USHORT>(domain.size() * sizeof(wchar_t));
    USHORT userBytes = static_cast<USHORT>(user.size() * sizeof(wchar_t));
    USHORT passBytes = static_cast<USHORT>(password.size() * sizeof(wchar_t));

    DWORD totalSize = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + domainBytes + userBytes + passBytes;
    BYTE* buffer = static_cast<BYTE*>(CoTaskMemAlloc(totalSize));
    if (!buffer) return E_OUTOFMEMORY;
    ZeroMemory(buffer, totalSize);

    auto* unlock = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buffer);
    unlock->Logon.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION)
        ? KerbWorkstationUnlockLogon
        : KerbInteractiveLogon;
    unlock->LogonId.LowPart = 0;
    unlock->LogonId.HighPart = 0;

    BYTE* cursor = buffer + sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    if (domainBytes > 0) {
        memcpy(cursor, domain.data(), domainBytes);
        InitUnicodeString(&unlock->Logon.LogonDomainName, reinterpret_cast<PWSTR>(cursor), domainBytes);
        cursor += domainBytes;
    }
    if (userBytes > 0) {
        memcpy(cursor, user.data(), userBytes);
        InitUnicodeString(&unlock->Logon.UserName, reinterpret_cast<PWSTR>(cursor), userBytes);
        cursor += userBytes;
    }
    if (passBytes > 0) {
        memcpy(cursor, password.data(), passBytes);
        InitUnicodeString(&unlock->Logon.Password, reinterpret_cast<PWSTR>(cursor), passBytes);
    }

    // Relocate pointers to relative offsets from the start of the buffer as required by LSA/CredUI
    if (unlock->Logon.LogonDomainName.Buffer) {
        unlock->Logon.LogonDomainName.Buffer = reinterpret_cast<PWSTR>(
            reinterpret_cast<BYTE*>(unlock->Logon.LogonDomainName.Buffer) - buffer);
    }
    if (unlock->Logon.UserName.Buffer) {
        unlock->Logon.UserName.Buffer = reinterpret_cast<PWSTR>(
            reinterpret_cast<BYTE*>(unlock->Logon.UserName.Buffer) - buffer);
    }
    if (unlock->Logon.Password.Buffer) {
        unlock->Logon.Password.Buffer = reinterpret_cast<PWSTR>(
            reinterpret_cast<BYTE*>(unlock->Logon.Password.Buffer) - buffer);
    }

    *outRgb = buffer;
    *outSize = totalSize;
    return S_OK;
}

static HRESULT RetrieveNegotiateAuthPackage(ULONG* authPackage) {
    HANDLE lsaHandle = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&lsaHandle);
    if (status != 0) return HRESULT_FROM_NT(status);

    LSA_STRING pkgName;
    char name[] = "Negotiate";
    pkgName.Buffer = name;
    pkgName.Length = static_cast<USHORT>(strlen(name));
    pkgName.MaximumLength = pkgName.Length + 1;

    status = LsaLookupAuthenticationPackage(lsaHandle, &pkgName, authPackage);
    LsaDeregisterLogonProcess(lsaHandle);
    return (status == 0) ? S_OK : HRESULT_FROM_NT(status);
}

class CBioLockCredential final : public ICredentialProviderCredential2 {
public:
    CBioLockCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus)
        : _refCount(1), _cpus(cpus), _hasPending(false) {
        InitializeCriticalSection(&_cs);
        DllAddRef();
    }

    ~CBioLockCredential() {
        ClearCredentials();
        DeleteCriticalSection(&_cs);
        DllRelease();
    }

    void SetPendingCredentials(const std::wstring& user, const std::wstring& pass) {
        EnterCriticalSection(&_cs);
        _username = user;
        _password = pass;
        _hasPending = true;
        LeaveCriticalSection(&_cs);
    }

    void SetUserSid(const std::wstring& sid) {
        EnterCriticalSection(&_cs);
        _userSid = sid;
        LeaveCriticalSection(&_cs);
    }

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential || riid == IID_ICredentialProviderCredential2) {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_refCount); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG count = InterlockedDecrement(&_refCount);
        if (count == 0) delete this;
        return count;
    }

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents*) override { return S_OK; }
    IFACEMETHODIMP UnAdvise() override { return S_OK; }
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        EnterCriticalSection(&_cs);
        if (pbAutoLogon) *pbAutoLogon = _hasPending ? TRUE : FALSE;
        LeaveCriticalSection(&_cs);
        return S_OK;
    }
    IFACEMETHODIMP SetDeselected() override { return S_OK; }
    IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override {
        if (!pcpfs || !pcpfis) return E_INVALIDARG;
        *pcpfis = CPFIS_NONE;
        *pcpfs = (dwFieldID <= 1) ? CPFS_DISPLAY_IN_BOTH : CPFS_HIDDEN;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppsz) override {
        if (dwFieldID == 0) return AllocCoTaskString(L"BioLock Phone Unlock", ppsz);
        if (dwFieldID == 1) return AllocCoTaskString(L"Approve unlock in the BioLock Android app on Wi-Fi", ppsz);
        return E_INVALIDARG;
    }
    IFACEMETHODIMP GetBitmapValue(DWORD, HBITMAP*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, PCWSTR) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override {

        if (!pcpgsr || !pcpcs) return E_INVALIDARG;

        EnterCriticalSection(&_cs);
        bool ready = _hasPending && !_username.empty() && !_password.empty();
        std::wstring user = _username;
        std::wstring pass = _password;
        if (ready) {
            ClearCredentialsLocked();
        }
        LeaveCriticalSection(&_cs);

        if (!ready) {
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            if (ppszOptionalStatusText) {
                AllocCoTaskString(L"Tap 'Unlock PC' in the BioLock Android app to unlock.", ppszOptionalStatusText);
            }
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
            return S_OK;
        }

        ULONG authPkg = 0;
        HRESULT hr = RetrieveNegotiateAuthPackage(&authPkg);
        if (FAILED(hr)) {
            SecureZeroMemory(pass.data(), pass.size() * sizeof(wchar_t));
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            return hr;
        }

        BYTE* rgb = nullptr;
        ULONG cb = 0;
        hr = PackKerbUnlockLogon(_cpus, user, pass, &rgb, &cb);
        SecureZeroMemory(pass.data(), pass.size() * sizeof(wchar_t));

        if (FAILED(hr)) {
            *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
            return hr;
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->clsidCredentialProvider = CLSID_BioLockCredentialProvider;
        pcpcs->cbSerialization = cb;
        pcpcs->rgbSerialization = rgb;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        if (ppszOptionalStatusText) *ppszOptionalStatusText = nullptr;
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_SUCCESS;
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS, NTSTATUS, PWSTR*, CREDENTIAL_PROVIDER_STATUS_ICON*) override {
        return S_OK;
    }

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(PWSTR* ppszSid) override {
        EnterCriticalSection(&_cs);
        std::wstring sid = _userSid;
        LeaveCriticalSection(&_cs);
        if (sid.empty()) {
            *ppszSid = nullptr;
            return S_FALSE;
        }
        return AllocCoTaskString(sid.c_str(), ppszSid);
    }

private:
    void ClearCredentials() {
        EnterCriticalSection(&_cs);
        ClearCredentialsLocked();
        LeaveCriticalSection(&_cs);
    }

    void ClearCredentialsLocked() {
        if (!_password.empty()) {
            SecureZeroMemory(_password.data(), _password.size() * sizeof(wchar_t));
            _password.clear();
        }
        _username.clear();
        _hasPending = false;
    }

    LONG _refCount;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    CRITICAL_SECTION _cs;
    std::wstring _username;
    std::wstring _password;
    std::wstring _userSid;
    bool _hasPending;
};

class CBioLockProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray {
public:
    CBioLockProvider()
        : _refCount(1), _cpus(CPUS_INVALID), _events(nullptr), _adviseContext(0),
          _credential(nullptr), _stopEvent(nullptr), _pipeThread(nullptr) {
        DllAddRef();
    }

    ~CBioLockProvider() {
        StopPipeListener();
        if (_credential) _credential->Release();
        if (_events) _events->Release();
        DllRelease();
    }

    // IUnknown
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        if (riid == IID_ICredentialProviderSetUserArray) {
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_refCount); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG count = InterlockedDecrement(&_refCount);
        if (count == 0) delete this;
        return count;
    }

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        if (cpus == CPUS_LOGON || cpus == CPUS_UNLOCK_WORKSTATION) {
            _cpus = cpus;
            if (!_credential) {
                _credential = new (std::nothrow) CBioLockCredential(cpus);
            }
            return _credential ? S_OK : E_OUTOFMEMORY;
        }
        return E_NOTIMPL;
    }

    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override { return E_NOTIMPL; }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override {
        if (_events) _events->Release();
        _events = pcpe;
        if (_events) _events->AddRef();
        _adviseContext = upAdviseContext;
        StartPipeListener();
        return S_OK;
    }

    IFACEMETHODIMP UnAdvise() override {
        StopPipeListener();
        if (_events) {
            _events->Release();
            _events = nullptr;
        }
        _adviseContext = 0;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        if (!pdwCount) return E_INVALIDARG;
        *pdwCount = 2;
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (!ppcpfd || dwIndex > 1) return E_INVALIDARG;
        auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!desc) return E_OUTOFMEMORY;
        desc->dwFieldID = dwIndex;
        desc->cpft = (dwIndex == 0) ? CPFT_LARGE_TEXT : CPFT_SMALL_TEXT;
        desc->guidFieldType = GUID{};
        HRESULT hr = AllocCoTaskString(dwIndex == 0 ? L"Title" : L"Subtitle", &desc->pszLabel);
        if (FAILED(hr)) {
            CoTaskMemFree(desc);
            return hr;
        }
        *ppcpfd = desc;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_INVALIDARG;
        *pdwCount = _credential ? 1 : 0;
        *pdwDefault = 0;
        *pbAutoLogonWithDefault = TRUE;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override {
        if (!ppcpc || dwIndex != 0 || !_credential) return E_INVALIDARG;
        return _credential->QueryInterface(IID_ICredentialProviderCredential, reinterpret_cast<void**>(ppcpc));
    }

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override {
        if (!users || !_credential) return S_OK;
        DWORD count = 0;
        if (SUCCEEDED(users->GetCount(&count)) && count > 0) {
            ICredentialProviderUser* firstUser = nullptr;
            if (SUCCEEDED(users->GetAt(0, &firstUser)) && firstUser) {
                PWSTR sid = nullptr;
                if (SUCCEEDED(firstUser->GetSid(&sid)) && sid) {
                    _credential->SetUserSid(sid);
                    CoTaskMemFree(sid);
                }
                firstUser->Release();
            }
        }
        return S_OK;
    }

private:
    void StartPipeListener() {
        if (_pipeThread) return;
        _stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        _pipeThread = CreateThread(nullptr, 0, PipeThreadProc, this, 0, nullptr);
    }

    void StopPipeListener() {
        if (_stopEvent) SetEvent(_stopEvent);
        if (_pipeThread) {
            WaitForSingleObject(_pipeThread, 2000);
            CloseHandle(_pipeThread);
            _pipeThread = nullptr;
        }
        if (_stopEvent) {
            CloseHandle(_stopEvent);
            _stopEvent = nullptr;
        }
    }

    static DWORD WINAPI PipeThreadProc(LPVOID param) {
        static_cast<CBioLockProvider*>(param)->RunPipeLoop();
        return 0;
    }

    void RunPipeLoop() {
        while (WaitForSingleObject(_stopEvent, 0) == WAIT_TIMEOUT) {
            HANDLE pipe = CreateFileW(
                kLogonPipePath,
                GENERIC_READ,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                nullptr);

            if (pipe == INVALID_HANDLE_VALUE) {
                if (WaitForSingleObject(_stopEvent, 500) != WAIT_TIMEOUT) break;
                continue;
            }

            OVERLAPPED ov = {};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

            while (WaitForSingleObject(_stopEvent, 0) == WAIT_TIMEOUT) {
                DWORD byteLen = 0;
                if (!ReadExact(pipe, &byteLen, sizeof(byteLen), &ov) || byteLen == 0 || byteLen > 4096) {
                    break;
                }

                std::wstring buffer(byteLen / sizeof(wchar_t), L'\0');
                if (!ReadExact(pipe, buffer.data(), byteLen, &ov)) {
                    break;
                }

                size_t firstNull = buffer.find(L'\0');
                if (firstNull != std::wstring::npos) {
                    std::wstring user = buffer.substr(0, firstNull);
                    size_t secondNull = buffer.find(L'\0', firstNull + 1);
                    std::wstring pass = (secondNull != std::wstring::npos)
                        ? buffer.substr(firstNull + 1, secondNull - firstNull - 1)
                        : buffer.substr(firstNull + 1);

                    if (_credential && !user.empty() && !pass.empty()) {
                        _credential->SetPendingCredentials(user, pass);
                        if (_events) {
                            _events->CredentialsChanged(_adviseContext);
                        }
                    }

                    SecureZeroMemory(pass.data(), pass.size() * sizeof(wchar_t));
                }

                SecureZeroMemory(buffer.data(), buffer.size() * sizeof(wchar_t));
            }

            CloseHandle(ov.hEvent);
            CloseHandle(pipe);
        }
    }

    bool ReadExact(HANDLE pipe, void* dest, DWORD bytesToRead, OVERLAPPED* ov) {
        BYTE* cursor = static_cast<BYTE*>(dest);
        DWORD totalRead = 0;
        while (totalRead < bytesToRead) {
            ResetEvent(ov->hEvent);
            DWORD chunkRead = 0;
            BOOL ok = ReadFile(pipe, cursor + totalRead, bytesToRead - totalRead, &chunkRead, ov);
            if (!ok) {
                if (GetLastError() != ERROR_IO_PENDING) return false;
                HANDLE handles[2] = { ov->hEvent, _stopEvent };
                DWORD wait = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                if (wait != WAIT_OBJECT_0) return false;
                if (!GetOverlappedResult(pipe, ov, &chunkRead, FALSE)) return false;
            }
            if (chunkRead == 0) return false;
            totalRead += chunkRead;
        }
        return true;
    }

    LONG _refCount;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    ICredentialProviderEvents* _events;
    UINT_PTR _adviseContext;
    CBioLockCredential* _credential;
    HANDLE _stopEvent;
    HANDLE _pipeThread;
};

class CClassFactory final : public IClassFactory {
public:
    CClassFactory() : _refCount(1) { DllAddRef(); }
    ~CClassFactory() { DllRelease(); }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_INVALIDARG;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_refCount); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG count = InterlockedDecrement(&_refCount);
        if (count == 0) delete this;
        return count;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* provider = new (std::nothrow) CBioLockProvider();
        if (!provider) return E_OUTOFMEMORY;
        HRESULT hr = provider->QueryInterface(riid, ppv);
        provider->Release();
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) DllAddRef(); else DllRelease();
        return S_OK;
    }

private:
    LONG _refCount;
};

extern "C" BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hInstance = hInstance;
        DisableThreadLibraryCalls(hInstance);
    }
    return TRUE;
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow() {
    return (g_dllRefCount == 0) ? S_OK : S_FALSE;
}

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (rclsid != CLSID_BioLockCredentialProvider) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new (std::nothrow) CClassFactory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

extern "C" HRESULT STDAPICALLTYPE DllRegisterServer() {
    wchar_t modulePath[MAX_PATH] = {};
    if (!GetModuleFileNameW(g_hInstance, modulePath, MAX_PATH)) {
        return HRESULT_FROM_WIN32(GetLastError());
    }

    wchar_t clsidKey[128] = {};
    swprintf_s(clsidKey, L"CLSID\\%s", kProviderClsidStr);

    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_CLASSES_ROOT, clsidKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(kProviderName),
            static_cast<DWORD>((wcslen(kProviderName) + 1) * sizeof(wchar_t)));

        HKEY hInproc = nullptr;
        if (RegCreateKeyExW(hKey, L"InprocServer32", 0, nullptr, 0, KEY_WRITE, nullptr, &hInproc, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(hInproc, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(modulePath),
                static_cast<DWORD>((wcslen(modulePath) + 1) * sizeof(wchar_t)));
            const wchar_t* model = L"Apartment";
            RegSetValueExW(hInproc, L"ThreadingModel", 0, REG_SZ, reinterpret_cast<const BYTE*>(model),
                static_cast<DWORD>((wcslen(model) + 1) * sizeof(wchar_t)));
            RegCloseKey(hInproc);
        }
        RegCloseKey(hKey);
    }

    wchar_t cpKey[256] = {};
    swprintf_s(cpKey, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\%s", kProviderClsidStr);
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, cpKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {
        RegSetValueExW(hKey, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(kProviderName),
            static_cast<DWORD>((wcslen(kProviderName) + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);
    }

    return S_OK;
}

extern "C" HRESULT STDAPICALLTYPE DllUnregisterServer() {
    wchar_t clsidKey[128] = {};
    swprintf_s(clsidKey, L"CLSID\\%s", kProviderClsidStr);
    SHDeleteKeyW(HKEY_CLASSES_ROOT, clsidKey);

    wchar_t cpKey[256] = {};
    swprintf_s(cpKey, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\%s", kProviderClsidStr);
    SHDeleteKeyW(HKEY_LOCAL_MACHINE, cpKey);

    return S_OK;
}
