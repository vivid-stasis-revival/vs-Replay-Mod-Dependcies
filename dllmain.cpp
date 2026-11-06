// dllmain.cpp : 定义 DLL 应用程序的入口点。
#include "pch.h"
#include "windows.h"

#include <string>
#include <vector>

#include "sha.h"        // Crypto++ 的 SHA-256

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}




#define func extern "C" __declspec(dllexport)

// ============================================================
//  内部工具
// ============================================================
namespace {

// GML 在函数返回后会立刻把 char* 复制成 GM 字符串，但同一表达式里连续调用多个导出函数时，
// 共用一块静态缓冲会互相覆盖，所以这里用一个小环形缓冲。
const char* KeepString(const std::string& value) {
    constexpr size_t kSlots = 8;
    static std::string slots[kSlots];
    static size_t next = 0;
    std::string& slot = slots[next++ % kSlots];
    slot = value;
    return slot.c_str();
}

std::string g_lastError;    // 最近一次 sha256_file 的失败原因

// UTF-8（GML 字符串） -> UTF-16（Win32 宽字符）
bool Utf8ToWide(const char* utf8, std::wstring& out) {
    out.clear();
    if (!utf8 || !*utf8) return false;

    const int len = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, nullptr, 0);
    if (len <= 0) return false;

    out.resize(static_cast<size_t>(len));
    if (::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, &out[0], len) <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(len) - 1);   // 去掉结尾的 '\0'
    return true;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return std::string();

    const int len = ::WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()),
                                          nullptr, 0, nullptr, nullptr);
    if (len <= 0) return std::string();

    std::string out(static_cast<size_t>(len), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()),
                          &out[0], len, nullptr, nullptr);
    return out;
}

// 把 Win32 错误码翻译成可读文本（UTF-8），方便 GML 里 show_debug_message 直接看
std::string Win32ErrorText(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD chars = ::FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);

    std::wstring text = (chars && buffer) ? std::wstring(buffer, chars) : L"unknown error";
    if (buffer) ::LocalFree(buffer);

    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ')) {
        text.pop_back();
    }
    return WideToUtf8(text);
}

// 相对路径 -> 绝对路径，并加上 \\?\ 前缀，这样超过 MAX_PATH(260) 的长路径也能打开
bool ToExtendedPath(const std::wstring& input, std::wstring& output) {
    output.clear();
    if (input.empty()) return false;
    if (input.compare(0, 4, L"\\\\?\\") == 0) { output = input; return true; }

    const DWORD need = ::GetFullPathNameW(input.c_str(), 0, nullptr, nullptr);
    if (need == 0) return false;

    std::wstring full(static_cast<size_t>(need), L'\0');
    const DWORD got = ::GetFullPathNameW(input.c_str(), need, &full[0], nullptr);
    if (got == 0 || got >= need) return false;
    full.resize(got);

    // 网络路径要写成 \\?\UNC\server\share
    if (full.size() >= 2 && full[0] == L'\\' && full[1] == L'\\') {
        output = L"\\\\?\\UNC\\" + full.substr(2);
    } else {
        output = L"\\\\?\\" + full;
    }
    return true;
}

// 流式计算文件的 SHA-256
bool Sha256OfFile(const char* utf8Path, std::string& hexDigest, std::string& errorText) {
    if (!utf8Path || !*utf8Path) {
        errorText = "path is empty";
        return false;
    }

    std::wstring widePath;
    if (!Utf8ToWide(utf8Path, widePath)) {
        errorText = "path is not valid UTF-8";
        return false;
    }

    std::wstring openPath;
    if (!ToExtendedPath(widePath, openPath)) {
        errorText = std::string("cannot resolve path: ") + utf8Path;
        return false;
    }

    // data.win 往往正被游戏自身打开着，这里显式允许读/写/删除共享，避免共享冲突
    HANDLE file = ::CreateFileW(openPath.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING,
                                FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = ::GetLastError();
        errorText = "cannot open file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
        return false;
    }

    CryptoPP::SHA256 sha;
    std::vector<unsigned char> buffer(1024 * 1024);     // 1 MiB 一块
    bool ok = true;
    for (;;) {
        DWORD bytesRead = 0;
        if (!::ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, nullptr)) {
            const DWORD code = ::GetLastError();
            errorText = "read failed (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
            ok = false;
            break;
        }
        if (bytesRead == 0) break;                      // 文件末尾
        sha.Update(buffer.data(), bytesRead);
    }
    ::CloseHandle(file);
    if (!ok) return false;

    unsigned char digest[CryptoPP::SHA256::DIGESTSIZE];
    sha.Final(digest);

    static const char kHex[] = "0123456789abcdef";
    hexDigest.clear();
    hexDigest.reserve(sizeof(digest) * 2);
    for (size_t i = 0; i < sizeof(digest); ++i) {
        hexDigest.push_back(kHex[digest[i] >> 4]);
        hexDigest.push_back(kHex[digest[i] & 0x0F]);
    }
    return true;
}

} // namespace


// ============================================================
//  导出给 GML 的函数
// ============================================================

// 当前游戏目录下的 data.win 路径
std::string GetGameDataWinPath() {
    char exePath[MAX_PATH];
    // 获取当前进程（游戏exe）的完整路径
    GetModuleFileNameA(NULL, exePath, MAX_PATH);

    std::string pathStr(exePath);
    // 找到最后一个反斜杠，截取目录部分
    size_t pos = pathStr.find_last_of("\\/");
    if (pos != std::string::npos) {
        return pathStr.substr(0, pos + 1) + "data.win";
    }
    return "data.win"; // 后备方案，但不应发生
}

func const char* test() {
    return KeepString(GetGameDataWinPath());
}

// 计算指定文件的 SHA-256，返回 64 位小写十六进制字符串；失败返回空字符串
func const char* sha256_file(const char* path) {
    std::string digest, errorText;
    const bool ok = Sha256OfFile(path, digest, errorText);
    g_lastError = ok ? std::string() : errorText;
    return KeepString(ok ? digest : std::string());
}

// 计算当前游戏 data.win 的 SHA-256（省掉 GML 里自己拼路径）
func const char* sha256_data_win() {
    return sha256_file(GetGameDataWinPath().c_str());
}

// 最近一次 sha256_file / sha256_data_win 的失败原因（成功时为空字符串）
func const char* sha256_last_error() {
    return KeepString(g_lastError);
}
