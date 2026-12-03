// dllmain.cpp : 定义 DLL 应用程序的入口点。
#include "pch.h"
#include "windows.h"

#include <string>
#include <vector>
#include <cctype>

#include "sha.h"        // Crypto++ 的 SHA-256
#include "rsa.h"        // Crypto++ 的 RSA
#include "osrng.h"
#include "asn.h"
#include "base64.h"

#include <commdlg.h>
#pragma comment(lib, "Comdlg32.lib")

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

// 游戏 exe 的文件名（不含扩展名）。GameMaker 的存档目录就是 %LOCALAPPDATA% 加这个名字。
std::wstring ExeBaseName() {
    wchar_t path[MAX_PATH] = {0};
    const DWORD length = ::GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (length == 0) return std::wstring();

    std::wstring name(path, length);
    const size_t slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos) name = name.substr(slash + 1);
    const size_t dot = name.find_last_of(L'.');
    if (dot != std::wstring::npos) name = name.substr(0, dot);
    return name;
}

// GameMaker 沙盒的存档目录（%LOCALAPPDATA%\<exe 名>\），带结尾反斜杠。
// 沙盒会把 working_directory 的写入重定向到这里，GML 用它在回放房间定位 Replays/。
func const char* user_data_dir() {
    wchar_t buffer[32768] = {0};
    const DWORD length = ::GetEnvironmentVariableW(L"LOCALAPPDATA", buffer, 32768);
    if (length == 0) return KeepString(std::string());

    std::wstring dir(buffer, length);
    if (dir.empty()) return KeepString(std::string());
    if (dir.back() != L'\\') dir.push_back(L'\\');
    dir += ExeBaseName();
    dir.push_back(L'\\');
    return KeepString(WideToUtf8(dir));
}

// 当前 UTC 时间的 Windows FILETIME ticks（自 1601-01-01 起的 100ns 数）。
// 数值约 1.3e17，超过 double 能精确表示的整数上限（2^53），所以用十进制字符串传递，避免精度丢失。
func const char* ticks_now() {
    FILETIME ft;
    ::GetSystemTimePreciseAsFileTime(&ft);

    ULARGE_INTEGER ticks;
    ticks.LowPart = ft.dwLowDateTime;
    ticks.HighPart = ft.dwHighDateTime;
    return KeepString(std::to_string(ticks.QuadPart));
}


// ============================================================
//  RSA 与文件选择（回放存档）
//
//  公/私钥支持：PEM（PKCS#1、PKCS#8、SPKI）、裸 base64 DER、十六进制 DER，
//  以及游戏自己那套 "n.|e.|d." 十进制文本。加解密按 RSA 块分块，块之间独立做
//  PKCS#1 v1.5 填充，所以任意长度的 buffer 都能处理；密文长度恒为
//  ceil(明文长度 / (块大小-11)) * 块大小。
// ============================================================

namespace {

std::string g_replayError;

// GML 的 external_define 不接受「4 个以上参数里带字符串」的函数，
// 所以密钥路径单独用 rsa_load_key 传入，加解密只拿 buffer 地址（全是 ty_real）。
CryptoPP::RSAFunction g_cachedPublicKey;
CryptoPP::InvertibleRSAFunction g_cachedPrivateKey;
bool g_cachedHasPublic = false;
bool g_cachedHasPrivate = false;

// 不用 std::min/std::max：windows.h 的 min/max 宏会和它们打架
size_t MinSize(size_t a, size_t b) { return (a < b) ? a : b; }

template <typename T>
T* PointerFromReal(double value) {
    if (!(value > 0.0)) return nullptr;
    const unsigned long long raw = static_cast<unsigned long long>(value);
    return reinterpret_cast<T*>(static_cast<uintptr_t>(raw));
}

std::string TrimText(const std::string& text) {
    size_t begin = 0;
    size_t end = text.size();
    while (begin < end && static_cast<unsigned char>(text[begin]) <= ' ') begin++;
    while (end > begin && static_cast<unsigned char>(text[end - 1]) <= ' ') end--;
    return text.substr(begin, end - begin);
}

bool ReadWholeFile(const std::wstring& path, std::string& out, std::string& errorText) {
    std::wstring openPath;
    if (!ToExtendedPath(path, openPath)) {
        errorText = "cannot resolve path";
        return false;
    }

    HANDLE file = ::CreateFileW(openPath.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = ::GetLastError();
        errorText = "cannot open file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
        return false;
    }

    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(file, &size) || size.QuadPart > (1024 * 1024)) {
        ::CloseHandle(file);
        errorText = "key file is too large";
        return false;
    }

    out.resize(static_cast<size_t>(size.QuadPart));
    size_t done = 0;
    while (done < out.size()) {
        DWORD read = 0;
        const DWORD want = static_cast<DWORD>(MinSize(out.size() - done, 1U << 20));
        if (!::ReadFile(file, &out[done], want, &read, nullptr) || read == 0) {
            const DWORD code = ::GetLastError();
            ::CloseHandle(file);
            errorText = "cannot read file (win32 " + std::to_string(code) + ")";
            return false;
        }
        done += read;
    }
    ::CloseHandle(file);
    out.resize(done);
    return true;
}

bool Base64DecodeText(const std::string& text, std::string& out) {
    try {
        CryptoPP::Base64Decoder decoder;
        decoder.Put(reinterpret_cast<const CryptoPP::byte*>(text.data()), text.size());
        decoder.MessageEnd();

        const size_t size = decoder.MaxRetrievable();
        if (size == 0) {
            out.clear();
            return false;
        }
        out.assign(size, '\0');
        decoder.Get(reinterpret_cast<CryptoPP::byte*>(&out[0]), size);
        return true;
    } catch (...) {
        out.clear();
        return false;
    }
}

bool HexDecodeText(const std::string& text, std::string& out) {
    std::string digits;
    digits.reserve(text.size());
    for (char c : text) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            digits.push_back(c);
        } else if (!std::isspace(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    if (digits.size() < 16 || (digits.size() % 2) != 0) return false;

    auto hexValue = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return c - 'A' + 10;
    };

    out.resize(digits.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<char>((hexValue(digits[i * 2]) << 4) | hexValue(digits[i * 2 + 1]));
    }
    return true;
}

bool LooksLikeDer(const std::string& data) {
    if (data.size() < 8) return false;
    return static_cast<unsigned char>(data[0]) == 0x30
        && static_cast<unsigned char>(data[1]) <= 0x84;
}

// 把密钥文件内容还原成 DER 字节：PEM / 裸 base64 / hex / 二进制 DER 都认
bool ExtractKeyDer(const std::string& text, std::string& der, std::string& errorText) {
    const std::string beginMark = "-----BEGIN ";
    const size_t pemBegin = text.find(beginMark);
    if (pemBegin != std::string::npos) {
        const size_t labelStart = pemBegin + beginMark.size();
        const size_t labelEnd = text.find("-----", labelStart);
        if (labelEnd == std::string::npos) {
            errorText = "malformed PEM header";
            return false;
        }
        const std::string label = text.substr(labelStart, labelEnd - labelStart);
        if (label.find("ENCRYPTED") != std::string::npos) {
            errorText = "encrypted private keys are not supported (" + label + ")";
            return false;
        }
        const size_t bodyStart = text.find('\n', labelEnd);
        if (bodyStart == std::string::npos) {
            errorText = "malformed PEM header";
            return false;
        }
        const size_t pemEnd = text.find("-----END ", bodyStart + 1);
        if (pemEnd == std::string::npos) {
            errorText = "missing PEM footer";
            return false;
        }
        if (!Base64DecodeText(text.substr(bodyStart + 1, pemEnd - bodyStart - 1), der) || !LooksLikeDer(der)) {
            errorText = "invalid base64 inside PEM body";
            return false;
        }
        return true;
    }

    if (Base64DecodeText(text, der) && LooksLikeDer(der)) return true;
    if (HexDecodeText(text, der) && LooksLikeDer(der)) return true;

    const std::string trimmed = TrimText(text);
    if (LooksLikeDer(trimmed)) {
        der = trimmed;
        return true;
    }

    errorText = "unrecognized key format (expected PEM, base64/hex DER or n.|e.|d.)";
    return false;
}

// 解析游戏 RSAExtension 的 "n.|e.|d." 十进制文本
bool ParseDecimalKey(const std::string& text, std::vector<std::string>& parts) {
    const std::string trimmed = TrimText(text);
    if (trimmed.find('|') == std::string::npos) return false;

    std::vector<std::string> raw;
    size_t start = 0;
    for (;;) {
        const size_t separator = trimmed.find(".|", start);
        if (separator == std::string::npos) {
            raw.push_back(trimmed.substr(start));
            break;
        }
        raw.push_back(trimmed.substr(start, separator - start));
        start = separator + 2;
    }

    parts.clear();
    for (std::string item : raw) {
        item = TrimText(item);
        while (!item.empty() && item.back() == '.') item.pop_back();
        if (item.empty()) return false;
        for (char c : item) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        }
        parts.push_back(item);
    }
    return parts.size() == 2 || parts.size() == 3;
}

bool DecodePrivateDer(const std::string& der, CryptoPP::InvertibleRSAFunction& key, std::string& errorText) {
    const auto hasKey = [](const CryptoPP::InvertibleRSAFunction& candidate) -> bool {
        return candidate.GetModulus() > CryptoPP::Integer::One()
            && candidate.GetPrivateExponent() > CryptoPP::Integer::One();
    };

    try {
        CryptoPP::ByteQueue queue;
        queue.Put(reinterpret_cast<const CryptoPP::byte*>(der.data()), der.size());
        queue.MessageEnd();
        CryptoPP::InvertibleRSAFunction decoded;
        decoded.BERDecodePrivateKey(queue, false, 0);       // PKCS#1 RSAPrivateKey
        if (hasKey(decoded)) {
            key = decoded;
            return true;
        }
    } catch (...) {}

    try {
        CryptoPP::ByteQueue queue;
        queue.Put(reinterpret_cast<const CryptoPP::byte*>(der.data()), der.size());
        queue.MessageEnd();
        CryptoPP::InvertibleRSAFunction decoded;
        decoded.BERDecode(queue);                           // PKCS#8 PrivateKeyInfo
        if (hasKey(decoded)) {
            key = decoded;
            return true;
        }
    } catch (...) {}

    errorText = "not a valid RSA private key (expected PKCS#1/PKCS#8)";
    return false;
}

bool DecodePublicDer(const std::string& der, CryptoPP::RSAFunction& key, std::string& errorText) {
    const auto hasKey = [](const CryptoPP::RSAFunction& candidate) -> bool {
        return candidate.GetModulus() > CryptoPP::Integer::One()
            && candidate.GetPublicExponent() > CryptoPP::Integer::One();
    };

    try {
        CryptoPP::ByteQueue queue;
        queue.Put(reinterpret_cast<const CryptoPP::byte*>(der.data()), der.size());
        queue.MessageEnd();
        CryptoPP::RSAFunction decoded;
        decoded.BERDecodePublicKey(queue, false, 0);        // PKCS#1 RSAPublicKey
        if (hasKey(decoded)) {
            key = decoded;
            return true;
        }
    } catch (...) {}

    try {
        CryptoPP::ByteQueue queue;
        queue.Put(reinterpret_cast<const CryptoPP::byte*>(der.data()), der.size());
        queue.MessageEnd();

        CryptoPP::RSAFunction decoded;
        CryptoPP::BERSequenceDecoder outer(queue);
            CryptoPP::BERSequenceDecoder algorithm(outer);
                algorithm.Skip(algorithm.RemainingLength());    // AlgorithmIdentifier
            algorithm.MessageEnd();
            CryptoPP::BERGeneralDecoder bits(outer, static_cast<CryptoPP::byte>(CryptoPP::BIT_STRING));
                CryptoPP::byte unusedBits = 0;
                bits.Get(unusedBits);
                decoded.BERDecodePublicKey(bits, false, 0);     // 内层 PKCS#1
                bits.MessageEnd();
        outer.MessageEnd();

        if (hasKey(decoded)) {
            key = decoded;
            return true;
        }
    } catch (...) {}

    errorText = "not a valid RSA public key (expected SPKI/PKCS#1)";
    return false;
}

bool ParsePrivateKeyText(const std::string& text, CryptoPP::InvertibleRSAFunction& key, std::string& errorText) {
    std::vector<std::string> parts;
    if (ParseDecimalKey(text, parts) && parts.size() == 3) {
        try {
            CryptoPP::InvertibleRSAFunction decoded;
            decoded.Initialize(CryptoPP::Integer(parts[0].c_str()),
                               CryptoPP::Integer(parts[1].c_str()),
                               CryptoPP::Integer(parts[2].c_str()));
            if (decoded.GetModulus() > CryptoPP::Integer::One()
                && decoded.GetPrivateExponent() > CryptoPP::Integer::One()) {
                key = decoded;
                return true;
            }
        } catch (...) {}
        errorText = "invalid n.|e.|d. private key text";
        return false;
    }

    std::string der;
    if (!ExtractKeyDer(text, der, errorText)) return false;
    return DecodePrivateDer(der, key, errorText);
}

bool ParsePublicKeyText(const std::string& text, CryptoPP::RSAFunction& key, std::string& errorText) {
    // 私钥文件也可以当公钥来加密，只取 n/e
    {
        CryptoPP::InvertibleRSAFunction privateKey;
        std::string ignored;
        if (ParsePrivateKeyText(text, privateKey, ignored)) {
            key.Initialize(privateKey.GetModulus(), privateKey.GetPublicExponent());
            return true;
        }
    }

    std::vector<std::string> parts;
    if (ParseDecimalKey(text, parts) && parts.size() == 2) {
        try {
            CryptoPP::RSAFunction decoded;
            decoded.Initialize(CryptoPP::Integer(parts[0].c_str()), CryptoPP::Integer(parts[1].c_str()));
            if (decoded.GetModulus() > CryptoPP::Integer::One()
                && decoded.GetPublicExponent() > CryptoPP::Integer::One()) {
                key = decoded;
                return true;
            }
        } catch (...) {}
        errorText = "invalid n.|e. public key text";
        return false;
    }

    std::string der;
    if (!ExtractKeyDer(text, der, errorText)) return false;
    return DecodePublicDer(der, key, errorText);
}

bool LoadKeyText(const char* utf8Path, std::string& text, std::string& errorText) {
    if (!utf8Path || !*utf8Path) {
        errorText = "no key file selected";
        return false;
    }
    std::wstring widePath;
    if (!Utf8ToWide(utf8Path, widePath)) {
        errorText = "key path is not valid UTF-8";
        return false;
    }
    if (!ReadWholeFile(widePath, text, errorText)) return false;
    if (text.empty()) {
        errorText = "key file is empty";
        return false;
    }
    return true;
}

bool LoadPrivateKeyFile(const char* utf8Path, CryptoPP::InvertibleRSAFunction& key, std::string& errorText) {
    std::string text;
    if (!LoadKeyText(utf8Path, text, errorText)) return false;
    return ParsePrivateKeyText(text, key, errorText);
}

bool LoadPublicKeyFile(const char* utf8Path, CryptoPP::RSAFunction& key, std::string& errorText) {
    std::string text;
    if (!LoadKeyText(utf8Path, text, errorText)) return false;
    return ParsePublicKeyText(text, key, errorText);
}

} // namespace


// 扩展版本：GML 侧据此确认 DLL 是不是回放模块需要的那一版
func double svc_version() {
    return 5.0;
}

// 检查密钥文件能否解析；成功返回空字符串，失败返回原因（UTF-8）
func const char* rsa_check_key(const char* keyPath, double wantPrivate) {
    g_replayError.clear();
    std::string errorText;
    if (wantPrivate != 0.0) {
        CryptoPP::InvertibleRSAFunction key;
        if (!LoadPrivateKeyFile(keyPath, key, errorText)) return KeepString(errorText);
        return KeepString(std::string());
    }
    CryptoPP::RSAFunction key;
    if (!LoadPublicKeyFile(keyPath, key, errorText)) return KeepString(errorText);
    return KeepString(std::string());
}

// 载入密钥并缓存，供后面的加解密使用；成功返回 1，失败返回 0
func double rsa_load_key(const char* keyPath, double wantPrivate) {
    g_replayError.clear();
    g_cachedHasPublic = false;
    g_cachedHasPrivate = false;

    std::string errorText;
    if (wantPrivate != 0.0) {
        CryptoPP::InvertibleRSAFunction key;
        if (!LoadPrivateKeyFile(keyPath, key, errorText)) {
            g_replayError = errorText;
            return 0.0;
        }
        g_cachedPrivateKey = key;
        g_cachedPublicKey.Initialize(key.GetModulus(), key.GetPublicExponent());
        g_cachedHasPrivate = true;
        g_cachedHasPublic = true;
        return 1.0;
    }

    CryptoPP::RSAFunction key;
    if (!LoadPublicKeyFile(keyPath, key, errorText)) {
        g_replayError = errorText;
        return 0.0;
    }
    g_cachedPublicKey = key;
    g_cachedHasPublic = true;
    return 1.0;
}

// 已载入密钥的模长（字节），即单个 RSA 块的密文长度；没载入返回 0
func double rsa_key_size() {
    g_replayError.clear();
    if (!g_cachedHasPublic) {
        g_replayError = "no RSA key loaded";
        return 0.0;
    }
    return static_cast<double>(g_cachedPublicKey.GetModulus().ByteCount());
}

// 分块 RSA 加密：input 与 output 都是 GML buffer 的地址（用 buffer_get_address 取）。
// 返回写入 output 的字节数；失败返回 -1，原因见 rsa_last_error()。
func double rsa_encrypt_buffer(double inAddress, double inLength,
                               double outAddress, double outCapacity) {
    g_replayError.clear();
    if (!(inLength > 0.0)) {
        g_replayError = "input buffer is empty";
        return -1.0;
    }
    if (!g_cachedHasPublic) {
        g_replayError = "no RSA key loaded";
        return -1.0;
    }

    const auto* input = PointerFromReal<const CryptoPP::byte>(inAddress);
    auto* output = PointerFromReal<CryptoPP::byte>(outAddress);
    if (!input || !output) {
        g_replayError = "buffer address is null";
        return -1.0;
    }

    const size_t inputLength = static_cast<size_t>(inLength);
    try {
        CryptoPP::RSAES_PKCS1v15_Encryptor encryptor(g_cachedPublicKey);
        const size_t blockSize = encryptor.FixedCiphertextLength();
        const size_t maxPlain = encryptor.FixedMaxPlaintextLength();
        if (blockSize == 0 || maxPlain == 0) {
            g_replayError = "invalid RSA key size";
            return -1.0;
        }

        const size_t chunks = (inputLength + maxPlain - 1) / maxPlain;
        const size_t needed = chunks * blockSize;
        if (static_cast<size_t>(outCapacity) < needed) {
            g_replayError = "output buffer is too small";
            return -1.0;
        }

        CryptoPP::AutoSeededRandomPool rng;
        for (size_t index = 0; index < chunks; ++index) {
            const size_t offset = index * maxPlain;
            const size_t length = MinSize(maxPlain, inputLength - offset);
            encryptor.Encrypt(rng, input + offset, length, output + index * blockSize);
        }
        return static_cast<double>(needed);
    } catch (const CryptoPP::Exception& exception) {
        g_replayError = std::string("RSA encryption failed: ") + exception.what();
        return -1.0;
    } catch (...) {
        g_replayError = "RSA encryption failed";
        return -1.0;
    }
}

// 分块 RSA 解密：输入必须是 blockSize 的整数倍。返回写入 output 的明文字节数；失败返回 -1。
func double rsa_decrypt_buffer(double inAddress, double inLength,
                               double outAddress, double outCapacity) {
    g_replayError.clear();
    if (!(inLength > 0.0)) {
        g_replayError = "input buffer is empty";
        return -1.0;
    }
    if (!g_cachedHasPrivate) {
        g_replayError = "no RSA private key loaded";
        return -1.0;
    }

    const auto* input = PointerFromReal<const CryptoPP::byte>(inAddress);
    auto* output = PointerFromReal<CryptoPP::byte>(outAddress);
    if (!input || !output) {
        g_replayError = "buffer address is null";
        return -1.0;
    }

    const size_t inputLength = static_cast<size_t>(inLength);
    try {
        CryptoPP::RSAES_PKCS1v15_Decryptor decryptor(g_cachedPrivateKey);
        const size_t blockSize = decryptor.FixedCiphertextLength();
        const size_t maxPlain = decryptor.FixedMaxPlaintextLength();
        if (blockSize == 0 || maxPlain == 0) {
            g_replayError = "invalid RSA key size";
            return -1.0;
        }
        if ((inputLength % blockSize) != 0) {
            g_replayError = "ciphertext length is not a multiple of the RSA block size";
            return -1.0;
        }

        const size_t chunks = inputLength / blockSize;
        if (static_cast<size_t>(outCapacity) < chunks * maxPlain) {
            g_replayError = "output buffer is too small";
            return -1.0;
        }

        CryptoPP::AutoSeededRandomPool rng;
        size_t total = 0;
        for (size_t index = 0; index < chunks; ++index) {
            const CryptoPP::DecodingResult result =
                decryptor.Decrypt(rng, input + index * blockSize, blockSize, output + total);
            if (!result.isValidCoding) {
                g_replayError = "decryption failed: wrong key or corrupted data";
                return -1.0;
            }
            total += result.messageLength;
        }
        return static_cast<double>(total);
    } catch (const CryptoPP::Exception& exception) {
        g_replayError = std::string("decryption failed: ") + exception.what();
        return -1.0;
    } catch (...) {
        g_replayError = "decryption failed";
        return -1.0;
    }
}

func const char* rsa_last_error() {
    return KeepString(g_replayError);
}

// 弹出的 Windows 文件选择框；patterns 用分号分隔（如 "*.vsr;*.bin"）。
// 取消选择返回空字符串（不是错误），失败时原因见 rsa_last_error()。
func const char* open_file_dialog(const char* titleUtf8, const char* patternsUtf8, const char* initialDirUtf8) {
    g_replayError.clear();

    std::wstring title, patterns, initialDir;
    if (titleUtf8 && *titleUtf8) Utf8ToWide(titleUtf8, title);
    if (patternsUtf8 && *patternsUtf8) Utf8ToWide(patternsUtf8, patterns);
    if (initialDirUtf8 && *initialDirUtf8) Utf8ToWide(initialDirUtf8, initialDir);

    std::wstring filter;
    filter.append(L"Supported files");
    filter.push_back(L'\0');
    filter.append(patterns.empty() ? L"*.*" : patterns);
    filter.push_back(L'\0');
    filter.append(L"All files (*.*)");
    filter.push_back(L'\0');
    filter.append(L"*.*");
    filter.push_back(L'\0');
    filter.push_back(L'\0');

    std::vector<wchar_t> buffer(32768, L'\0');

    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = ::GetActiveWindow();
    if (!dialog.hwndOwner) dialog.hwndOwner = ::GetForegroundWindow();
    dialog.lpstrFilter = filter.c_str();
    dialog.lpstrFile = buffer.data();
    dialog.nMaxFile = static_cast<DWORD>(buffer.size());
    dialog.lpstrTitle = title.empty() ? nullptr : title.c_str();
    dialog.lpstrInitialDir = initialDir.empty() ? nullptr : initialDir.c_str();
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;

    if (!::GetOpenFileNameW(&dialog)) {
        const DWORD code = ::CommDlgExtendedError();
        if (code != 0) {
            g_replayError = "file dialog failed (code " + std::to_string(code) + ")";
        }
        return KeepString(std::string());
    }
    return KeepString(WideToUtf8(std::wstring(buffer.data())));
}


// ============================================================
//  文件读写
//
//  GameMaker 的文件系统沙盒对 working_directory 的写入重定向在 buffer_save 上不可靠，
//  而且不允许直接访问存档区的绝对路径（会抛错），所以回放的 .vsr 读写都交给 DLL，
//  用 Win32 直接开文件。地址参数和 RSA 那几个一样，用 buffer_get_address() 的 double。
// ============================================================

namespace {

std::string g_fileError;

bool ResolveOpenPath(const char* utf8Path, std::wstring& out) {
    if (!utf8Path || !*utf8Path) {
        g_fileError = "path is empty";
        return false;
    }
    std::wstring widePath;
    if (!Utf8ToWide(utf8Path, widePath)) {
        g_fileError = "path is not valid UTF-8";
        return false;
    }
    if (!ToExtendedPath(widePath, out)) {
        g_fileError = std::string("cannot resolve path: ") + utf8Path;
        return false;
    }
    return true;
}

bool EnsureDirectory(const std::wstring& path) {
    std::wstring full = path;
    while (!full.empty() && (full.back() == L'\\' || full.back() == L'/')) full.pop_back();
    if (full.empty()) {
        g_fileError = "path is empty";
        return false;
    }

    std::wstring current;
    for (size_t i = 0; i < full.size(); ++i) {
        current.push_back(full[i]);
        const wchar_t c = full[i];
        if ((c == L'\\' || c == L'/') && current.size() > 3) {
            std::wstring prefix = current;
            while (!prefix.empty() && (prefix.back() == L'\\' || prefix.back() == L'/')) prefix.pop_back();
            if (!prefix.empty()) ::CreateDirectoryW(prefix.c_str(), nullptr);
        }
    }
    ::CreateDirectoryW(full.c_str(), nullptr);

    if (::GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES) {
        const DWORD code = ::GetLastError();
        g_fileError = "cannot create directory (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
        return false;
    }
    return true;
}

} // namespace

// 文件大小（字节）；不存在或打不开返回 -1
func double svc_file_size(const char* utf8Path) {
    g_fileError.clear();
    std::wstring openPath;
    if (!ResolveOpenPath(utf8Path, openPath)) return -1.0;

    HANDLE file = ::CreateFileW(openPath.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = ::GetLastError();
        g_fileError = "cannot open file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
        return -1.0;
    }

    LARGE_INTEGER size{};
    const bool ok = ::GetFileSizeEx(file, &size) != FALSE;
    ::CloseHandle(file);
    if (!ok) {
        g_fileError = "cannot get file size";
        return -1.0;
    }
    return static_cast<double>(size.QuadPart);
}

// 把 buffer 的内容写到文件；成功返回 1
func double svc_write_buffer(const char* utf8Path, double address, double length) {
    g_fileError.clear();
    const auto* data = PointerFromReal<const unsigned char>(address);
    if (!data) {
        g_fileError = "buffer address is null";
        return 0.0;
    }
    if (!(length > 0.0)) {
        g_fileError = "buffer is empty";
        return 0.0;
    }

    std::wstring openPath;
    if (!ResolveOpenPath(utf8Path, openPath)) return 0.0;

    HANDLE file = ::CreateFileW(openPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = ::GetLastError();
        g_fileError = "cannot create file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
        return 0.0;
    }

    size_t left = static_cast<size_t>(length);
    size_t offset = 0;
    bool ok = true;
    while (left > 0) {
        const DWORD want = static_cast<DWORD>(MinSize(left, 1U << 20));
        DWORD written = 0;
        if (!::WriteFile(file, data + offset, want, &written, nullptr) || written == 0) {
            const DWORD code = ::GetLastError();
            g_fileError = "cannot write file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
            ok = false;
            break;
        }
        offset += written;
        left -= written;
    }
    ::CloseHandle(file);
    return ok ? 1.0 : 0.0;
}

// 读文件到 buffer，返回读到的字节数；失败返回 -1
func double svc_read_buffer(const char* utf8Path, double address, double capacity) {
    g_fileError.clear();
    auto* data = PointerFromReal<unsigned char>(address);
    if (!data) {
        g_fileError = "buffer address is null";
        return -1.0;
    }
    if (!(capacity > 0.0)) {
        g_fileError = "buffer is too small";
        return -1.0;
    }

    std::wstring openPath;
    if (!ResolveOpenPath(utf8Path, openPath)) return -1.0;

    HANDLE file = ::CreateFileW(openPath.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD code = ::GetLastError();
        g_fileError = "cannot open file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
        return -1.0;
    }

    const size_t limit = static_cast<size_t>(capacity);
    size_t done = 0;
    bool ok = true;
    while (done < limit) {
        DWORD read = 0;
        const DWORD want = static_cast<DWORD>(MinSize(limit - done, 1U << 20));
        if (!::ReadFile(file, data + done, want, &read, nullptr)) {
            const DWORD code = ::GetLastError();
            g_fileError = "cannot read file (win32 " + std::to_string(code) + "): " + Win32ErrorText(code);
            ok = false;
            break;
        }
        if (read == 0) break;
        done += read;
    }
    ::CloseHandle(file);
    return ok ? static_cast<double>(done) : -1.0;
}

// 递归创建目录；成功（或已存在）返回 1
func double svc_ensure_dir(const char* utf8Path) {
    g_fileError.clear();
    if (!utf8Path || !*utf8Path) {
        g_fileError = "path is empty";
        return 0.0;
    }
    std::wstring widePath;
    if (!Utf8ToWide(utf8Path, widePath)) {
        g_fileError = "path is not valid UTF-8";
        return 0.0;
    }
    return EnsureDirectory(widePath) ? 1.0 : 0.0;
}

func const char* svc_file_error() {
    return KeepString(g_fileError);
}
