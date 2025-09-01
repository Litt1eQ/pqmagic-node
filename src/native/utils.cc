#include <napi.h>
#include <pqmagic_wrapper.h>
#include <cstring>
#include <random>

Napi::Value GetVersion(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    return Napi::String::New(env, PQMAGIC_version());
}

Napi::Value SecureRandom(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() < 1 || !info[0].IsNumber()) {
        Napi::TypeError::New(env, "Expected length as number").ThrowAsJavaScriptException();
        return env.Null();
    }

    uint32_t length = info[0].As<Napi::Number>().Uint32Value();
    if (length == 0 || length > 1024 * 1024) { // Max 1MB
        Napi::TypeError::New(env, "Invalid length: must be between 1 and 1MB").ThrowAsJavaScriptException();
        return env.Null();
    }

    // Use system random number generator  
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<uint8_t> dis(0, 255);

    std::vector<uint8_t> buffer(length);
    for (uint32_t i = 0; i < length; i++) {
        buffer[i] = dis(gen);
    }

    return Napi::Buffer<uint8_t>::Copy(env, buffer.data(), length);
}

Napi::Value GetSystemInfo(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Object sysInfo = Napi::Object::New(env);

    // Version information
    Napi::Object version = Napi::Object::New(env);
    version.Set("package", Napi::String::New(env, "0.1.0")); // From package.json
    version.Set("pqmagic", Napi::String::New(env, PQMAGIC_version()));
    version.Set("wrapper", Napi::String::New(env, PQMAGIC_WRAPPER_VERSION));
    sysInfo.Set("version", version);

    // Platform information
    Napi::Object platform = Napi::Object::New(env);
#if defined(__linux__)
    platform.Set("os", Napi::String::New(env, "linux"));
#elif defined(__APPLE__)
    platform.Set("os", Napi::String::New(env, "darwin"));
#elif defined(_WIN32)
    platform.Set("os", Napi::String::New(env, "win32"));
#else
    platform.Set("os", Napi::String::New(env, "unknown"));
#endif

#if defined(__x86_64__) || defined(_M_X64)
    platform.Set("arch", Napi::String::New(env, "x64"));
#elif defined(__aarch64__) || defined(_M_ARM64)
    platform.Set("arch", Napi::String::New(env, "arm64"));
#elif defined(__i386__) || defined(_M_IX86)
    platform.Set("arch", Napi::String::New(env, "ia32"));
#else
    platform.Set("arch", Napi::String::New(env, "unknown"));
#endif

    sysInfo.Set("platform", platform);

    return sysInfo;
}

void InitUtils(Napi::Env env, Napi::Object exports) {
    exports.Set("getVersion", Napi::Function::New(env, GetVersion));
    exports.Set("secureRandom", Napi::Function::New(env, SecureRandom));
    exports.Set("getSystemInfo", Napi::Function::New(env, GetSystemInfo));
}