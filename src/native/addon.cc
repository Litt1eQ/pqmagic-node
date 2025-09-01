#include <napi.h>
#include <pqmagic_wrapper.h>

// Forward declarations
Napi::Object InitKem(Napi::Env env, Napi::Object exports);
Napi::Object InitSig(Napi::Env env, Napi::Object exports);
void InitUtils(Napi::Env env, Napi::Object exports);

Napi::Value IsSupported(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1) {
        Napi::TypeError::New(env, "Expected algorithm name").ThrowAsJavaScriptException();
        return env.Null();
    }

    if (!info[0].IsString()) {
        Napi::TypeError::New(env, "Algorithm name must be a string").ThrowAsJavaScriptException();
        return env.Null();
    }

    std::string alg_name = info[0].As<Napi::String>().Utf8Value();
    
    // Check if it's a KEM algorithm
    if (PQMAGIC_KEM_alg_is_enabled(alg_name.c_str())) {
        return Napi::Boolean::New(env, true);
    }
    
    // Check if it's a signature algorithm
    if (PQMAGIC_SIG_alg_is_enabled(alg_name.c_str())) {
        return Napi::Boolean::New(env, true);
    }
    
    return Napi::Boolean::New(env, false);
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    // Initialize PQMagic
    PQMAGIC_init();
    
    // Export algorithm support check
    exports.Set(Napi::String::New(env, "isSupported"), Napi::Function::New(env, IsSupported));
    
    // Initialize KEM, Signature, and Utility modules
    InitKem(env, exports);
    InitSig(env, exports);
    InitUtils(env, exports);
    
    return exports;
}

NODE_API_MODULE(pqmagic_node, Init)