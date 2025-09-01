#include <napi.h>
#include <pqmagic_wrapper.h>
#include <memory>
#include <vector>
#include <algorithm>
#include <string>
#include <cstdio>

class SigWrapper : public Napi::ObjectWrap<SigWrapper> {
private:
    PQMAGIC_SIG* sig_;
    std::string algorithm_name_;

public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports) {
        Napi::HandleScope scope(env);

        Napi::Function func = DefineClass(env, "Signature", {
            InstanceMethod("getAlgorithmName", &SigWrapper::GetAlgorithmName),
            InstanceMethod("getAlgorithmDetails", &SigWrapper::GetAlgorithmDetails),
            InstanceMethod("generateKeypairSync", &SigWrapper::GenerateKeypairSync),
            InstanceMethod("signSync", &SigWrapper::SignSync),
            InstanceMethod("verifySync", &SigWrapper::VerifySync),
            InstanceMethod("signWithContextSync", &SigWrapper::SignWithContextSync),
            InstanceMethod("verifyWithContextSync", &SigWrapper::VerifyWithContextSync),
            InstanceMethod("signWithNewKeySync", &SigWrapper::SignWithNewKeySync),
            InstanceMethod("generateKeypair", &SigWrapper::GenerateKeypair),
            InstanceMethod("sign", &SigWrapper::Sign),
            InstanceMethod("verify", &SigWrapper::Verify),
            InstanceMethod("signWithContext", &SigWrapper::SignWithContext),
            InstanceMethod("verifyWithContext", &SigWrapper::VerifyWithContext),
            InstanceMethod("signWithNewKey", &SigWrapper::SignWithNewKey)
        });

        exports.Set("Signature", func);
        return exports;
    }

    SigWrapper(const Napi::CallbackInfo& info) : Napi::ObjectWrap<SigWrapper>(info) {
        Napi::Env env = info.Env();
        Napi::HandleScope scope(env);

        if (info.Length() < 1 || !info[0].IsString()) {
            Napi::TypeError::New(env, "Algorithm name must be a string").ThrowAsJavaScriptException();
            return;
        }

        algorithm_name_ = info[0].As<Napi::String>().Utf8Value();
        sig_ = PQMAGIC_SIG_new(algorithm_name_.c_str());

        if (!sig_) {
            Napi::Error::New(env, "Failed to create Signature instance for algorithm: " + algorithm_name_).ThrowAsJavaScriptException();
            return;
        }
    }

    ~SigWrapper() {
        if (sig_) {
            PQMAGIC_SIG_free(sig_);
        }
    }

    Napi::Value GetAlgorithmName(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        return Napi::String::New(env, algorithm_name_);
    }

    Napi::Value GetAlgorithmDetails(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        Napi::Object details = Napi::Object::New(env);

        details.Set("algorithm", Napi::String::New(env, sig_->method_name));
        details.Set("version", Napi::String::New(env, sig_->alg_version ? sig_->alg_version : "unknown"));
        details.Set("publicKeyLength", Napi::Number::New(env, sig_->length_public_key));
        details.Set("secretKeyLength", Napi::Number::New(env, sig_->length_secret_key));
        details.Set("signatureLength", Napi::Number::New(env, sig_->length_signature));
        details.Set("claimedNistLevel", Napi::Number::New(env, sig_->claimed_nist_level));
        details.Set("isEufCma", Napi::Boolean::New(env, sig_->euf_cma));
        details.Set("isSufCma", Napi::Boolean::New(env, sig_->suf_cma));
        details.Set("supportsContextString", Napi::Boolean::New(env, sig_->sig_with_ctx_support));

        return details;
    }

    Napi::Value GenerateKeypairSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        std::vector<uint8_t> public_key(sig_->length_public_key);
        std::vector<uint8_t> secret_key(sig_->length_secret_key);

        PQMAGIC_STATUS status = PQMAGIC_SIG_keypair(sig_, public_key.data(), secret_key.data());
        if (status != PQMAGIC_SUCCESS) {
            Napi::Error::New(env, "Key generation failed").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Object result = Napi::Object::New(env);
        result.Set("publicKey", Napi::Buffer<uint8_t>::Copy(env, public_key.data(), sig_->length_public_key));
        result.Set("secretKey", Napi::Buffer<uint8_t>::Copy(env, secret_key.data(), sig_->length_secret_key));

        return result;
    }

    Napi::Value SignSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (info.Length() < 2 || !info[0].IsBuffer() || !info[1].IsBuffer()) {
            Napi::TypeError::New(env, "Expected message and secret key as Buffers").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> message_buf = info[0].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> secret_key_buf = info[1].As<Napi::Buffer<uint8_t>>();

        if (secret_key_buf.Length() != sig_->length_secret_key) {
            Napi::TypeError::New(env, "Invalid secret key length").ThrowAsJavaScriptException();
            return env.Null();
        }

        std::vector<uint8_t> signature(sig_->length_signature);
        size_t sig_len;

        PQMAGIC_STATUS status = PQMAGIC_SIG_sign(sig_, signature.data(), &sig_len,
                                                 message_buf.Data(), message_buf.Length(),
                                                 secret_key_buf.Data());
        if (status != PQMAGIC_SUCCESS) {
            std::string error_msg = "Signing failed for " + algorithm_name_ + " with status: " + std::to_string(status);
            Napi::Error::New(env, error_msg).ThrowAsJavaScriptException();
            return env.Null();
        }


        return Napi::Buffer<uint8_t>::Copy(env, signature.data(), sig_len);
    }

    Napi::Value VerifySync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (info.Length() < 3 || !info[0].IsBuffer() || !info[1].IsBuffer() || !info[2].IsBuffer()) {
            Napi::TypeError::New(env, "Expected message, signature, and public key as Buffers").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> message_buf = info[0].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> signature_buf = info[1].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> public_key_buf = info[2].As<Napi::Buffer<uint8_t>>();

        if (public_key_buf.Length() != sig_->length_public_key) {
            Napi::TypeError::New(env, "Invalid public key length").ThrowAsJavaScriptException();
            return env.Null();
        }

        PQMAGIC_STATUS status = PQMAGIC_SIG_verify(sig_,
                                                   message_buf.Data(), message_buf.Length(),
                                                   signature_buf.Data(), signature_buf.Length(),
                                                   public_key_buf.Data());


        return Napi::Boolean::New(env, status == PQMAGIC_SUCCESS);
    }

    Napi::Value SignWithContextSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (!sig_->sig_with_ctx_support) {
            Napi::Error::New(env, "Algorithm does not support context strings").ThrowAsJavaScriptException();
            return env.Null();
        }

        if (info.Length() < 3 || !info[0].IsBuffer() || !info[1].IsBuffer() || !info[2].IsBuffer()) {
            Napi::TypeError::New(env, "Expected message, context, and secret key as Buffers").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> message_buf = info[0].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> context_buf = info[1].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> secret_key_buf = info[2].As<Napi::Buffer<uint8_t>>();

        if (secret_key_buf.Length() != sig_->length_secret_key) {
            Napi::TypeError::New(env, "Invalid secret key length").ThrowAsJavaScriptException();
            return env.Null();
        }

        std::vector<uint8_t> signature(sig_->length_signature);
        size_t sig_len;

        PQMAGIC_STATUS status = PQMAGIC_SIG_sign_with_ctx_str(sig_, signature.data(), &sig_len,
                                                              message_buf.Data(), message_buf.Length(),
                                                              context_buf.Data(), context_buf.Length(),
                                                              secret_key_buf.Data());
        if (status != PQMAGIC_SUCCESS) {
            Napi::Error::New(env, "Signing with context failed").ThrowAsJavaScriptException();
            return env.Null();
        }

        return Napi::Buffer<uint8_t>::Copy(env, signature.data(), sig_len);
    }

    Napi::Value VerifyWithContextSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (!sig_->sig_with_ctx_support) {
            Napi::Error::New(env, "Algorithm does not support context strings").ThrowAsJavaScriptException();
            return env.Null();
        }

        if (info.Length() < 4 || !info[0].IsBuffer() || !info[1].IsBuffer() || 
            !info[2].IsBuffer() || !info[3].IsBuffer()) {
            Napi::TypeError::New(env, "Expected message, signature, context, and public key as Buffers").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> message_buf = info[0].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> signature_buf = info[1].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> context_buf = info[2].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> public_key_buf = info[3].As<Napi::Buffer<uint8_t>>();

        if (public_key_buf.Length() != sig_->length_public_key) {
            Napi::TypeError::New(env, "Invalid public key length").ThrowAsJavaScriptException();
            return env.Null();
        }

        PQMAGIC_STATUS status = PQMAGIC_SIG_verify_with_ctx_str(sig_,
                                                                message_buf.Data(), message_buf.Length(),
                                                                signature_buf.Data(), signature_buf.Length(),
                                                                context_buf.Data(), context_buf.Length(),
                                                                public_key_buf.Data());

        return Napi::Boolean::New(env, status == PQMAGIC_SUCCESS);
    }

    Napi::Value SignWithNewKeySync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (info.Length() < 1 || !info[0].IsBuffer()) {
            Napi::TypeError::New(env, "Expected message as Buffer").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> message_buf = info[0].As<Napi::Buffer<uint8_t>>();

        // Generate new keypair
        std::vector<uint8_t> public_key(sig_->length_public_key);
        std::vector<uint8_t> secret_key(sig_->length_secret_key);

        PQMAGIC_STATUS status = PQMAGIC_SIG_keypair(sig_, public_key.data(), secret_key.data());
        if (status != PQMAGIC_SUCCESS) {
            Napi::Error::New(env, "Key generation failed").ThrowAsJavaScriptException();
            return env.Null();
        }

        // Sign the message
        std::vector<uint8_t> signature(sig_->length_signature);
        size_t sig_len;

        status = PQMAGIC_SIG_sign(sig_, signature.data(), &sig_len,
                                  message_buf.Data(), message_buf.Length(),
                                  secret_key.data());
        if (status != PQMAGIC_SUCCESS) {
            std::string error_msg = "Signing failed for " + algorithm_name_ + " with status: " + std::to_string(status);
            Napi::Error::New(env, error_msg).ThrowAsJavaScriptException();
            return env.Null();
        }

        // Return both signature and keypair
        Napi::Object result = Napi::Object::New(env);
        result.Set("signature", Napi::Buffer<uint8_t>::Copy(env, signature.data(), sig_len));
        
        Napi::Object keyPair = Napi::Object::New(env);
        keyPair.Set("publicKey", Napi::Buffer<uint8_t>::Copy(env, public_key.data(), sig_->length_public_key));
        keyPair.Set("secretKey", Napi::Buffer<uint8_t>::Copy(env, secret_key.data(), sig_->length_secret_key));
        result.Set("keyPair", keyPair);

        return result;
    }


    // Async versions (simplified for now - in production, use proper worker threads)
    Napi::Value GenerateKeypair(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = GenerateKeypairSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value Sign(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = SignSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value Verify(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = VerifySync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value SignWithContext(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = SignWithContextSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value VerifyWithContext(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = VerifyWithContextSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value SignWithNewKey(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = SignWithNewKeySync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }
};

// Utility functions
Napi::Value GetEnabledSigs(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Array result = Napi::Array::New(env);

    int count = PQMAGIC_SIG_alg_count();
    uint32_t js_index = 0;

    for (int i = 0; i < count; i++) {
        const char* alg_name = PQMAGIC_SIG_alg_identifier(i);
        if (alg_name && PQMAGIC_SIG_alg_is_enabled(alg_name)) {
            result.Set(js_index++, Napi::String::New(env, alg_name));
        }
    }

    return result;
}

Napi::Value IsSigSupported(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected algorithm name as string").ThrowAsJavaScriptException();
        return env.Null();
    }

    std::string alg_name = info[0].As<Napi::String>().Utf8Value();
    bool supported = PQMAGIC_SIG_alg_is_enabled(alg_name.c_str());

    return Napi::Boolean::New(env, supported);
}

Napi::Value SupportsContextString(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected algorithm name as string").ThrowAsJavaScriptException();
        return env.Null();
    }

    std::string alg_name = info[0].As<Napi::String>().Utf8Value();
    bool supports = PQMAGIC_SIG_supports_ctx_str(alg_name.c_str());

    return Napi::Boolean::New(env, supports);
}

Napi::Object InitSig(Napi::Env env, Napi::Object exports) {
    SigWrapper::Init(env, exports);
    
    exports.Set("getEnabledSigs", Napi::Function::New(env, GetEnabledSigs));
    exports.Set("isSigSupported", Napi::Function::New(env, IsSigSupported));
    exports.Set("supportsContextString", Napi::Function::New(env, SupportsContextString));
    
    return exports;
}