#include <napi.h>
#include <pqmagic_wrapper.h>
#include <memory>
#include <vector>

class KemWrapper : public Napi::ObjectWrap<KemWrapper> {
private:
    PQMAGIC_KEM* kem_;
    std::string algorithm_name_;

public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports) {
        Napi::HandleScope scope(env);

        Napi::Function func = DefineClass(env, "KEM", {
            InstanceMethod("getAlgorithmName", &KemWrapper::GetAlgorithmName),
            InstanceMethod("getAlgorithmDetails", &KemWrapper::GetAlgorithmDetails),
            InstanceMethod("generateKeypairSync", &KemWrapper::GenerateKeypairSync),
            InstanceMethod("encapsulateSync", &KemWrapper::EncapsulateSync),
            InstanceMethod("decapsulateSync", &KemWrapper::DecapsulateSync),
            InstanceMethod("generateKeypair", &KemWrapper::GenerateKeypair),
            InstanceMethod("encapsulate", &KemWrapper::Encapsulate),
            InstanceMethod("decapsulate", &KemWrapper::Decapsulate)
        });

        exports.Set("KEM", func);
        return exports;
    }

    KemWrapper(const Napi::CallbackInfo& info) : Napi::ObjectWrap<KemWrapper>(info) {
        Napi::Env env = info.Env();
        Napi::HandleScope scope(env);

        if (info.Length() < 1 || !info[0].IsString()) {
            Napi::TypeError::New(env, "Algorithm name must be a string").ThrowAsJavaScriptException();
            return;
        }

        algorithm_name_ = info[0].As<Napi::String>().Utf8Value();
        kem_ = PQMAGIC_KEM_new(algorithm_name_.c_str());

        if (!kem_) {
            Napi::Error::New(env, "Failed to create KEM instance for algorithm: " + algorithm_name_).ThrowAsJavaScriptException();
            return;
        }
    }

    ~KemWrapper() {
        if (kem_) {
            PQMAGIC_KEM_free(kem_);
        }
    }

    Napi::Value GetAlgorithmName(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        return Napi::String::New(env, algorithm_name_);
    }

    Napi::Value GetAlgorithmDetails(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        Napi::Object details = Napi::Object::New(env);

        details.Set("algorithm", Napi::String::New(env, kem_->method_name));
        details.Set("version", Napi::String::New(env, kem_->alg_version ? kem_->alg_version : "unknown"));
        details.Set("publicKeyLength", Napi::Number::New(env, kem_->length_public_key));
        details.Set("secretKeyLength", Napi::Number::New(env, kem_->length_secret_key));
        details.Set("ciphertextLength", Napi::Number::New(env, kem_->length_ciphertext));
        details.Set("sharedSecretLength", Napi::Number::New(env, kem_->length_shared_secret));
        details.Set("claimedNistLevel", Napi::Number::New(env, kem_->claimed_nist_level));
        details.Set("isIndCca", Napi::Boolean::New(env, kem_->ind_cca));

        return details;
    }

    Napi::Value GenerateKeypairSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        std::vector<uint8_t> public_key(kem_->length_public_key);
        std::vector<uint8_t> secret_key(kem_->length_secret_key);

        PQMAGIC_STATUS status = PQMAGIC_KEM_keypair(kem_, public_key.data(), secret_key.data());
        if (status != PQMAGIC_SUCCESS) {
            Napi::Error::New(env, "Key generation failed").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Object result = Napi::Object::New(env);
        result.Set("publicKey", Napi::Buffer<uint8_t>::Copy(env, public_key.data(), kem_->length_public_key));
        result.Set("secretKey", Napi::Buffer<uint8_t>::Copy(env, secret_key.data(), kem_->length_secret_key));

        return result;
    }

    Napi::Value EncapsulateSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (info.Length() < 1 || !info[0].IsBuffer()) {
            Napi::TypeError::New(env, "Expected public key as Buffer").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> public_key_buf = info[0].As<Napi::Buffer<uint8_t>>();
        if (public_key_buf.Length() != kem_->length_public_key) {
            Napi::TypeError::New(env, "Invalid public key length").ThrowAsJavaScriptException();
            return env.Null();
        }

        std::vector<uint8_t> ciphertext(kem_->length_ciphertext);
        std::vector<uint8_t> shared_secret(kem_->length_shared_secret);

        PQMAGIC_STATUS status = PQMAGIC_KEM_encaps(kem_, ciphertext.data(), shared_secret.data(), public_key_buf.Data());
        if (status != PQMAGIC_SUCCESS) {
            Napi::Error::New(env, "Encapsulation failed").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Object result = Napi::Object::New(env);
        result.Set("ciphertext", Napi::Buffer<uint8_t>::Copy(env, ciphertext.data(), kem_->length_ciphertext));
        result.Set("sharedSecret", Napi::Buffer<uint8_t>::Copy(env, shared_secret.data(), kem_->length_shared_secret));

        return result;
    }

    Napi::Value DecapsulateSync(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();

        if (info.Length() < 2 || !info[0].IsBuffer() || !info[1].IsBuffer()) {
            Napi::TypeError::New(env, "Expected ciphertext and secret key as Buffers").ThrowAsJavaScriptException();
            return env.Null();
        }

        Napi::Buffer<uint8_t> ciphertext_buf = info[0].As<Napi::Buffer<uint8_t>>();
        Napi::Buffer<uint8_t> secret_key_buf = info[1].As<Napi::Buffer<uint8_t>>();

        if (ciphertext_buf.Length() != kem_->length_ciphertext) {
            Napi::TypeError::New(env, "Invalid ciphertext length").ThrowAsJavaScriptException();
            return env.Null();
        }

        if (secret_key_buf.Length() != kem_->length_secret_key) {
            Napi::TypeError::New(env, "Invalid secret key length").ThrowAsJavaScriptException();
            return env.Null();
        }

        std::vector<uint8_t> shared_secret(kem_->length_shared_secret);

        PQMAGIC_STATUS status = PQMAGIC_KEM_decaps(kem_, shared_secret.data(), ciphertext_buf.Data(), secret_key_buf.Data());
        if (status != PQMAGIC_SUCCESS) {
            Napi::Error::New(env, "Decapsulation failed").ThrowAsJavaScriptException();
            return env.Null();
        }

        return Napi::Buffer<uint8_t>::Copy(env, shared_secret.data(), kem_->length_shared_secret);
    }

    // Async versions using worker threads
    Napi::Value GenerateKeypair(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        
        // For now, return a Promise that resolves with the sync result
        // In a full implementation, this would use a proper worker thread
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = GenerateKeypairSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value Encapsulate(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = EncapsulateSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }

    Napi::Value Decapsulate(const Napi::CallbackInfo& info) {
        Napi::Env env = info.Env();
        auto deferred = Napi::Promise::Deferred::New(env);
        
        try {
            auto result = DecapsulateSync(info);
            deferred.Resolve(result);
        } catch (const std::exception& e) {
            deferred.Reject(Napi::Error::New(env, e.what()).Value());
        }
        
        return deferred.Promise();
    }
};

// Utility functions
Napi::Value GetEnabledKems(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Array result = Napi::Array::New(env);

    int count = PQMAGIC_KEM_alg_count();
    uint32_t js_index = 0;

    for (int i = 0; i < count; i++) {
        const char* alg_name = PQMAGIC_KEM_alg_identifier(i);
        if (alg_name && PQMAGIC_KEM_alg_is_enabled(alg_name)) {
            result.Set(js_index++, Napi::String::New(env, alg_name));
        }
    }

    return result;
}

Napi::Value IsKemSupported(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected algorithm name as string").ThrowAsJavaScriptException();
        return env.Null();
    }

    std::string alg_name = info[0].As<Napi::String>().Utf8Value();
    bool supported = PQMAGIC_KEM_alg_is_enabled(alg_name.c_str());

    return Napi::Boolean::New(env, supported);
}

Napi::Object InitKem(Napi::Env env, Napi::Object exports) {
    KemWrapper::Init(env, exports);
    
    exports.Set("getEnabledKems", Napi::Function::New(env, GetEnabledKems));
    exports.Set("isKemSupported", Napi::Function::New(env, IsKemSupported));
    
    return exports;
}