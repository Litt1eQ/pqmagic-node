{
  "targets": [
    {
      "target_name": "pqmagic_node",
      "sources": [
        "src/native/addon.cc",
        "src/native/kem.cc",
        "src/native/sig.cc",
        "src/native/utils.cc"
      ],
      "include_dirs": [
        "<!@(node -p \"require('node-addon-api').include\")",
        "/usr/local/include"
      ],
      "libraries": [
        "-lpqmagic_wrapper"
      ],
      "library_dirs": [
        "/usr/local/lib"
      ],
      "defines": [
        "NAPI_DISABLE_CPP_EXCEPTIONS"
      ],
      "cflags!": ["-fno-exceptions"],
      "cflags_cc!": ["-fno-exceptions"],
      "cflags_cc": [
        "-std=c++17",
        "-O3"
      ],
      "xcode_settings": {
        "GCC_ENABLE_CPP_EXCEPTIONS": "YES",
        "CLANG_CXX_LIBRARY": "libc++",
        "MACOSX_DEPLOYMENT_TARGET": "10.7",
        "OTHER_CPLUSPLUSFLAGS": ["-std=c++17", "-O3"],
        "OTHER_LDFLAGS": ["-Wl,-rpath,/usr/local/lib"]
      },
      "msvs_settings": {
        "VCCLCompilerTool": {
          "ExceptionHandling": 1,
          "AdditionalOptions": ["/std:c++17"]
        }
      },
      "conditions": [
        ["OS=='win'", {
          "defines": ["_WIN32_WINNT=0x0600"]
        }],
        ["OS=='linux'", {
          "cflags": ["-fPIC"],
          "cflags_cc": ["-fPIC"],
          "ldflags": ["-Wl,-rpath,/usr/local/lib"]
        }]
      ]
    }
  ]
}