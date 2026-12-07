# libFuzzer targets of the C API (clang): what its readers take from bytes
# they did not write, through the C functions. The fuzz preset builds them
# with ASan and UBSan; corpus/<target> holds their seeds. The C++ library's
# own targets are cpp/tests/fuzz.
if (NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "LANTERN_C_BUILD_FUZZERS needs clang (libFuzzer)")
endif ()

foreach (target readers)
    add_executable(lantern_c_fuzz_${target} fuzz_${target}.c)
    target_link_libraries(lantern_c_fuzz_${target} PRIVATE Lantern::c_static)
    target_link_options(lantern_c_fuzz_${target} PRIVATE -fsanitize=fuzzer)
    set_target_properties(lantern_c_fuzz_${target} PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
    lantern_c_warnings(lantern_c_fuzz_${target})
endforeach ()
