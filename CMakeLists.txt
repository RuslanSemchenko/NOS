cmake_minimum_required(VERSION 3.20)
project(NOS VERSION 0.2.0 LANGUAGES CXX)

# Strict ISO C++23 — no GNU/MSVC dialect extensions.
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(NOS_BUILD_TESTS "Build unit/statistical tests" ON)
option(NOS_BUILD_FUZZ  "Build fuzz targets (libFuzzer on Clang, standalone driver elsewhere)" OFF)
option(NOS_BUILD_TOOLS "Build the nos CLI" ON)
option(NOS_BUILD_BENCH "Build benchmarks" OFF)
option(NOS_SANITIZE    "Enable ASan+UBSan" OFF)

if(NOS_SANITIZE AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(nos
  src/nos.cpp src/random.cpp src/encoding.cpp src/sponge.cpp src/hash.cpp src/drbg.cpp
  src/pwhash.cpp src/stream.cpp src/file.cpp src/siv.cpp src/shamir.cpp src/ratchet.cpp src/sign.cpp src/q.cpp src/x.cpp)
add_library(nos::nos ALIAS nos)
target_include_directories(nos PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_features(nos PUBLIC cxx_std_23)
if(WIN32)
  target_link_libraries(nos PRIVATE bcrypt)
endif()

# Primary toolchain is Clang 23; keep warnings fatal everywhere we can.
if(MSVC)
  target_compile_options(nos PRIVATE /W4 /WX /permissive- /Zc:__cplusplus)
else()
  target_compile_options(nos PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    -Wshadow -Wformat=2
    -Wnull-dereference
    -Wundef
    -Wdouble-promotion
    -Wno-unused-parameter)
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(nos PRIVATE
      -Wthread-safety
      -Wconditional-uninitialized
      -Wrange-loop-analysis
      -Wcomma)
  endif()
endif()

if(NOS_BUILD_TOOLS)
  add_executable(nos_cli tools/nos_cli.cpp)
  set_target_properties(nos_cli PROPERTIES OUTPUT_NAME nos)
  target_link_libraries(nos_cli PRIVATE nos)
  add_executable(nos_analysis tools/nos_analysis.cpp)
  target_link_libraries(nos_analysis PRIVATE nos)
  foreach(t nos_kat nos_cryptanalysis nos_stream nos_dudect)
    add_executable(${t} tools/${t}.cpp)
    target_link_libraries(${t} PRIVATE nos)
  endforeach()
  find_path(NOS_TESTU01_INC testu01/bbattery.h)
  find_library(NOS_TESTU01_LIB testu01)
  find_library(NOS_PROBDIST_LIB testu01probdist)
  find_library(NOS_MYLIB_LIB testu01mylib)
  if(NOS_TESTU01_INC AND NOS_TESTU01_LIB AND NOS_PROBDIST_LIB AND NOS_MYLIB_LIB)
    add_executable(nos_testu01 tools/nos_testu01.cpp)
    target_include_directories(nos_testu01 PRIVATE ${NOS_TESTU01_INC})
    target_link_libraries(nos_testu01 PRIVATE nos ${NOS_TESTU01_LIB} ${NOS_PROBDIST_LIB} ${NOS_MYLIB_LIB} m)
  endif()
  find_path(NOS_VALGRIND_INC valgrind/memcheck.h)
  if(NOS_VALGRIND_INC)
    add_executable(nos_ctgrind tools/nos_ctgrind.cpp)
    target_include_directories(nos_ctgrind PRIVATE ${NOS_VALGRIND_INC})
    target_link_libraries(nos_ctgrind PRIVATE nos)
  endif()
endif()

if(NOS_BUILD_BENCH)
  add_executable(nos_bench bench/bench_nos.cpp)
  target_link_libraries(nos_bench PRIVATE nos)
endif()

if(NOS_BUILD_TESTS)
  enable_testing()
  foreach(t test_nos test_features test_q test_x test_regress)
    add_executable(${t} tests/${t}.cpp)
    target_link_libraries(${t} PRIVATE nos)
    add_test(NAME ${t} COMMAND ${t})
  endforeach()
  add_executable(test_kat tests/test_kat.cpp)
  target_link_libraries(test_kat PRIVATE nos)
  target_compile_definitions(test_kat PRIVATE NOS_KAT_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/kat.txt")
  add_test(NAME test_kat COMMAND test_kat)
endif()

if(NOS_BUILD_FUZZ)
  enable_testing()
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT MSVC)
    # Instrument the library too, otherwise libFuzzer sees no coverage inside nos.
    target_compile_options(nos PRIVATE -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all)
    target_link_options(nos PUBLIC -fsanitize=address,undefined)
  endif()
  foreach(t fuzz_open fuzz_permutation fuzz_verify fuzz_parse fuzz_q fuzz_x)
    add_executable(${t} fuzz/${t}.cpp)
    target_link_libraries(${t} PRIVATE nos)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND NOT MSVC)
      target_compile_options(${t} PRIVATE -fsanitize=fuzzer,address,undefined)
      target_link_options(${t} PRIVATE -fsanitize=fuzzer,address,undefined)
    else()
      target_sources(${t} PRIVATE fuzz/standalone_main.cpp)
      add_test(NAME ${t} COMMAND ${t})
      set_tests_properties(${t} PROPERTIES ENVIRONMENT "NOS_FUZZ_ITERS=20000")
    endif()
  endforeach()
endif()
