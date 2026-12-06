cmake_minimum_required(VERSION 3.20)
project(relayup
  VERSION 0.5.1
  LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  # 源码含中文注释/错误信息；没有 /utf-8 时 MSVC 会按 936 代码页解析导致 C2001。
  add_compile_options(/utf-8)
endif()
if(WIN32)
  # libarchive 的 archive.h 在 Windows 上默认按 dllimport 声明符号；
  # 静态库消费端必须定义 LIBARCHIVE_STATIC，否则链接出现 __imp_ 未解析。
  add_compile_definitions(LIBARCHIVE_STATIC)
endif()

# 固定版本的进程内归档依赖；不查找或链接系统 zlib/libarchive。
add_library(relayup_zlib STATIC
  third_party/zlib/adler32.c third_party/zlib/compress.c third_party/zlib/crc32.c
  third_party/zlib/deflate.c third_party/zlib/gzclose.c third_party/zlib/gzlib.c
  third_party/zlib/gzread.c third_party/zlib/gzwrite.c third_party/zlib/infback.c
  third_party/zlib/inffast.c third_party/zlib/inflate.c third_party/zlib/inftrees.c
  third_party/zlib/trees.c third_party/zlib/uncompr.c third_party/zlib/zutil.c
)
target_include_directories(relayup_zlib PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib>)
if(NOT WIN32)
  target_compile_definitions(relayup_zlib PRIVATE HAVE_UNISTD_H)
endif()
add_library(ZLIB::ZLIB ALIAS relayup_zlib)
set(ZLIB_LIBRARY relayup_zlib CACHE STRING "Vendored zlib target" FORCE)
set(ZLIB_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib" CACHE PATH
    "Vendored zlib headers" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "Build static dependencies" FORCE)
set(ENABLE_ZLIB ON CACHE BOOL "" FORCE)
# WERROR 必须显式关闭：libarchive 在 Debug 下默认开启 -Werror，会让 vendored 源码的
# 无害告警在不同 GCC 版本（如 ubuntu-latest）上直接打断构建。
foreach(feature MBEDTLS NETTLE OPENSSL LIBB2 LZ4 LZO LZMA ZSTD BZip2 LIBXML2 EXPAT
                PCREPOSIX PCRE2POSIX LIBGCC CNG TAR CPIO CAT UNZIP XATTR ACL ICONV
                WERROR TEST COVERAGE INSTALL)
  set(ENABLE_${feature} OFF CACHE BOOL "" FORCE)
endforeach()
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
# 读取归档不需要 POSIX regex；MSVC 没有 regcomp，保持 AUTO 会让 libarchive
# 进入 PCREPOSIX/LIBGCC 分支并直接 FATAL。
set(POSIX_REGEX_LIB "NONE" CACHE STRING "Vendored reader needs no POSIX regex" FORCE)
set(RELAYUP_MINIMAL_READER ON CACHE BOOL "Build only ZIP/tar/gzip reader sources" FORCE)
add_subdirectory(third_party/libarchive EXCLUDE_FROM_ALL)
# SDK 只暴露 relayup 自己的头文件；archive 头文件仅在构建树中供内部编译使用，
# BUILD_INTERFACE 会在 install(EXPORT) 时被剥离。
set_target_properties(archive_static PROPERTIES INTERFACE_INCLUDE_DIRECTORIES
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/libarchive/libarchive>")

add_library(relayup_core STATIC
  src/mini_json.cpp
  src/base64.cpp
  src/envelope.cpp
  src/sha256.cpp
  src/binary_delta.cpp
  src/binary_delta_create.cpp
  src/verifier.cpp
  src/signer.cpp
  src/random.cpp
  third_party/tweetnacl/tweetnacl.c
  src/journal.cpp
  src/lock.cpp
  src/provider_file.cpp
  src/http_provider.cpp
  src/http_provider_download.cpp
  src/http_security.cpp
  src/archive.cpp
  src/applier.cpp
  src/transaction.cpp
  src/transaction_apply.cpp
  src/health_common.cpp
  src/ffi.cpp
  src/platform_signature.cpp
  src/platform_info.cpp
  src/isolation.cpp
  src/helper_protocol.cpp
  src/helper_config_file.cpp
  src/update_manager.cpp
  src/update_manager_stage.cpp
  src/update_manager_apply.cpp
  src/update_state.cpp
  src/auto_check.cpp
  src/self_update.cpp
  src/bootstrap.cpp
)

# UI 层独立成可选静态库：更新器、纯 C ABI 与精简宿主无需链接控制台/WebView 代码。
add_library(relayup_ui STATIC
  src/ui.cpp
  src/webview_ui.cpp
)
target_link_libraries(relayup_ui PUBLIC relayup_core)
set_target_properties(relayup_ui PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(APPLE)
  enable_language(OBJCXX)
  set(CMAKE_OBJCXX_STANDARD 23)
  set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)
  target_sources(relayup_core PRIVATE
    src/process_posix.cpp
    src/health_posix.cpp
    src/http_transport_mac.mm
    src/helper_client_mac.mm
  )
  find_library(SECURITY_FRAMEWORK Security REQUIRED)
  set_source_files_properties(src/http_transport_mac.mm src/helper_client_mac.mm
    PROPERTIES COMPILE_FLAGS "-fobjc-arc")
  find_library(FOUNDATION_FRAMEWORK Foundation REQUIRED)
  find_library(CFNETWORK_FRAMEWORK CFNetwork REQUIRED)
  target_link_libraries(relayup_core PUBLIC ${FOUNDATION_FRAMEWORK}
    ${SECURITY_FRAMEWORK} ${CFNETWORK_FRAMEWORK})
elseif(WIN32)
  target_sources(relayup_core PRIVATE
    src/process_win.cpp
    src/spawn_token_win.cpp
    src/transaction_acl_win.cpp
    src/argv_utf8.cpp
    src/health_win.cpp
    src/http_transport_win.cpp
    src/helper_client_win.cpp
  )
  target_link_libraries(relayup_core PUBLIC winhttp bcrypt wintrust crypt32 advapi32 shell32 userenv)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_package(CURL REQUIRED)
  target_sources(relayup_core PRIVATE
    src/process_posix.cpp
    src/health_posix.cpp
    src/http_transport_linux.cpp
    src/helper_client_linux.cpp
  )
  target_link_libraries(relayup_core PUBLIC CURL::libcurl)
else()
  message(FATAL_ERROR "relayup 目前只支持 macOS、Windows 与 Linux")
endif()

target_include_directories(relayup_core PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
  PRIVATE third_party/tweetnacl)
target_link_libraries(relayup_core PUBLIC archive_static relayup_zlib)
set_target_properties(relayup_core relayup_zlib archive_static PROPERTIES
  POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(relayup_core PRIVATE
  "RELAYUP_VERSION=\"${PROJECT_VERSION}\""
  "RELAYUP_BUILD_COMPILER=\"${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}\""
  "RELAYUP_BUILD_PLATFORM=\"${CMAKE_SYSTEM_NAME}\""
  "RELAYUP_BUILD_ARCH=\"${CMAKE_SYSTEM_PROCESSOR}\"")
# tweetnacl（Ed25519 参考实现）存在已知的负值左移 UB；vendored crypto 源码
# 不参与 UBSan 硬门禁，避免 sanitizer 构建被第三方源码打断。未开 sanitizer 时该选项无副作用。
set_source_files_properties(third_party/tweetnacl/tweetnacl.c PROPERTIES
  COMPILE_OPTIONS "-fno-sanitize=undefined")

add_executable(relayup_app app/relayup_main.cpp)
target_link_libraries(relayup_app PRIVATE relayup_core)

# 稳定 bootstrapper：监督 relayup_app、处理超时与兜底恢复，自身不参与自更新。
add_executable(relayup_boot app/bootstrap_main.cpp)
target_link_libraries(relayup_boot PRIVATE relayup_core)

add_executable(relayup_demo app/demo_main.cpp)
target_link_libraries(relayup_demo PRIVATE relayup_core)

add_executable(relayup_integration app/integration_main.cpp)
target_link_libraries(relayup_integration PRIVATE relayup_core)

add_executable(relayup_sign app/sign_main.cpp)
target_link_libraries(relayup_sign PRIVATE relayup_core)

add_executable(relayup_delta app/delta_main.cpp)
target_link_libraries(relayup_delta PRIVATE relayup_core)

if(APPLE)
  # 特权助手：LaunchDaemon 以 root 启动，提供 Mach service（XPC）。
  add_executable(relayup_helper app/helper_main.cpp)
  target_link_libraries(relayup_helper PRIVATE relayup_core ${SECURITY_FRAMEWORK})
elseif(WIN32)
  # 服务优先：同一二进制可由 SCM 以专用低权账户启动；一次性 UAC 模式由客户端显式 runas。
  # 外壳拆分：入口/UAC 流程、共享工具、命名管道服务、SCM/控制台外壳。
  add_executable(relayup_helper app/helper_main_win.cpp
    app/helper_win_common.cpp app/helper_win_pipe.cpp app/helper_win_service.cpp)
  target_link_libraries(relayup_helper PRIVATE relayup_core advapi32)
  target_link_options(relayup_helper PRIVATE
    "/MANIFESTUAC:level='asInvoker' uiAccess='false'")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # systemd 服务：root 运行，监听 Unix domain socket。
  add_executable(relayup_helper app/helper_main_linux.cpp)
  target_link_libraries(relayup_helper PRIVATE relayup_core)
endif()

# ---------------------------------------------------------------------------
# 测试按域拆分：core / http / archive / apply 四个二进制，ctest -j 并行执行，
# 故障域隔离（apply 域大量派生真实子进程，不再拖慢其它域的反馈）。
# 共享入口 run_test_suite 位于 test_support.h。
# ---------------------------------------------------------------------------
enable_testing()
add_executable(relayup_fake_worker tests/fake_worker.cpp)
target_link_libraries(relayup_fake_worker PRIVATE relayup_core)

add_executable(relayup_tests_core
  tests/test_main_core.cpp
  tests/test_core.cpp
  tests/test_manager.cpp
  tests/test_manager_features.cpp
  tests/test_tree_hash_vectors.cpp
  tests/test_protocol_vectors.cpp
  tests/test_webview_ui.cpp
  tests/test_helper_protocol.cpp
  tests/test_platform_isolation.cpp
  tests/test_security.cpp
  tests/test_bootstrap.cpp
)
add_executable(relayup_tests_http
  tests/test_main_http.cpp
  tests/test_http.cpp
  # test_http 的 HTTP 增量用例复用归档 fixture 构造 ZIP 产物。
  tests/archive_fixtures.cpp
)
add_executable(relayup_tests_archive
  tests/test_main_archive.cpp
  tests/test_archive_delta.cpp
  tests/archive_fixtures.cpp
  tests/test_archive_security.cpp
  tests/test_delta_streaming.cpp
)
add_executable(relayup_tests_apply
  tests/test_main_apply.cpp
  tests/test_apply_recovery.cpp
  tests/test_relaunch_api.cpp
  tests/test_transaction_acl.cpp
)

foreach(test_suite core http archive apply)
  target_link_libraries(relayup_tests_${test_suite} PRIVATE relayup_core relayup_ui)
  # 协议向量测试包含 src/health_internal.h；http 域直接覆盖 http_security 内部逻辑。
  target_include_directories(relayup_tests_${test_suite} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  add_dependencies(relayup_tests_${test_suite} relayup_fake_worker)
  if(WIN32)
    # 自签证书测试用 Winsock 探测本地端口。
    target_link_libraries(relayup_tests_${test_suite} PRIVATE ws2_32 psapi)
  endif()
endforeach()

# 灰度分桶共享向量由 relayup-rs 维护，C++ 测试消费同一份 JSON 锁定两端算法一致。
# 向量已 vendor 进 tests/vectors/（来自 relayup-rs 418be425f84687af928feb07991df2dc40606899，
# 2026-12-01），两端算法变更时需手动同步；也可用 -DRELAYUP_ROLLOUT_VECTORS=<path> 覆盖。
set(RELAYUP_ROLLOUT_VECTORS
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/rollout_buckets.json"
    CACHE FILEPATH "rollout 分桶共享向量（vendored，来自 relayup-rs）")
# 树哈希共享向量同样 vendor 进仓库，C++ 侧逐组物化后比对 expected。
set(RELAYUP_TREE_HASH_VECTORS_DEFAULT
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/tree_hash_vectors.json")
set(RELAYUP_TREE_HASH_VECTORS
    "${RELAYUP_TREE_HASH_VECTORS_DEFAULT}"
    CACHE FILEPATH "relayup-rs 维护的树哈希共享向量")
# 协议共享向量（health v2 消息、helper v2 请求/回复）vendor 在 tests/vectors/，
# 与 relayup-rs 同步；RELAYUP_PROTOCOL_VECTORS 环境变量可覆盖。
target_compile_definitions(relayup_tests_core PRIVATE
  "RELAYUP_ROLLOUT_VECTORS=\"${RELAYUP_ROLLOUT_VECTORS}\""
  "RELAYUP_TREE_HASH_VECTORS=\"${RELAYUP_TREE_HASH_VECTORS}\""
  "RELAYUP_PROTOCOL_VECTORS=\"${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/protocol_vectors.json\"")
# 构建期显式覆盖了默认路径时，文件缺失必须让测试失败而不是静默跳过。
if(NOT RELAYUP_TREE_HASH_VECTORS STREQUAL RELAYUP_TREE_HASH_VECTORS_DEFAULT)
  target_compile_definitions(relayup_tests_core PRIVATE RELAYUP_TREE_HASH_VECTORS_EXPLICIT=1)
endif()
# 安装脚本的 profile 复用/保留清理逻辑（临时目录模拟 C:\Users，不需要管理员）。
if(WIN32)
  add_test(NAME relayup_windows_helper_profile
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/test_windows_helper_profile.ps1")
  # 安装脚本重置 ACL 的吞错回归门：纯文本/AST 断言，不碰真实授权。
  add_test(NAME relayup_windows_install_helper_reset_parse
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/test_windows_install_helper_reset_parse.ps1")
endif()
# S3 取证剧本族的两道离线门（只进门件，真机剧本本身刻意不注册进 CI——
# 静态门第 7 节会对"真机剧本进 CMake"的回归直接判红）：
#   1) 文本/结构静态门：bash -n、BOM、SRC-LITERAL 与 src/app 交叉核对、
#      取证先于删树、恢复在 finally、哨兵可 grep、凭据字面量禁令。
find_program(RELAYUP_BASH NAMES bash)
if(RELAYUP_BASH)
  add_test(NAME relayup_ci_evidence_scripts_static
    COMMAND ${RELAYUP_BASH}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/test_ci_evidence_scripts_static.sh"
            "${CMAKE_CURRENT_SOURCE_DIR}")
endif()
#   2) 故障判据纯函数门：ParseFile 0 错 + AST 抽取 + `. $loader` 点源后跑夹具。
#      Windows 用 powershell；其他平台 -DRELAYUP_PWSH=<pwsh> 或 PATH 里有 pwsh 才挂。
if(WIN32)
  add_test(NAME relayup_ci_evidence_fault_harness_parse
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass -File
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/test_windows_fault_harness_parse.ps1")
else()
  if(NOT RELAYUP_PWSH)
    find_program(RELAYUP_PWSH NAMES pwsh)
  endif()
  if(RELAYUP_PWSH)
    add_test(NAME relayup_ci_evidence_fault_harness_parse
      COMMAND ${RELAYUP_PWSH} -NoProfile -File
              "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/test_windows_fault_harness_parse.ps1")
  endif()
endif()
add_test(NAME relayup_tests_core COMMAND relayup_tests_core)
add_test(NAME relayup_tests_http COMMAND relayup_tests_http)
add_test(NAME relayup_tests_archive COMMAND relayup_tests_archive)
add_test(NAME relayup_tests_apply COMMAND relayup_tests_apply)
set_tests_properties(relayup_tests_core PROPERTIES
  ENVIRONMENT "RELAYUP_INSTALLER_ASSETS=${CMAKE_CURRENT_SOURCE_DIR}/assets/installer")

# 纯 C 冒烟测试：只包含公开头文件 ffi.h，验证 C ABI 版本、check 与 stage。
# C++ 工具只负责生成离线签名 feed，冒烟程序本身不依赖任何 C++ 内部 API。
add_executable(relayup_c_abi_fixture tests/c_abi_fixture.cpp)
target_link_libraries(relayup_c_abi_fixture PRIVATE relayup_core)

add_executable(relayup_c_abi_smoke tests/test_c_abi.c)
set_target_properties(relayup_c_abi_smoke PROPERTIES
  C_STANDARD 11
  C_STANDARD_REQUIRED ON
  LINKER_LANGUAGE CXX)
target_link_libraries(relayup_c_abi_smoke PRIVATE relayup_core)
target_compile_definitions(relayup_c_abi_smoke PRIVATE
  "RELAYUP_EXPECTED_VERSION=\"${PROJECT_VERSION}\"")
add_test(NAME relayup_c_abi_smoke
  COMMAND ${CMAKE_COMMAND}
    -DFIXTURE=${CMAKE_CURRENT_BINARY_DIR}/c-abi-smoke
    -DFIXTURE_TOOL=$<TARGET_FILE:relayup_c_abi_fixture>
    -DSMOKE_TOOL=$<TARGET_FILE:relayup_c_abi_smoke>
    -DUPDATER=$<TARGET_FILE:relayup_app>
    -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_c_abi_smoke.cmake)

# 安装后的 SDK 冒烟：纯 C 项目（LANGUAGES C）通过 find_package(relayup)
# 链接 relayup::relayup_core 并执行 check/stage，验证 package config 已能让
# 调用方免设 LINKER_LANGUAGE。仅在 UNIX（macOS/Linux）注册。
# sanitizer 构建下跳过（子构建无法链接插桩后的静态库，见 run_sdk_c_consumer.cmake）。
if(UNIX)
  if(CMAKE_CXX_FLAGS MATCHES "fsanitize")
    set(RELAYUP_SDK_CONSUMER_SKIP_ARG "-DSKIP_CONSUMER_WHEN_SANITIZE=1")
  else()
    set(RELAYUP_SDK_CONSUMER_SKIP_ARG "")
  endif()
  add_test(NAME relayup_sdk_c_consumer
    COMMAND ${CMAKE_COMMAND}
      -DBUILD_DIR=${CMAKE_CURRENT_BINARY_DIR}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DCONFIG=$<CONFIG>
      -DFIXTURE_TOOL=$<TARGET_FILE:relayup_c_abi_fixture>
      -DUPDATER=$<TARGET_FILE:relayup_app>
      -DSDK_PREFIX=${CMAKE_CURRENT_BINARY_DIR}/sdk-c-consumer/install
      -DCONSUMER_BUILD=${CMAKE_CURRENT_BINARY_DIR}/sdk-c-consumer/build
      -DFIXTURE=${CMAKE_CURRENT_BINARY_DIR}/sdk-c-consumer/fixture
      ${RELAYUP_SDK_CONSUMER_SKIP_ARG}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_sdk_c_consumer.cmake)
endif()

# ---------------------------------------------------------------------------
# Fuzzing
#
# 攻击者可控输入（manifest 解析、归档解包、RLDP2 补丁应用）的 fuzz harness。
# 每个目标默认构建为独立冒烟驱动（确定性伪随机输入 + 语料回放参数），
# 注册进 ctest，任何平台/编译器可用；RELAYUP_ENABLE_FUZZ=ON 时额外构建
# libFuzzer 目标（仅限 Clang）用于持续深 fuzz：
#   ./relayup_fuzz_manifest corpus -max_total_time=30
# ---------------------------------------------------------------------------
foreach(fuzz_target manifest archive delta)
    add_executable(relayup_fuzz_smoke_${fuzz_target}
      tests/fuzz/fuzz_${fuzz_target}.cpp tests/fuzz/fuzz_standalone_main.cpp)
    target_link_libraries(relayup_fuzz_smoke_${fuzz_target} PRIVATE relayup_core)
    add_test(NAME relayup_fuzz_smoke_${fuzz_target}
      COMMAND relayup_fuzz_smoke_${fuzz_target})
endforeach()
option(RELAYUP_ENABLE_FUZZ "Additionally build libFuzzer targets (requires Clang)" OFF)
if(RELAYUP_ENABLE_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "RELAYUP_ENABLE_FUZZ 需要 Clang（libFuzzer）")
    endif()
    foreach(fuzz_target manifest archive delta)
        add_executable(relayup_fuzz_${fuzz_target} tests/fuzz/fuzz_${fuzz_target}.cpp)
        target_link_libraries(relayup_fuzz_${fuzz_target} PRIVATE relayup_core)
        target_compile_options(relayup_fuzz_${fuzz_target} PRIVATE -fsanitize=fuzzer)
        target_link_options(relayup_fuzz_${fuzz_target} PRIVATE -fsanitize=fuzzer)
    endforeach()
endif()

# 安装器 WebView 资源随构建产物分发；宿主把 installer-ui 目录装进 WKWebView/WebView2。
add_custom_command(TARGET relayup_ui POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          "${CMAKE_CURRENT_SOURCE_DIR}/assets/installer"
          "$<TARGET_FILE_DIR:relayup_core>/installer-ui"
  COMMENT "Copying installer UI assets")

# ---------------------------------------------------------------------------
# SDK / CMake package
#
# SDK 以 include/relayup/ffi.h 的 C ABI 为主要接入面；静态库把 vendored
# zlib/libarchive 一并安装并导出，宿主只需 target_link_libraries(... relayup::relayup_core)。
# relayup_app / relayup_helper 作为可直接调用的更新器与特权 helper 一并分发。
# ---------------------------------------------------------------------------
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(DIRECTORY include/relayup
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(TARGETS relayup_core relayup_ui relayup_zlib archive_static
  EXPORT relayupTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

install(TARGETS relayup_app relayup_helper
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

install(FILES
    third_party/VENDORED.json
    LICENSE
    THIRD_PARTY_NOTICES.md
  DESTINATION ${CMAKE_INSTALL_DATADIR}/relayup)

install(FILES
    third_party/libarchive/COPYING
    DESTINATION ${CMAKE_INSTALL_DATADIR}/relayup/licenses/libarchive
  RENAME LICENSE)
install(FILES
    third_party/zlib/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/relayup/licenses/zlib
  RENAME LICENSE)
install(FILES
    third_party/tweetnacl/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/relayup/licenses/tweetnacl
  RENAME LICENSE)

install(EXPORT relayupTargets
  FILE relayupTargets.cmake
  NAMESPACE relayup::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/relayup)

configure_package_config_file(
  cmake/relayupConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/relayupConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/relayup)
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/relayupConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/relayupConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/relayupConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/relayup)
