cmake_minimum_required(VERSION 3.20)
project(relayup LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  # 源码含中文注释/错误信息；没有 /utf-8 时 MSVC 会按 936 代码页解析导致 C2001。
  add_compile_options(/utf-8)
endif()

add_library(relayup_core STATIC
  src/mini_json.cpp
  src/base64.cpp
  src/sha256.cpp
  src/binary_delta.cpp
  src/verifier.cpp
  src/signer.cpp
  src/random.cpp
  third_party/tweetnacl/tweetnacl.c
  src/journal.cpp
  src/lock.cpp
  src/provider_file.cpp
  src/http_provider.cpp
  src/http_provider_download.cpp
  src/archive.cpp
  src/applier.cpp
  src/applier_file.cpp
  src/ffi.cpp
  src/platform_signature.cpp
  src/platform_info.cpp
  src/isolation.cpp
  src/helper_protocol.cpp
  src/update_manager.cpp
  src/update_manager_stage.cpp
  src/update_manager_apply.cpp
  src/update_state.cpp
  src/auto_check.cpp
  src/ui.cpp
  src/webview_ui.cpp
  src/self_update.cpp
  src/bootstrap.cpp
)

if(APPLE)
  enable_language(OBJCXX)
  set(CMAKE_OBJCXX_STANDARD 23)
  set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)
  target_sources(relayup_core PRIVATE
    src/process_posix.cpp
    src/http_transport_mac.mm
    src/helper_client_mac.mm
  )
  find_library(SECURITY_FRAMEWORK Security REQUIRED)
  set_source_files_properties(src/http_transport_mac.mm src/helper_client_mac.mm
    PROPERTIES COMPILE_FLAGS "-fobjc-arc")
  find_library(FOUNDATION_FRAMEWORK Foundation REQUIRED)
  target_link_libraries(relayup_core PUBLIC ${FOUNDATION_FRAMEWORK})
elseif(WIN32)
  enable_language(RC)
  target_sources(relayup_core PRIVATE
    src/process_win.cpp
    src/http_transport_win.cpp
    src/helper_client_win.cpp
  )
  target_link_libraries(relayup_core PUBLIC winhttp bcrypt wintrust crypt32 advapi32 shell32)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  find_package(CURL REQUIRED)
  target_sources(relayup_core PRIVATE
    src/process_posix.cpp
    src/http_transport_linux.cpp
    src/helper_client_linux.cpp
  )
  target_link_libraries(relayup_core PUBLIC CURL::libcurl)
else()
  message(FATAL_ERROR "relayup 目前只支持 macOS、Windows 与 Linux")
endif()

target_include_directories(relayup_core PUBLIC include PRIVATE third_party/tweetnacl)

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
  # 一次性提权安装器：requireAdministrator manifest，由更新器通过 UAC 拉起。
  add_executable(relayup_helper app/helper_main_win.cpp
    platform/windows/relayup_helper.rc)
  target_link_libraries(relayup_helper PRIVATE relayup_core)
  # rc.exe 需要找到同目录的 manifest。
  target_include_directories(relayup_helper PRIVATE platform/windows)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # systemd 服务：root 运行，监听 Unix domain socket。
  add_executable(relayup_helper app/helper_main_linux.cpp)
  target_link_libraries(relayup_helper PRIVATE relayup_core)
endif()

enable_testing()
add_executable(relayup_fake_worker tests/fake_worker.cpp)
target_link_libraries(relayup_fake_worker PRIVATE relayup_core)

add_executable(relayup_tests
  tests/test_main.cpp
  tests/test_core.cpp
  tests/test_manager.cpp
  tests/test_manager_features.cpp
  tests/test_archive_delta.cpp
  tests/test_http.cpp
  tests/test_platform_isolation.cpp
  tests/test_security.cpp
  tests/test_webview_ui.cpp
  tests/test_helper_protocol.cpp
  tests/test_apply_recovery.cpp
  tests/test_bootstrap.cpp
)
target_link_libraries(relayup_tests PRIVATE relayup_core)
add_dependencies(relayup_tests relayup_fake_worker)
target_compile_definitions(relayup_tests PRIVATE
  "RELAYUP_FAKE_WORKER=\"$<TARGET_FILE:relayup_fake_worker>\"")
if(WIN32)
  # 自签证书测试用 Winsock 探测本地端口。
  target_link_libraries(relayup_tests PRIVATE ws2_32)
endif()
add_test(NAME relayup_tests COMMAND relayup_tests)
set_tests_properties(relayup_tests PROPERTIES
  ENVIRONMENT "RELAYUP_INSTALLER_ASSETS=${CMAKE_CURRENT_SOURCE_DIR}/assets/installer")

# 安装器 WebView 资源随构建产物分发；宿主把 installer-ui 目录装进 WKWebView/WebView2。
add_custom_command(TARGET relayup_core POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          "${CMAKE_CURRENT_SOURCE_DIR}/assets/installer"
          "$<TARGET_FILE_DIR:relayup_core>/installer-ui"
  COMMENT "Copying installer UI assets")
