# 纯 C 消费者冒烟：把当前构建安装成 SDK，再用只启用 C 语言的消费者
# find_package(relayup) 并走 check/stage，验证 package config 自动选中 C++ 链接器。
# sanitizer 构建下跳过：消费者子构建不携带 sanitizer 标志，链接经 sanitizer
# 插桩的 relayup_core 会出现运行时符号未解析；SDK 契约由非 sanitizer 构建验证。
if(DEFINED SKIP_CONSUMER_WHEN_SANITIZE AND NOT "${SKIP_CONSUMER_WHEN_SANITIZE}" STREQUAL "")
  message("跳过 SDK consumer 冒烟：当前构建启用了 sanitizer")
  return()
endif()
foreach(var BUILD_DIR SOURCE_DIR FIXTURE_TOOL UPDATER SDK_PREFIX CONSUMER_BUILD FIXTURE)
  if(NOT DEFINED ${var} OR "${${var}}" STREQUAL "")
    message(FATAL_ERROR "缺少参数 ${var}")
  endif()
endforeach()

file(REMOVE_RECURSE "${SDK_PREFIX}" "${CONSUMER_BUILD}" "${FIXTURE}")

set(install_cmd "${CMAKE_COMMAND}" --install "${BUILD_DIR}" --prefix "${SDK_PREFIX}")
if(DEFINED CONFIG AND NOT "${CONFIG}" STREQUAL "")
  list(APPEND install_cmd --config "${CONFIG}")
endif()
execute_process(COMMAND ${install_cmd}
  RESULT_VARIABLE install_status
  OUTPUT_VARIABLE install_output
  ERROR_VARIABLE install_error)
if(NOT install_status EQUAL 0)
  message("${install_output}${install_error}")
  message(FATAL_ERROR "安装 SDK 失败：${install_status}")
endif()

set(configure_cmd "${CMAKE_COMMAND}"
  -S "${SOURCE_DIR}/tests/sdk-c-consumer"
  -B "${CONSUMER_BUILD}"
  "-DCMAKE_PREFIX_PATH=${SDK_PREFIX}"
  "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY=${CONSUMER_BUILD}/out")
if(DEFINED CONFIG AND NOT "${CONFIG}" STREQUAL "")
  list(APPEND configure_cmd "-DCMAKE_BUILD_TYPE=${CONFIG}")
endif()
execute_process(COMMAND ${configure_cmd}
  RESULT_VARIABLE configure_status
  OUTPUT_VARIABLE configure_output
  ERROR_VARIABLE configure_error)
if(NOT configure_status EQUAL 0)
  message("${configure_output}${configure_error}")
  message(FATAL_ERROR "配置纯 C 消费者失败：${configure_status}")
endif()

set(build_cmd "${CMAKE_COMMAND}" --build "${CONSUMER_BUILD}")
if(DEFINED CONFIG AND NOT "${CONFIG}" STREQUAL "")
  list(APPEND build_cmd --config "${CONFIG}")
endif()
execute_process(COMMAND ${build_cmd}
  RESULT_VARIABLE build_status
  OUTPUT_VARIABLE build_output
  ERROR_VARIABLE build_error)
if(NOT build_status EQUAL 0)
  message("${build_output}${build_error}")
  message(FATAL_ERROR "构建纯 C 消费者失败：${build_status}")
endif()

set(consumer "${CONSUMER_BUILD}/out/relayup_sdk_c_consumer")
if(NOT EXISTS "${consumer}" AND DEFINED CONFIG AND NOT "${CONFIG}" STREQUAL "")
  set(consumer "${CONSUMER_BUILD}/out/${CONFIG}/relayup_sdk_c_consumer")
endif()
if(NOT EXISTS "${consumer}")
  message(FATAL_ERROR "找不到纯 C 消费者可执行文件")
endif()

execute_process(COMMAND "${FIXTURE_TOOL}" "${FIXTURE}" RESULT_VARIABLE fixture_status)
if(NOT fixture_status EQUAL 0)
  message(FATAL_ERROR "生成 C ABI fixture 失败：${fixture_status}")
endif()

execute_process(COMMAND "${consumer}" "${FIXTURE}" "${UPDATER}"
  RESULT_VARIABLE run_status
  OUTPUT_VARIABLE run_output
  ERROR_VARIABLE run_error)
message("${run_output}${run_error}")
if(NOT run_status EQUAL 0)
  message(FATAL_ERROR "纯 C 消费者运行失败：${run_status}")
endif()
