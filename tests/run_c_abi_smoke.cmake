# ctest 入口：先用 C++ 工具生成离线签名 feed，再运行只依赖公开 C ABI 的冒烟程序。
foreach(var FIXTURE FIXTURE_TOOL SMOKE_TOOL UPDATER)
  if(NOT DEFINED ${var} OR "${${var}}" STREQUAL "")
    message(FATAL_ERROR "缺少参数 ${var}")
  endif()
endforeach()

file(REMOVE_RECURSE "${FIXTURE}")
execute_process(COMMAND "${FIXTURE_TOOL}" "${FIXTURE}" RESULT_VARIABLE generate_status)
if(NOT generate_status EQUAL 0)
  message(FATAL_ERROR "生成 C ABI fixture 失败：${generate_status}")
endif()

execute_process(COMMAND "${SMOKE_TOOL}" "${FIXTURE}" "${UPDATER}" RESULT_VARIABLE smoke_status)
if(NOT smoke_status EQUAL 0)
  message(FATAL_ERROR "C ABI 冒烟测试失败：${smoke_status}")
endif()
