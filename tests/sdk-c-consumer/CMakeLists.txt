cmake_minimum_required(VERSION 3.20)
# 纯 C 消费者：只启用 C 语言，验证安装后的 SDK 无需调用方设置 LINKER_LANGUAGE
# 就能链接 C++ 实现的 relayup::relayup_core。
project(relayup_sdk_c_consumer LANGUAGES C)

find_package(relayup REQUIRED CONFIG)

add_executable(relayup_sdk_c_consumer main.c)
target_link_libraries(relayup_sdk_c_consumer PRIVATE relayup::relayup_core)
