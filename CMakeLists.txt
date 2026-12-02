cmake_minimum_required(VERSION 3.27)
project(FKCleaner VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  add_compile_options(/W4 /permissive- /utf-8 /D_UNICODE /DUNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS WINVER=0x0601 _WIN32_WINNT=0x0601)
endif()

set(CM_SOURCES
  src/core/ini.cpp
  src/core/rule_loader.cpp
  src/core/path_util.cpp
  src/core/logger.cpp
  src/scanner/file_scanner.cpp
  src/scan/special_handlers.cpp
  src/cleaner/quarantine.cpp
  src/cleaner/file_cleaner.cpp
  src/registry/registry_scan.cpp
  src/registry/registry_fix.cpp
  src/startup/startup_scan.cpp
  src/backup/registry_backup.cpp
)

add_library(cleanmaster_core STATIC ${CM_SOURCES})
target_include_directories(cleanmaster_core PUBLIC src)
target_link_libraries(cleanmaster_core PUBLIC advapi32 shell32 shlwapi ole32 oleaut32 bcrypt uuid version taskschd)

# app.rc 内嵌 RT_MANIFEST（comctl32 v6 视觉样式）与图标/版本信息；
# 同时关闭链接器自动生成的清单，避免 RT_MANIFEST 重复资源
add_executable(FKCleaner src/cli/main.cpp src/ui/win32_ui.cpp res/app.rc)
target_link_libraries(FKCleaner PRIVATE cleanmaster_core comctl32 d2d1 dwrite user32 gdi32)
target_compile_definitions(FKCleaner PRIVATE UNICODE _UNICODE)
if(MSVC)
  target_link_options(FKCleaner PRIVATE /MANIFEST:NO)
endif()

# 规则文件随构建复制到输出目录
add_custom_command(TARGET FKCleaner POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          "${CMAKE_CURRENT_SOURCE_DIR}/rules" "$<TARGET_FILE_DIR:FKCleaner>/rules")

option(CLEANMASTER_BUILD_TESTS "Build unit tests" OFF)
if(CLEANMASTER_BUILD_TESTS)
  enable_testing()
  add_executable(cm_tests tests/test_core.cpp)
  target_link_libraries(cm_tests PRIVATE cleanmaster_core)
  target_compile_definitions(cm_tests PRIVATE CM_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  add_test(NAME cm_tests COMMAND cm_tests)
endif()
