cmake_minimum_required(VERSION 3.20)
project(pnm_protect LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "pnm_protect requires x64")
endif()

# Generate seal key header if missing
set(SEAL_KEY_H "${CMAKE_CURRENT_SOURCE_DIR}/embed/seal_key.h")
if(NOT EXISTS "${SEAL_KEY_H}")
  execute_process(
    COMMAND node "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/gen_seal_key.mjs"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
  )
endif()

add_library(pnm_protect STATIC
  src/anti_dump.cpp
  src/anti_debug.cpp
  src/inject_detect.cpp
  src/integrity.cpp
  src/mem_loader.cpp
  src/reaction.cpp
  src/seal.cpp
)
target_include_directories(pnm_protect PUBLIC include PRIVATE embed)
target_compile_features(pnm_protect PUBLIC cxx_std_17)
target_compile_options(pnm_protect PRIVATE /W4 /permissive- /O2 /GS /guard:cf)
target_link_libraries(pnm_protect PUBLIC ntdll bcrypt advapi32)

add_executable(ProcNetMonLoader loader/main.cpp)
target_link_libraries(ProcNetMonLoader PRIVATE pnm_protect)
target_compile_options(ProcNetMonLoader PRIVATE /W4 /permissive- /O2 /GS /guard:cf)
set_target_properties(ProcNetMonLoader PROPERTIES OUTPUT_NAME "ProcNetMonLoader")
