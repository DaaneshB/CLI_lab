cmake_minimum_required(VERSION 3.16)
project(labctl_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

find_package(Threads REQUIRED)

# Core logic as a library so both the CLI and the tests link against it.
add_library(labctl_core
    src/catalog.cpp
    src/docker_backend.cpp
    src/process.cpp
    src/store.cpp
    src/backend.cpp
    src/cli.cpp)
target_include_directories(labctl_core PUBLIC include)
target_link_libraries(labctl_core PUBLIC Threads::Threads)

if(MSVC)
    target_compile_options(labctl_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(labctl_core PRIVATE -Wall -Wextra)
endif()

add_executable(labctl src/main.cpp)
target_link_libraries(labctl PRIVATE labctl_core)

# Make the bundled catalog available next to the binary so `labctl` works
# straight out of the build tree.
add_custom_command(TARGET labctl POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/data/catalog.yaml"
        "$<TARGET_FILE_DIR:labctl>/data/catalog.yaml")

enable_testing()
add_executable(labctl_tests tests/tests_main.cpp)
target_link_libraries(labctl_tests PRIVATE labctl_core)
add_test(NAME labctl_tests COMMAND labctl_tests)
