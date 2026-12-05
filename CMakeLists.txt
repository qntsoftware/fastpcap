cmake_minimum_required(VERSION 3.15...3.30)
project(${SKBUILD_PROJECT_NAME} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Python COMPONENTS Interpreter Development.Module REQUIRED)
find_package(pybind11 CONFIG REQUIRED)

pybind11_add_module(_core MODULE src/bindings.cpp)
target_compile_definitions(_core PRIVATE FASTPCAP_VERSION="${SKBUILD_PROJECT_VERSION}")
if(MSVC)
  target_compile_options(_core PRIVATE /W3 /utf-8)
else()
  target_compile_options(_core PRIVATE -Wall -Wextra)
endif()
install(TARGETS _core DESTINATION fastpcap)

# Optional standalone CLI (cmake -DFASTPCAP_TOOLS=ON); not part of the wheel.
option(FASTPCAP_TOOLS "build fp_dump" OFF)
if(FASTPCAP_TOOLS)
  add_executable(fp_dump tools/fp_dump.cpp)
endif()
