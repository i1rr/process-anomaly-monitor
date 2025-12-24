cmake_minimum_required(VERSION 3.24)
project(process-anomaly-monitor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_SXX_STANDARD_REQUIRED ON)
set(CMAKE_SXX_EXTENSIONS OFF)

add_executable(service
    src/main.cpp
)

target_compile_options(service PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
)
