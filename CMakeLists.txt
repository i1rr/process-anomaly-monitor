cmake_minimum_required(VERSION 3.24)
project(process_anomaly_monitor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC)
    add_compile_options(/W4 /permissive- /utf-8)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

add_executable(process-anomaly-monitor src/main.cpp src/snapshot.cpp)
target_include_directories(process-anomaly-monitor PRIVATE include)
if(WIN32)
    target_sources(process-anomaly-monitor PRIVATE src/windows.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(process-anomaly-monitor PRIVATE src/linux.cpp)
else()
    message(FATAL_ERROR "The collector supports Linux and Windows")
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(snapshot_tests tests/snapshot_tests.cpp src/snapshot.cpp src/linux.cpp)
    target_include_directories(snapshot_tests PRIVATE include)
    add_test(NAME snapshots COMMAND snapshot_tests)
    add_test(NAME live_collector COMMAND process-anomaly-monitor --once)
    set_tests_properties(live_collector PROPERTIES PASS_REGULAR_EXPRESSION "\"processes\":\\[\\{")

    find_package(Python3 3.10 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME detector COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_detector.py")
        add_test(NAME observer COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_monitor.py" "$<TARGET_FILE:process-anomaly-monitor>")
        set_tests_properties(observer PROPERTIES TIMEOUT 60)
        add_test(NAME notifications COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_notify.py")
    endif()
endif()
