cmake_minimum_required(VERSION 3.16)
project(argus VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra)

# --- core library (sensor-agnostic detection engine) ---
add_library(argus_core
  src/json.cpp
  src/event.cpp
  src/rule.cpp
  src/alert.cpp
  src/rule_engine.cpp
  src/proc_collector.cpp
)
target_include_directories(argus_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# --- agent executable ---
add_executable(argus src/main.cpp)
target_link_libraries(argus PRIVATE argus_core)

# --- tests ---
enable_testing()
add_executable(argus_tests tests/test_rule_engine.cpp)
target_link_libraries(argus_tests PRIVATE argus_core)
add_test(NAME argus_tests COMMAND argus_tests)

install(TARGETS argus RUNTIME DESTINATION bin)
