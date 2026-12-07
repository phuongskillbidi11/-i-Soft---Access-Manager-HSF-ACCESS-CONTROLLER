cmake_minimum_required(VERSION 3.20)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" NM_VERSION LIMIT_COUNT 1)
string(STRIP "${NM_VERSION}" NM_VERSION)
if(NOT NM_VERSION MATCHES "^[0-9]+\.[0-9]+\.[0-9]+")
  message(FATAL_ERROR "VERSION must contain a version like 1.0.0, got '${NM_VERSION}'")
endif()

project(isoft_access_manager VERSION ${NM_VERSION} LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(Threads REQUIRED)
find_package(CURL REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(Crow CONFIG REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(unofficial-sodium CONFIG REQUIRED)

# Sources are globbed, so that adding a module is adding files and nothing else.
file(GLOB NM_CORE_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")
list(FILTER NM_CORE_SOURCES EXCLUDE REGEX "/main\.cpp$")
file(GLOB NM_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp")

# Helpers shared with the gateway project (logging, SQLite wrapper, password
# hashing). They are kept as they are there; change them in the gateway first.
set(NM_SHARED_SOURCES
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/src/Logger.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/src/SqlDatabase.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/src/security/PasswordHash.cpp"
)

add_library(nm_core STATIC ${NM_CORE_SOURCES} ${NM_SHARED_SOURCES})
target_include_directories(nm_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${CMAKE_CURRENT_SOURCE_DIR}/shared/include"
)
target_compile_definitions(nm_core PUBLIC NM_VERSION="${NM_VERSION}")
target_link_libraries(nm_core PUBLIC
  Threads::Threads
  CURL::libcurl
  Crow::Crow
  nlohmann_json::nlohmann_json
  SQLite3::SQLite3
  unofficial-sodium::sodium
)
if(WIN32)
  target_link_libraries(nm_core PUBLIC ws2_32 mswsock)
  target_compile_definitions(nm_core PUBLIC _WIN32_WINNT=0x0A00 NOMINMAX WIN32_LEAN_AND_MEAN)
endif()
if(MSVC)
  target_compile_options(nm_core PUBLIC /bigobj /utf-8)
endif()

add_executable(hsf_node_manager src/main.cpp)
target_link_libraries(hsf_node_manager PRIVATE nm_core)

enable_testing()
add_executable(hsf_node_manager_tests ${NM_TEST_SOURCES})
target_include_directories(hsf_node_manager_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
target_link_libraries(hsf_node_manager_tests PRIVATE nm_core)
add_test(NAME node_manager COMMAND hsf_node_manager_tests)

# The web UI sits beside the executable as node-manager-web/ (see src/Config).
add_custom_command(TARGET hsf_node_manager POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          "${CMAKE_CURRENT_SOURCE_DIR}/web"
          "$<TARGET_FILE_DIR:hsf_node_manager>/node-manager-web"
  VERBATIM
)
