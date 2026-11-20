cmake_minimum_required(VERSION 3.16)
project(tox-irssi VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(IRSSI REQUIRED IMPORTED_TARGET irssi-1>=1.4.0)
pkg_check_modules(GLIB REQUIRED IMPORTED_TARGET glib-2.0>=2.52)
pkg_check_modules(TOXCORE REQUIRED IMPORTED_TARGET toxcore>=0.3.0)

pkg_get_variable(_irssi_includedir irssi-1 includedir)
find_path(IRSSI_HEADER_DIR
  NAMES irssi/src/common.h
  HINTS "${_irssi_includedir}" ${IRSSI_INCLUDE_DIRS}
)
if(NOT IRSSI_HEADER_DIR)
  message(FATAL_ERROR "Could not find irssi/src/common.h (install irssi-dev).")
endif()

set(TOXIRSSI_CORE_SOURCES
  src/toxirssi_bootstrap.c
  src/toxirssi_hex.c
  src/toxirssi_names.c
  src/toxirssi_savedata.c
)

set(TOXIRSSI_PLUGIN_SOURCES
  src/toxirssi.c
  src/toxirssi_commands.c
  src/toxirssi_formats.c
  src/toxirssi_friends.c
  src/toxirssi_ft.c
  src/toxirssi_groups.c
)

add_library(toxirssi_core STATIC ${TOXIRSSI_CORE_SOURCES})
target_include_directories(toxirssi_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(toxirssi_core PUBLIC PkgConfig::TOXCORE PkgConfig::GLIB)
set_target_properties(toxirssi_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(tox MODULE ${TOXIRSSI_PLUGIN_SOURCES})
set_target_properties(tox PROPERTIES PREFIX "lib")
target_include_directories(tox SYSTEM PRIVATE "${IRSSI_HEADER_DIR}")
target_link_libraries(tox PRIVATE toxirssi_core PkgConfig::IRSSI PkgConfig::GLIB PkgConfig::TOXCORE)
if(APPLE)
  target_link_options(tox PRIVATE -Wl,-undefined,dynamic_lookup)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(toxirssi_core PRIVATE -Wall -Wextra -Wpedantic)
  target_compile_options(tox PRIVATE -Wall -Wextra -Wpedantic -Wno-unused-parameter)
endif()

include(GNUInstallDirs)

if(NOT DEFINED IRSSI_MODULEDIR)
  pkg_get_variable(_irssi_moduledir irssi-1 irssimoduledir)
  if(_irssi_moduledir)
    set(IRSSI_MODULEDIR "${_irssi_moduledir}"
      CACHE PATH "Installation directory for Irssi modules")
  else()
    set(IRSSI_MODULEDIR "${CMAKE_INSTALL_LIBDIR}/irssi/modules"
      CACHE PATH "Installation directory for Irssi modules")
  endif()
endif()

install(TARGETS tox LIBRARY DESTINATION "${IRSSI_MODULEDIR}")

include(CTest)
if(BUILD_TESTING)
  add_executable(toxirssi_test
    test/irssi_stub.c
    test/toxirssi_test.c
    ${TOXIRSSI_PLUGIN_SOURCES}
  )
  target_include_directories(toxirssi_test SYSTEM PRIVATE "${IRSSI_HEADER_DIR}")
  target_link_libraries(toxirssi_test PRIVATE
    toxirssi_core PkgConfig::IRSSI PkgConfig::GLIB PkgConfig::TOXCORE)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(toxirssi_test PRIVATE -Wall -Wextra -Wno-unused-parameter)
  endif()
  add_test(NAME toxirssi_test COMMAND toxirssi_test)

  add_executable(toxirssi_plugin_test test/toxirssi_plugin_test.c)
  target_link_libraries(toxirssi_plugin_test PRIVATE PkgConfig::GLIB)
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(toxirssi_plugin_test PRIVATE -Wall -Wextra)
  endif()
  find_program(IRSSI_EXECUTABLE irssi)
  if(IRSSI_EXECUTABLE)
    add_test(NAME toxirssi_plugin_test
      COMMAND toxirssi_plugin_test "${IRSSI_EXECUTABLE}" $<TARGET_FILE:tox>)
  endif()
endif()
