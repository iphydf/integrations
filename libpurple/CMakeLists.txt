cmake_minimum_required(VERSION 3.16)
project(tox-libpurple VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PURPLE REQUIRED IMPORTED_TARGET purple)
pkg_check_modules(GLIB REQUIRED IMPORTED_TARGET glib-2.0)
pkg_check_modules(TOXCORE REQUIRED IMPORTED_TARGET toxcore)

set(TOXPRPL_CORE_SOURCES
  src/toxprpl_bootstrap.c
  src/toxprpl_hex.c
  src/toxprpl_savedata.c
)

set(TOXPRPL_PLUGIN_SOURCES
  src/toxprpl.c
  src/toxprpl_chat.c
  src/toxprpl_ft.c
  src/toxprpl_friends.c
)

add_library(toxprpl_core STATIC ${TOXPRPL_CORE_SOURCES})
target_include_directories(toxprpl_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(toxprpl_core PUBLIC PkgConfig::TOXCORE PkgConfig::GLIB)
set_target_properties(toxprpl_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(toxprpl MODULE ${TOXPRPL_PLUGIN_SOURCES})
set_target_properties(toxprpl PROPERTIES PREFIX "lib")
target_link_libraries(toxprpl PRIVATE toxprpl_core PkgConfig::PURPLE PkgConfig::GLIB PkgConfig::TOXCORE)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(toxprpl_core PRIVATE -Wall -Wextra -Wpedantic)
  target_compile_options(toxprpl PRIVATE -Wall -Wextra -Wpedantic -Wno-unused-parameter)
endif()

include(GNUInstallDirs)

if(NOT DEFINED PURPLE_PLUGINDIR)
  pkg_get_variable(_purple_plugindir purple plugindir)
  if(_purple_plugindir)
    set(PURPLE_PLUGINDIR "${_purple_plugindir}"
      CACHE PATH "Installation directory for libpurple plugins")
  else()
    set(PURPLE_PLUGINDIR "${CMAKE_INSTALL_LIBDIR}/purple-2"
      CACHE PATH "Installation directory for libpurple plugins")
  endif()
endif()

if(NOT DEFINED TOXPRPL_PIXMAPS_DIR)
  # Pidgin only looks for protocol icons under its own data directory.
  pkg_get_variable(_purple_datadir purple datadir)
  if(_purple_datadir)
    set(_toxprpl_datadir "${_purple_datadir}")
  else()
    set(_toxprpl_datadir "${CMAKE_INSTALL_DATADIR}")
  endif()
  set(TOXPRPL_PIXMAPS_DIR "${_toxprpl_datadir}/pixmaps/pidgin/protocols"
    CACHE PATH "Installation directory for Pidgin protocol icons")
endif()

install(TARGETS toxprpl LIBRARY DESTINATION "${PURPLE_PLUGINDIR}")
foreach(size 16 22 48)
  install(
    FILES "pixmaps/${size}/tox.png"
    DESTINATION "${TOXPRPL_PIXMAPS_DIR}/${size}"
  )
endforeach()
install(FILES pixmaps/tox.svg DESTINATION "${TOXPRPL_PIXMAPS_DIR}/scalable")

include(CTest)
if(BUILD_TESTING)
  add_executable(toxprpl_test test/toxprpl_test.c ${TOXPRPL_PLUGIN_SOURCES})
  target_link_libraries(toxprpl_test PRIVATE toxprpl_core PkgConfig::PURPLE PkgConfig::GLIB PkgConfig::TOXCORE)
  add_test(NAME toxprpl_test COMMAND toxprpl_test)

  add_executable(toxprpl_plugin_test test/toxprpl_plugin_test.c)
  target_link_libraries(toxprpl_plugin_test PRIVATE PkgConfig::PURPLE PkgConfig::GLIB)
  add_test(NAME toxprpl_plugin_test COMMAND toxprpl_plugin_test $<TARGET_FILE:toxprpl>)
endif()
