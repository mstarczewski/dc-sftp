cmake_minimum_required(VERSION 3.21)
project(dc-sftp VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ENABLE_QT6_DIALOG "Use Qt6 Widgets for native Site Manager and dialogs" ON)
option(ENABLE_LIBSECRET "Use libsecret (KWallet / Secret Service) for password storage" ON)
option(BUILD_TESTS "Build standalone WFX test suite" ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)
pkg_check_modules(LIBSSH REQUIRED IMPORTED_TARGET libssh)
pkg_check_modules(LIBCRYPTO REQUIRED IMPORTED_TARGET libcrypto)

set(DCSFTP_HAVE_QT6 OFF)
if(ENABLE_QT6_DIALOG)
    find_package(Qt6 QUIET COMPONENTS Widgets)
    if(Qt6_FOUND)
        set(DCSFTP_HAVE_QT6 ON)
        message(STATUS "Qt6 Widgets found: native Site Manager & dialogs enabled")
    else()
        message(STATUS "Qt6 Widgets not found: falling back to Double Commander Extension API dialogs")
    endif()
endif()

set(DCSFTP_HAVE_LIBSECRET OFF)
if(ENABLE_LIBSECRET)
    pkg_check_modules(LIBSECRET QUIET IMPORTED_TARGET libsecret-1)
    if(LIBSECRET_FOUND)
        set(DCSFTP_HAVE_LIBSECRET ON)
        message(STATUS "libsecret-1 found: system keyring integration enabled")
    endif()
endif()

add_library(dcsftp MODULE
    src/wfxplugin.h
    src/UtfUtils.h
    src/UtfUtils.cpp
    src/SiteConfig.h
    src/SiteConfig.cpp
    src/Importer.h
    src/Importer.cpp
    src/PasswordStore.h
    src/PasswordStore.cpp
    src/RemoteBackend.h
    src/ListParser.h
    src/ListParser.cpp
    src/FtpBackend.h
    src/FtpBackend.cpp
    src/SftpBackend.h
    src/SftpBackend.cpp
    src/SessionManager.h
    src/SessionManager.cpp
    src/SiteDialog.h
    src/SiteDialog.cpp
    src/wfx_entry.cpp
)

set_target_properties(dcsftp PROPERTIES
    PREFIX ""
    OUTPUT_NAME "dcsftp"
    SUFFIX ".wfx"
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

target_compile_options(dcsftp PRIVATE -Wall -Wextra -Wpedantic)
target_link_options(dcsftp PRIVATE "-Wl,-z,nodelete")
target_link_libraries(dcsftp PRIVATE
    PkgConfig::CURL
    PkgConfig::LIBSSH
    PkgConfig::LIBCRYPTO
    ${CMAKE_DL_LIBS}
    pthread
)

if(DCSFTP_HAVE_QT6)
    target_compile_definitions(dcsftp PRIVATE DCSFTP_HAVE_QT6=1)
    target_link_libraries(dcsftp PRIVATE Qt6::Widgets)
endif()

if(DCSFTP_HAVE_LIBSECRET)
    target_compile_definitions(dcsftp PRIVATE DCSFTP_HAVE_LIBSECRET=1)
    target_link_libraries(dcsftp PRIVATE PkgConfig::LIBSECRET)
endif()

if(BUILD_TESTS)
    enable_testing()
    add_executable(dcsftp_test
        tools/dcsftp_test.cpp
        src/UtfUtils.cpp
        src/ListParser.cpp
        src/SiteConfig.cpp
        src/Importer.cpp
        src/PasswordStore.cpp
    )
    target_include_directories(dcsftp_test PRIVATE src)
    target_compile_options(dcsftp_test PRIVATE -Wall -Wextra -Wpedantic)
    target_link_libraries(dcsftp_test PRIVATE PkgConfig::LIBCRYPTO ${CMAKE_DL_LIBS} pthread)
    add_test(NAME dcsftp_wfx_suite COMMAND dcsftp_test $<TARGET_FILE:dcsftp>)
endif()

install(TARGETS dcsftp
    LIBRARY DESTINATION "$ENV{HOME}/.local/lib/doublecmd/wfx"
)
