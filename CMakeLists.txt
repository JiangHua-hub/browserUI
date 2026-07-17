cmake_minimum_required(VERSION 3.21)

project(RuyiUnifiedBrowser VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)
find_program(GO_EXECUTABLE go REQUIRED)

set(RUYI_CHROME_SOURCE_DIR "${CMAKE_SOURCE_DIR}/chrome" CACHE PATH
    "Patched browser directory containing Chrome-bin/chrome.exe")
option(RUYI_PACKAGE_CHROME "Copy the patched browser directory next to RuyiUnifiedBrowser.exe" ON)

qt_standard_project_setup()

qt_add_executable(RuyiUnifiedBrowser
    src/main.cpp
    src/mainwindow.cpp
    src/mainwindow.h
    src/fingerprintconfig.cpp
    src/fingerprintconfig.h
    src/fingerprintlibrarydialog.cpp
    src/fingerprintlibrarydialog.h
    src/fingerprintquality.cpp
    src/fingerprintquality.h
    src/countrypreset.cpp
    src/countrypreset.h
    src/browserlauncher.cpp
    src/browserlauncher.h
    src/proxymanager.cpp
    src/proxymanager.h
    src/ipinfo.cpp
    src/ipinfo.h
    src/localeprofile.cpp
    src/localeprofile.h
    resources/app.rc
    resources/resources.qrc
)

target_link_libraries(RuyiUnifiedBrowser PRIVATE Qt6::Widgets Qt6::Network)

set_target_properties(RuyiUnifiedBrowser PROPERTIES
    WIN32_EXECUTABLE ON
)

set(PROXY_OUTPUT "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/proxy.exe")
add_custom_command(
    OUTPUT "${PROXY_OUTPUT}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}"
    COMMAND "${CMAKE_COMMAND}" -E env GOOS=windows GOARCH=amd64
            "${GO_EXECUTABLE}" build -buildvcs=false -trimpath -ldflags "-s -w" -o "${PROXY_OUTPUT}" .
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/proxy-go"
    DEPENDS
        proxy-go/main.go
        proxy-go/certificate.go
        proxy-go/certmanager.go
        proxy-go/http2_replay.go
        proxy-go/diagnostics.go
        proxy-go/go.mod
        proxy-go/go.sum
    COMMENT "Building Go MITM/uTLS proxy"
    VERBATIM
)

add_custom_target(RuyiProtocolProxy ALL DEPENDS "${PROXY_OUTPUT}")
add_dependencies(RuyiUnifiedBrowser RuyiProtocolProxy)

add_custom_command(TARGET RuyiUnifiedBrowser POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy_directory
            "${CMAKE_SOURCE_DIR}/fingerprints"
            "$<TARGET_FILE_DIR:RuyiUnifiedBrowser>/fingerprints"
    COMMAND "${CMAKE_COMMAND}" -E make_directory
            "$<TARGET_FILE_DIR:RuyiUnifiedBrowser>/configs"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${CMAKE_SOURCE_DIR}/fingerprints/jp.json"
            "$<TARGET_FILE_DIR:RuyiUnifiedBrowser>/configs/userFingerprint.json"
    COMMAND "${CMAKE_COMMAND}" -E copy_directory
            "${CMAKE_SOURCE_DIR}/real"
            "$<TARGET_FILE_DIR:RuyiUnifiedBrowser>/real"
    COMMENT "Copying runtime fingerprint data"
)

if(RUYI_PACKAGE_CHROME)
    if(EXISTS "${RUYI_CHROME_SOURCE_DIR}/Chrome-bin/chrome.exe")
        set(RUYI_PACKAGED_CHROME_EXE
            "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/chrome/Chrome-bin/chrome.exe")
        add_custom_command(
            OUTPUT "${RUYI_PACKAGED_CHROME_EXE}"
            COMMAND "${CMAKE_COMMAND}" -E copy_directory
                    "${RUYI_CHROME_SOURCE_DIR}"
                    "${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/chrome"
            DEPENDS "${RUYI_CHROME_SOURCE_DIR}/Chrome-bin/chrome.exe"
            COMMENT "Copying patched browser runtime"
            VERBATIM
        )
        add_custom_target(RuyiBrowserRuntime ALL DEPENDS "${RUYI_PACKAGED_CHROME_EXE}")
    else()
        message(WARNING
            "Patched browser runtime was not found at "
            "${RUYI_CHROME_SOURCE_DIR}/Chrome-bin/chrome.exe. "
            "Set RUYI_CHROME_SOURCE_DIR or create ${CMAKE_SOURCE_DIR}/chrome "
            "if you want build output to contain chrome/Chrome-bin/chrome.exe.")
    endif()
endif()

if(WIN32)
    find_program(WINDEPLOYQT_EXECUTABLE windeployqt HINTS "${Qt6_DIR}/../../../bin")
    if(WINDEPLOYQT_EXECUTABLE)
        add_custom_command(TARGET RuyiUnifiedBrowser POST_BUILD
            COMMAND "${WINDEPLOYQT_EXECUTABLE}"
                    --no-translations
                    "$<TARGET_FILE:RuyiUnifiedBrowser>"
            COMMENT "Deploying Qt runtime dependencies via windeployqt"
        )
    endif()
endif()
