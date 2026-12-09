# The C2 relations of the Lether port as one static library for xrpld
# (xrpld/lether.h). The Makefile beside this file still builds the
# artifact's own library and demos; this file builds only liblether.a.
#
# Each relation compiles the whole library (src/lazer.c) against its own
# params.h, so liblether.a holds five copies of it. Their symbols are
# compiled hidden and then made local to each relation's object (ld -r on
# Apple, objcopy --localize-hidden elsewhere), so that only the lether_*
# functions of xrpld/lether.h are global.
cmake_minimum_required(VERSION 3.20)
project(lether C)

option(LETHER_BUILD_TESTS "Build the self tests against the proof sets" OFF)

set(LETHER_RELATIONS send refresh convertback clawback register)
set(LETHER_REL_DIR_send send-n3-q43)
set(LETHER_REL_DIR_refresh refresh-q43)
set(LETHER_REL_DIR_convertback convertback-q43)
set(LETHER_REL_DIR_clawback clawback-q43)
set(LETHER_REL_DIR_register register-q43)
set(LETHER_REL_ID_send 1)
set(LETHER_REL_ID_refresh 2)
set(LETHER_REL_ID_convertback 3)
set(LETHER_REL_ID_clawback 4)
set(LETHER_REL_ID_register 5)

# GMP and MPFR: the Conan packages when present, else a system install.
find_package(gmp CONFIG QUIET)
find_package(mpfr CONFIG QUIET)
if(TARGET gmp::libgmp AND TARGET mpfr::mpfr)
    set(LETHER_MP_LIBS mpfr::mpfr gmp::libgmp)
else()
    find_path(GMP_INCLUDE_DIR gmp.h REQUIRED)
    find_path(MPFR_INCLUDE_DIR mpfr.h REQUIRED)
    find_library(GMP_LIBRARY gmp REQUIRED)
    find_library(MPFR_LIBRARY mpfr REQUIRED)
    add_library(lether_mp INTERFACE)
    target_include_directories(
        lether_mp
        INTERFACE ${GMP_INCLUDE_DIR} ${MPFR_INCLUDE_DIR}
    )
    target_link_libraries(lether_mp INTERFACE ${MPFR_LIBRARY} ${GMP_LIBRARY})
    set(LETHER_MP_LIBS lether_mp)
endif()

# lazer.h, as the Makefile writes it
set(LETHER_GEN ${CMAKE_CURRENT_BINARY_DIR}/gen)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/src/lazer-in1.h LETHER_IN1)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/config.h LETHER_CONFIG)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/src/lazer-in2.h LETHER_IN2)
file(READ ${CMAKE_CURRENT_SOURCE_DIR}/src/moduli.h LETHER_MODULI)
file(
    WRITE
    ${LETHER_GEN}/lazer.h
    "${LETHER_IN1}\n#ifndef LAZER_CONFIG_H\n#define LAZER_CONFIG_H\n\n${LETHER_CONFIG}\n#endif\n\n${LETHER_IN2}\n${LETHER_MODULI}"
)

# Falcon, from its zip with the artifact's patch
set(LETHER_FALCON ${CMAKE_CURRENT_BINARY_DIR}/Falcon-impl-20211101)
if(NOT EXISTS ${LETHER_FALCON}/falcon.c)
    file(
        ARCHIVE_EXTRACT
        INPUT ${CMAKE_CURRENT_SOURCE_DIR}/third_party/Falcon-impl-20211101.zip
        DESTINATION ${CMAKE_CURRENT_BINARY_DIR}
    )
    find_program(PATCH_EXECUTABLE patch REQUIRED)
    execute_process(
        COMMAND
            ${PATCH_EXECUTABLE} -p1 -i
            ${CMAKE_CURRENT_SOURCE_DIR}/src/falcon.patch
        WORKING_DIRECTORY ${LETHER_FALCON}
        COMMAND_ERROR_IS_FATAL ANY
    )
endif()

set(LETHER_DEFINES NDEBUG LAZER_PORTABLE_NTT FALCON_FPNATIVE)
# -fno-common: a tentative definition (barC, lether_ctx, the stopwatches)
# would otherwise stay a common symbol that the five relations share.
set(LETHER_OPTIONS -O3 -fomit-frame-pointer -fvisibility=hidden -fno-common -w)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    # aes256ctr-amd64.c: AES-NI
    list(APPEND LETHER_OPTIONS -maes -mssse3 -msse4.1)
endif()

add_library(lether_falcon OBJECT)
foreach(
    f
    codec
    common
    falcon
    fft
    fpr
    keygen
    rng
    shake
    sign
    vrfy
)
    target_sources(lether_falcon PRIVATE ${LETHER_FALCON}/${f}.c)
endforeach()
target_compile_definitions(lether_falcon PRIVATE ${LETHER_DEFINES})
target_compile_options(lether_falcon PRIVATE ${LETHER_OPTIONS})
set_target_properties(lether_falcon PROPERTIES POSITION_INDEPENDENT_CODE ON)

set(LETHER_REL_OBJECTS)
foreach(rel ${LETHER_RELATIONS})
    set(dir ${CMAKE_CURRENT_SOURCE_DIR}/demos/${LETHER_REL_DIR_${rel}})
    add_library(lether_${rel}_unit OBJECT xrpld/lether-rel.c)
    target_compile_definitions(
        lether_${rel}_unit
        PRIVATE
            ${LETHER_DEFINES}
            LETHER_REL=${rel}
            "LETHER_PARAMS_H=\"${dir}/params.h\""
            "LETHER_DATA_H=\"${CMAKE_CURRENT_SOURCE_DIR}/xrpld/stub-data.h\""
    )
    target_compile_options(
        lether_${rel}_unit
        PRIVATE
            ${LETHER_OPTIONS}
            -include
            ${CMAKE_CURRENT_SOURCE_DIR}/xrpld/quiet.h
    )
    target_include_directories(
        lether_${rel}_unit
        PRIVATE
            ${LETHER_GEN}
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${CMAKE_CURRENT_SOURCE_DIR}/xrpld
            ${LETHER_FALCON}
    )
    target_link_libraries(lether_${rel}_unit PRIVATE ${LETHER_MP_LIBS})
    set_target_properties(
        lether_${rel}_unit
        PROPERTIES POSITION_INDEPENDENT_CODE ON
    )

    set(out ${CMAKE_CURRENT_BINARY_DIR}/lether-${rel}.o)
    if(APPLE)
        set(localize ${CMAKE_LINKER} -r $<TARGET_OBJECTS:lether_${rel}_unit> -o ${out})
    else()
        if(NOT CMAKE_OBJCOPY)
            message(FATAL_ERROR "lether: objcopy is needed to localize symbols")
        endif()
        set(localize
            ${CMAKE_OBJCOPY}
            --localize-hidden
            $<TARGET_OBJECTS:lether_${rel}_unit>
            ${out}
        )
    endif()
    add_custom_command(
        OUTPUT ${out}
        COMMAND ${localize}
        DEPENDS lether_${rel}_unit $<TARGET_OBJECTS:lether_${rel}_unit>
        COMMAND_EXPAND_LISTS
        VERBATIM
    )
    set_source_files_properties(
        ${out}
        PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE
    )
    list(APPEND LETHER_REL_OBJECTS ${out})
endforeach()

add_library(
    lether
    STATIC
    xrpld/lether-common.c
    xrpld/lether-pp.c
    ${LETHER_REL_OBJECTS}
    $<TARGET_OBJECTS:lether_falcon>
)
target_compile_definitions(lether PRIVATE ${LETHER_DEFINES})
target_compile_options(lether PRIVATE ${LETHER_OPTIONS})
target_include_directories(
    lether
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/xrpld>
        $<INSTALL_INTERFACE:include>
)
target_link_libraries(lether PUBLIC ${LETHER_MP_LIBS} m)
set_target_properties(lether PROPERTIES POSITION_INDEPENDENT_CODE ON)

install(TARGETS lether ARCHIVE DESTINATION lib)
install(FILES xrpld/lether.h DESTINATION include)

if(LETHER_BUILD_TESTS)
    enable_testing()
    foreach(rel ${LETHER_RELATIONS})
        add_executable(lether_selftest_${rel} xrpld/selftest.c)
        target_compile_definitions(
            lether_selftest_${rel}
            PRIVATE LETHER_REL=${rel} LETHER_REL_ID=${LETHER_REL_ID_${rel}}
        )
        target_include_directories(
            lether_selftest_${rel}
            PRIVATE
                ${CMAKE_CURRENT_SOURCE_DIR}/demos/${LETHER_REL_DIR_${rel}}
        )
        target_compile_options(lether_selftest_${rel} PRIVATE -w)
        target_link_libraries(lether_selftest_${rel} PRIVATE lether)
    endforeach()
    add_executable(lether_selftest_encrypt xrpld/selftest-encrypt.c)
    target_include_directories(
        lether_selftest_encrypt
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/demos/convert-q43
    )
    target_compile_options(lether_selftest_encrypt PRIVATE -w)
    target_link_libraries(lether_selftest_encrypt PRIVATE lether)
endif()
