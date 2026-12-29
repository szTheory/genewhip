cmake_minimum_required(VERSION 3.24)
project(Genewhip VERSION 0.12.0 LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CTest)
option(GENEWHIP_TEST_HOOKS "Compile private allocation test hook (not public API)" ${BUILD_TESTING})
option(GENEWHIP_BUILD_TOOLS "Build original diagnostic and evidence tools" ON)
option(GENEWHIP_BUILD_DESKTOP "Build the SDL3 desktop runner (fetches a pinned SDL3 source archive)" OFF)
option(GENEWHIP_BUILD_LIBRETRO "Build the private Libretro shared core" OFF)
option(GENEWHIP_BUILD_LIBRETRO_INPUT_PROBE "Build the test-only Libretro keyboard input probe" OFF)
set(GENEWHIP_INSTALL_PACKAGE_VERSION "${PROJECT_VERSION}" CACHE STRING
  "Version advertised by the installed Genewhip CMake package")

add_library(genewhip_core STATIC src/core.c src/cpu68000.c src/z80.c src/z80_bus.c src/bus.c src/vdp.c src/io.c src/psg.c src/ym2612.c src/state_digest.c src/state.c src/render.c src/diagnostic.c src/diagnostics.c src/audio_out.c src/image.c)
add_library(Genewhip::core ALIAS genewhip_core)
set_target_properties(genewhip_core PROPERTIES EXPORT_NAME core C_STANDARD 17
  C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
target_include_directories(genewhip_core PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(genewhip_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif()
if(GENEWHIP_TEST_HOOKS)
  target_compile_definitions(genewhip_core PRIVATE GW_TEST_HOOKS)
endif()

if(GENEWHIP_BUILD_LIBRETRO)
  set_target_properties(genewhip_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    C_VISIBILITY_PRESET hidden)
  add_library(genewhip_libretro SHARED src/libretro/adapter.c)
  target_include_directories(genewhip_libretro PRIVATE src/libretro/vendor)
  target_link_libraries(genewhip_libretro PRIVATE Genewhip::core)
  set_target_properties(genewhip_libretro PROPERTIES
    OUTPUT_NAME genewhip_libretro
    PREFIX ""
    C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO
    C_VISIBILITY_PRESET hidden)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(genewhip_libretro PRIVATE
      -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
  endif()
endif()

install(TARGETS genewhip_core EXPORT GenewhipTargets ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/genewhip DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/genewhip)
install(FILES packaging/notices/THIRD-PARTY-ymfm.txt DESTINATION ${CMAKE_INSTALL_DATADIR}/genewhip/notices)
install(EXPORT GenewhipTargets NAMESPACE Genewhip:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Genewhip)
configure_package_config_file(cmake/GenewhipConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/GenewhipConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Genewhip)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/GenewhipConfigVersion.cmake
  VERSION ${GENEWHIP_INSTALL_PACKAGE_VERSION} COMPATIBILITY ExactVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/GenewhipConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/GenewhipConfigVersion.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Genewhip)

if(BUILD_TESTING OR GENEWHIP_BUILD_TOOLS)
  add_executable(gw_build_rom tests/diagnostic/build_rom.c)
  set_target_properties(gw_build_rom PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin
    COMMAND gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/tests/diagnostic/diagnostic.S
      ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin
    DEPENDS gw_build_rom tests/diagnostic/diagnostic.S VERBATIM)
  add_custom_target(gw_diagnostic ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin)
endif()

if(GENEWHIP_BUILD_TOOLS)
  # Evidence consumes generated target settings, after generator expressions and
  # toolchain/target properties have been resolved. Keep unsupported modes closed.
  if(CMAKE_CONFIGURATION_TYPES OR NOT CMAKE_GENERATOR MATCHES "^(Unix Makefiles|Ninja)$")
    message(FATAL_ERROR "Evidence tools require single-config Unix Makefiles or Ninja; disable GENEWHIP_BUILD_TOOLS for other generators")
  endif()
  if(CMAKE_VERSION VERSION_LESS 3.27)
    message(FATAL_ERROR "Evidence tools require CMake 3.27+ for generated configuration identity; core-only builds support 3.24+")
  endif()
  cmake_file_api(QUERY API_VERSION 1 CODEMODEL 2)
  file(SHA256 "${CMAKE_C_COMPILER}" GW_COMPILER_HASH)
  string(SHA256 GW_CONFIGURATION_SEED
    "${GW_COMPILER_HASH}|${CMAKE_C_COMPILER_ID}|${CMAKE_C_COMPILER_VERSION}|${CMAKE_C_FLAGS}|${CMAKE_C_FLAGS_DEBUG}|${CMAKE_C_FLAGS_RELEASE}|${CMAKE_C_FLAGS_RELWITHDEBINFO}|${CMAKE_C_FLAGS_MINSIZEREL}|${CMAKE_EXE_LINKER_FLAGS}|${CMAKE_EXE_LINKER_FLAGS_DEBUG}|${CMAKE_EXE_LINKER_FLAGS_RELEASE}|${CMAKE_EXE_LINKER_FLAGS_RELWITHDEBINFO}|${CMAKE_EXE_LINKER_FLAGS_MINSIZEREL}|${CMAKE_BUILD_TYPE}|${CMAKE_SYSTEM_NAME}|${CMAKE_SYSTEM_PROCESSOR}|${CMAKE_OSX_ARCHITECTURES}|${CMAKE_OSX_DEPLOYMENT_TARGET}|${CMAKE_OSX_SYSROOT}|${CMAKE_SYSROOT}|${GENEWHIP_TEST_HOOKS}|C17|api6")
  # The codemodel contains resolved flags/defines/includes and link fragments.
  # Driver arguments and toolchain command templates live outside that model.
  set(GW_DRIVER_CONFIGURATION "${CMAKE_VERSION}|${CMAKE_GENERATOR}")
  foreach(setting CMAKE_C_COMPILER_ARG1 CMAKE_C_COMPILER_TARGET
      CMAKE_C_COMPILER_EXTERNAL_TOOLCHAIN CMAKE_C_COMPILER_LAUNCHER
      CMAKE_C_LINKER_LAUNCHER CMAKE_C_COMPILE_OBJECT CMAKE_C_LINK_EXECUTABLE
      CMAKE_C_ARCHIVE_CREATE CMAKE_C_ARCHIVE_APPEND CMAKE_C_ARCHIVE_FINISH
      CMAKE_C_CREATE_STATIC_LIBRARY CMAKE_C_STANDARD_LIBRARIES)
    string(APPEND GW_DRIVER_CONFIGURATION "\n${setting}=${${setting}}")
  endforeach()
  foreach(program CMAKE_AR CMAKE_RANLIB CMAKE_LINKER CMAKE_C_COMPILER_AR CMAKE_C_COMPILER_RANLIB)
    if(EXISTS "${${program}}")
      file(SHA256 "${${program}}" program_hash)
      string(APPEND GW_DRIVER_CONFIGURATION "\n${program}=${program_hash}")
    endif()
  endforeach()
  # Private build file only; bracket quoting preserves literal toolchain text.
  configure_file(cmake/EvidenceDriver.cmake.in ${CMAKE_CURRENT_BINARY_DIR}/EvidenceDriver.cmake @ONLY)
  configure_file(cmake/EvidenceIdentity.cmake.in ${CMAKE_CURRENT_BINARY_DIR}/EvidenceIdentity.cmake @ONLY)
  add_custom_target(gw_evidence_identity
    COMMAND ${CMAKE_COMMAND} -DGW_ACTIVE_CONFIG=$<CONFIG> -P ${CMAKE_CURRENT_BINARY_DIR}/EvidenceIdentity.cmake
    BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/evidence-$<CONFIG>/identity.h
    DEPENDS gw_diagnostic VERBATIM)
  add_executable(gw_diagnostic_runner tools/diagnostic/main.c)
  target_link_libraries(gw_diagnostic_runner PRIVATE Genewhip::core)
  add_executable(gw_validate_evidence tools/evidence/main.c tools/evidence/validate.c)
  install(TARGETS gw_diagnostic_runner gw_validate_evidence RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin DESTINATION ${CMAKE_INSTALL_DATADIR}/genewhip)
  foreach(tool gw_diagnostic_runner gw_validate_evidence)
    add_dependencies(${tool} gw_evidence_identity)
    target_include_directories(${tool} PRIVATE tools/evidence ${CMAKE_CURRENT_BINARY_DIR}/evidence-$<CONFIG>)
    set_target_properties(${tool} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
      target_compile_options(${tool} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    endif()
  endforeach()
  if(APPLE)
    add_executable(gw_core_benchmark tools/evidence/core_benchmark.c)
    target_include_directories(gw_core_benchmark PRIVATE src)
    if(GENEWHIP_TEST_HOOKS)
      target_compile_definitions(gw_core_benchmark PRIVATE GW_TEST_HOOKS)
    endif()
    add_dependencies(gw_core_benchmark gw_evidence_identity)
    set_target_properties(gw_core_benchmark PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
      target_compile_options(gw_core_benchmark PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    endif()
  endif()
  # Launchers can rewrite commands after the codemodel is generated. Their
  # behavior is not represented by compile/link fragments, so fail closed.
  function(gw_check_evidence_launchers)
    foreach(property RULE_LAUNCH_COMPILE RULE_LAUNCH_LINK)
      get_property(global_launcher GLOBAL PROPERTY ${property})
      get_property(directory_launcher DIRECTORY PROPERTY ${property})
      if(global_launcher OR directory_launcher)
        message(FATAL_ERROR "Evidence configuration does not support command launchers")
      endif()
    endforeach()
    foreach(target genewhip_core gw_build_rom gw_diagnostic_runner gw_validate_evidence)
      foreach(property C_COMPILER_LAUNCHER C_LINKER_LAUNCHER RULE_LAUNCH_COMPILE RULE_LAUNCH_LINK)
        get_target_property(launcher ${target} ${property})
        if(launcher)
          message(FATAL_ERROR "Evidence configuration does not support command launchers (${target}.${property})")
        endif()
      endforeach()
    endforeach()
  endfunction()
  cmake_language(DEFER CALL gw_check_evidence_launchers)
endif()

# SDL-free session module shared by the desktop runner and headless clients.
if(BUILD_TESTING OR GENEWHIP_BUILD_TOOLS OR GENEWHIP_BUILD_DESKTOP)
  add_subdirectory(tools/session)
endif()
if(APPLE AND GENEWHIP_BUILD_TOOLS)
  target_link_libraries(gw_core_benchmark PRIVATE gw_session)
endif()
if(GENEWHIP_BUILD_DESKTOP)
  # FetchContent is included only here, so a default configure never downloads code.
  include(cmake/GenewhipDesktop.cmake)
endif()

if(BUILD_TESTING)
  add_executable(gw_bounded_fuzz tests/api/bounded_fuzz.c)
  target_link_libraries(gw_bounded_fuzz PRIVATE Genewhip::core)
  set_target_properties(gw_bounded_fuzz PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
  add_test(NAME libretro_header_provenance_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_header_provenance_contract.py)
  set_tests_properties(libretro_header_provenance_contract PROPERTIES TIMEOUT 10
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME libretro_info_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_info_contract.py)
  set_tests_properties(libretro_info_contract PROPERTIES TIMEOUT 10
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME ci_baseline_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/ci_baseline_contract.py)
  set_tests_properties(ci_baseline_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  # The independent MDX fixture construction: standard-library Python that never
  # imports or invokes the C decoder.
  add_test(NAME mdx_fixture_builder COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/api/mdx_fixture_builder.py)
  set_tests_properties(mdx_fixture_builder PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  # The independent SMD/MDX twin construction and its manifest binding. This is
  # an add_test name, not a build target: run it with python3 -I or via ctest.
  add_test(NAME image_twin_builder COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/api/image_twin_builder.py --check
    --fixtures ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1)
  set_tests_properties(image_twin_builder PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME required_gate_exclude_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/required_gate_exclude_contract.py)
  set_tests_properties(required_gate_exclude_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME tracked_evidence_drift_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/tracked_evidence_drift_contract.py)
  set_tests_properties(tracked_evidence_drift_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME phase36_ci_hardening_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase36_ci_hardening_contract.py)
  set_tests_properties(phase36_ci_hardening_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME base_judge_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/base_judge_contract.py)
  set_tests_properties(base_judge_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  # The publish job's data-only freshness mode. The Apple-only performance tests
  # never reach Linux, so this registers unconditionally.
  add_test(NAME release_freshness_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/release_freshness_contract.py)
  set_tests_properties(release_freshness_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME ctest_registration_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/ctest_registration_contract.py
    --build ${CMAKE_CURRENT_BINARY_DIR})
  set_tests_properties(ctest_registration_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  if(GENEWHIP_TEST_HOOKS)
    # Introspects this build's configured roster, so it is registered only where
    # the full audited test set exists (the native and sanitizer lanes).
    add_test(NAME ctest_properties_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/ctest_properties_contract.py
      --build ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(ctest_properties_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  endif()
  if(TARGET gw_headless)
    add_test(NAME save_fresh_process_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/save_fresh_process_contract.py
      --headless $<TARGET_FILE:gw_headless>
      --fixture ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1/save.bin
      --oracle ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1/oracle.json)
    set_tests_properties(save_fresh_process_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME mapper_scenario_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/mapper_scenario_contract.py
      --headless $<TARGET_FILE:gw_headless>
      --fixture ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sega-mapper-v1/mapper.bin
      --oracle ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sega-mapper-v1/oracle.json
      --scenario ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sega-mapper-v1/scenario.json)
    set_tests_properties(mapper_scenario_contract PROPERTIES TIMEOUT 120
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} RESOURCE_LOCK "gw-binutils-cache")
    add_test(NAME load_result_headless_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/load_result_headless_contract.py
      --headless $<TARGET_FILE:gw_headless>)
    set_tests_properties(load_result_headless_contract PROPERTIES TIMEOUT 30
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  if(APPLE AND GENEWHIP_BUILD_TOOLS)
    add_test(NAME benchmark_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/benchmark_contract.py
      --build ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(benchmark_contract PROPERTIES TIMEOUT 180
      RESOURCE_LOCK "gw-performance")
    add_test(NAME corpus_rtf_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/corpus_rtf_contract.py --self-test)
    set_tests_properties(corpus_rtf_contract PROPERTIES TIMEOUT 30
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/phase12)
    add_test(NAME performance_gate COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tools/evidence/performance_gate.py --validate-only
      --baseline ${CMAKE_SOURCE_DIR}/evidence/phase27-rtf-baseline.json)
    set_tests_properties(performance_gate PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    add_test(NAME performance_gate_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/performance_gate_contract.py --self-test
      --baseline ${CMAKE_SOURCE_DIR}/evidence/phase27-rtf-baseline.json
      --report ${CMAKE_SOURCE_DIR}/evidence/phase27-rtf-report.json)
    set_tests_properties(performance_gate_contract PROPERTIES TIMEOUT 120
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    add_test(NAME performance_baseline_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tools/evidence/performance_gate.py --measure
      --build ${CMAKE_CURRENT_BINARY_DIR}
      --baseline ${CMAKE_SOURCE_DIR}/evidence/phase27-rtf-baseline.json
      --out ${CMAKE_CURRENT_BINARY_DIR}/phase12/rtf-gate.json)
    set_tests_properties(performance_baseline_contract PROPERTIES TIMEOUT 900
      LABELS "performance;performance-live" SKIP_RETURN_CODE 77
      RUN_SERIAL TRUE RESOURCE_LOCK "gw-performance"
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    add_test(NAME corpus_checkpoint_record COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/corpus_checkpoint_record.py --check
      --out ${CMAKE_SOURCE_DIR}/evidence/phase12-corpus-checkpoint.json)
    set_tests_properties(corpus_checkpoint_record PROPERTIES TIMEOUT 60
      RESOURCE_LOCK "gw-tracked-evidence"
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
  endif()
  add_subdirectory(tests/vectors)
  add_subdirectory(tests/z80)
  add_subdirectory(tests/devices)
  add_subdirectory(tests/desktop)
  add_subdirectory(tests/audio)
  if(GENEWHIP_BUILD_LIBRETRO)
    add_executable(libretro_host tests/libretro/host.c)
    target_include_directories(libretro_host PRIVATE
      src/libretro/vendor ${PROJECT_SOURCE_DIR}/include)
    target_link_libraries(libretro_host PRIVATE Genewhip::core ${CMAKE_DL_LIBS})
    set_target_properties(libretro_host PROPERTIES
      C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
      target_compile_options(libretro_host PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    endif()
    add_dependencies(libretro_host gw_diagnostic)
    add_dependencies(libretro_host genewhip_libretro)
    add_test(NAME libretro_host_smoke COMMAND libretro_host
      smoke
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    set_tests_properties(libretro_host_smoke PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_host_contract COMMAND libretro_host
      contract
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    set_tests_properties(libretro_host_contract PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_callbacks COMMAND libretro_host
      callbacks
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    set_tests_properties(libretro_callbacks PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_pixels_stop COMMAND libretro_host
      pixels-stop
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    set_tests_properties(libretro_pixels_stop PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_save_memory COMMAND libretro_host
      save-memory
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1/save.bin")
    set_tests_properties(libretro_save_memory PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_save_memory_smd COMMAND libretro_host
      save-memory-smd
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1/save.smd")
    set_tests_properties(libretro_save_memory_smd PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_state COMMAND libretro_host
      state
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/state-stress/state-stress.bin")
    set_tests_properties(libretro_state PROPERTIES TIMEOUT 30)
    # The downloaded-core adoption lane runs the same mode on the PAL image.
    add_test(NAME libretro_state_region_e COMMAND libretro_host
      state
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-E.bin")
    set_tests_properties(libretro_state_region_e PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_state_save_ram COMMAND libretro_host
      state-save-ram
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1/save.bin")
    set_tests_properties(libretro_state_save_ram PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_state_audio COMMAND libretro_host
      state-audio
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/state-stress/state-stress.bin")
    set_tests_properties(libretro_state_audio PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_state_stop_frame COMMAND libretro_host
      state-stop-frame
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    set_tests_properties(libretro_state_stop_frame PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_mapper COMMAND libretro_host
      mapper
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sega-mapper-v1/mapper.bin")
    set_tests_properties(libretro_mapper PROPERTIES TIMEOUT 30)
    add_test(NAME libretro_host_rejection_log COMMAND libretro_host
      log-rejection
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/triage-controls/control.bin")
    set_tests_properties(libretro_host_rejection_log PROPERTIES TIMEOUT 30
      LABELS triage-contract)
    add_test(NAME libretro_region_notice COMMAND libretro_host
      region-notice
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/triage-controls/region-pal.bin"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-E.bin"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-U.bin")
    set_tests_properties(libretro_region_notice PROPERTIES TIMEOUT 30
      LABELS triage-contract)
    add_test(NAME libretro_region_option COMMAND libretro_host
      region-option
      "$<TARGET_FILE:genewhip_libretro>"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-E.bin"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-U.bin")
    set_tests_properties(libretro_region_option PROPERTIES TIMEOUT 30
      LABELS triage-contract)
    add_test(NAME libretro_image_route COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_image_route.py
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --out ${CMAKE_CURRENT_BINARY_DIR}/libretro-image-route.json)
    set_tests_properties(libretro_image_route PROPERTIES TIMEOUT 60)
    add_test(NAME libretro_zip_smd COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_zip_smd.py
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --out ${CMAKE_CURRENT_BINARY_DIR}/libretro-zip-smd.json)
    set_tests_properties(libretro_zip_smd PROPERTIES TIMEOUT 60)
    add_test(NAME libretro_image_route_parity COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/image_route_parity.py
      --headless $<TARGET_FILE:gw_headless>
      --reader-probe $<TARGET_FILE:gw_reader_probe>
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --out ${CMAKE_CURRENT_BINARY_DIR}/image-route-parity.json)
    set_tests_properties(libretro_image_route_parity PROPERTIES TIMEOUT 90
      ENVIRONMENT "SDL_VIDEODRIVER=dummy;SDL_AUDIODRIVER=dummy")
    add_test(NAME libretro_image_route_control COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_image_route.py
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --negative-control)
    set_tests_properties(libretro_image_route_control PROPERTIES TIMEOUT 60)
    add_test(NAME libretro_zip_smd_control COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_zip_smd.py
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --negative-control)
    set_tests_properties(libretro_zip_smd_control PROPERTIES TIMEOUT 60)
    add_test(NAME libretro_image_route_parity_control COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/image_route_parity.py
      --headless $<TARGET_FILE:gw_headless>
      --reader-probe $<TARGET_FILE:gw_reader_probe>
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --negative-control)
    set_tests_properties(libretro_image_route_parity_control PROPERTIES TIMEOUT 90
      ENVIRONMENT "SDL_VIDEODRIVER=dummy;SDL_AUDIODRIVER=dummy")
    add_test(NAME libretro_image_adoption_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/image_adoption.py --self-test
      --headless $<TARGET_FILE:gw_headless>
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --fixtures-dir ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1
      --out ${CMAKE_CURRENT_BINARY_DIR}/image-adoption-self-test.json)
    set_tests_properties(libretro_image_adoption_contract PROPERTIES TIMEOUT 120
      ENVIRONMENT "SDL_VIDEODRIVER=dummy;SDL_AUDIODRIVER=dummy")
    if(BUILD_TESTING AND GENEWHIP_BUILD_LIBRETRO_INPUT_PROBE)
      add_library(libretro_input_probe SHARED tests/libretro/input_probe.c)
      target_include_directories(libretro_input_probe PRIVATE src/libretro/vendor)
      set_target_properties(libretro_input_probe PROPERTIES OUTPUT_NAME genewhip_input_probe_libretro PREFIX "" C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
      if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(libretro_input_probe PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
      endif()
      add_test(NAME libretro_input_probe COMMAND libretro_host input-probe
        "$<TARGET_FILE:libretro_input_probe>" "${CMAKE_CURRENT_SOURCE_DIR}/tests/libretro/input-probe.gwprobe")
      set_tests_properties(libretro_input_probe PROPERTIES TIMEOUT 30)
    endif()
    add_test(NAME libretro_admission COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/libretro_admission.py)
    set_tests_properties(libretro_admission PROPERTIES TIMEOUT 30
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      ENVIRONMENT "GENEWHIP_DIAGNOSTIC_ROM=${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    add_test(NAME libretro_fixture_route COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/libretro_route.py
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --output ${CMAKE_CURRENT_BINARY_DIR}/libretro-route.json)
    set_tests_properties(libretro_fixture_route PROPERTIES TIMEOUT 30
      DEPENDS libretro_admission
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      ENVIRONMENT "GENEWHIP_DIAGNOSTIC_ROM=${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin")
    add_test(NAME libretro_route_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_route_contract.py
      --report ${CMAKE_CURRENT_BINARY_DIR}/libretro-route.json
      --library $<TARGET_FILE:genewhip_libretro>)
    set_tests_properties(libretro_route_contract PROPERTIES TIMEOUT 30
      DEPENDS libretro_fixture_route
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME retroarch_checkpoint_independent_game_v2 COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/retroarch_visible_checkpoint.py --check
      --fixture-id genewhip-independent-game-v2 --core $<TARGET_FILE:genewhip_libretro>)
    set_tests_properties(retroarch_checkpoint_independent_game_v2 PROPERTIES TIMEOUT 240
      SKIP_RETURN_CODE 77
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME retroarch_checkpoint_recursion94 COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/retroarch_visible_checkpoint.py --check
      --fixture-id genewhip-phase5-b --core $<TARGET_FILE:genewhip_libretro>
      --record ${CMAKE_SOURCE_DIR}/evidence/phase12-recursion94-retroarch.json)
    set_tests_properties(retroarch_checkpoint_recursion94 PROPERTIES TIMEOUT 300
      SKIP_RETURN_CODE 77
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
  endif()
  if(GENEWHIP_BUILD_TOOLS AND GENEWHIP_TEST_HOOKS)
    add_subdirectory(tools/evidence/fm_compare)
  endif()
  add_executable(evidence_contract tests/evidence/evidence_contract.c tools/evidence/validate.c)
  target_include_directories(evidence_contract PRIVATE tools/evidence)
  set_target_properties(evidence_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME evidence_contract COMMAND evidence_contract)
  set_tests_properties(evidence_contract PROPERTIES TIMEOUT 15)
  if(GENEWHIP_BUILD_TOOLS)
    file(RELATIVE_PATH PHASE5_DIAGNOSTIC_ROM_RELATIVE
      "${PROJECT_SOURCE_DIR}" "${PROJECT_BINARY_DIR}/diagnostic.bin")
    # The sanitized public snapshot omits the phase5 private admission chain;
    # these tests stay registered for full-history local runs only.
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-admission-a.json")
      add_test(NAME phase5_public_admission_contract COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/public_admission_contract.py
        ${PHASE5_DIAGNOSTIC_ROM_RELATIVE})
      set_tests_properties(phase5_public_admission_contract PROPERTIES TIMEOUT 60)
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.planning/phases/GW-05-candidate-admission-and-baseline/05-02-SUMMARY.md")
      add_test(NAME phase5_admission_contract COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase5_admission_contract.py --self-test --consumer-self-test)
      set_tests_properties(phase5_admission_contract PROPERTIES TIMEOUT 30 LABELS "private-historical-admission")
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.planning/phases/GW-05-candidate-admission-and-baseline/05-02-SUMMARY.md")
      add_test(NAME phase5_build_contract COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase5_build_contract.py --policy-self-test)
      set_tests_properties(phase5_build_contract PROPERTIES TIMEOUT 30
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS "private-historical-admission")
      add_test(NAME phase5_build_enforcement COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase5_build_contract.py --enforcement-self-test)
      set_tests_properties(phase5_build_enforcement PROPERTIES TIMEOUT 180 LABELS "phase5-capability;local-isolation;private-historical-admission")
      add_test(NAME phase5_reference_contract COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/phase5_reference.py --self-test --decision D-118)
      set_tests_properties(phase5_reference_contract PROPERTIES TIMEOUT 30 LABELS "private-historical-admission")
      add_test(NAME phase5_reference_pair COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/phase5_reference.py
        --verify-pair ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-reference-d118.json --decision D-118)
      set_tests_properties(phase5_reference_pair PROPERTIES TIMEOUT 1800
        SKIP_RETURN_CODE 77 LABELS "phase5-capability;local-reference-evidence;private-historical-admission")
      option(GENEWHIP_PHASE5_ENABLE_REFERENCE_QUALIFY
        "Enable the opt-in long-running Phase 5 MAME route qualification lane" OFF)
      if(GENEWHIP_PHASE5_ENABLE_REFERENCE_QUALIFY)
        add_test(NAME phase5_reference_qualify COMMAND ${Python3_EXECUTABLE} -I
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/phase5_reference.py --qualify-next --decision D-118
          --ledger ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/candidate-screening-v2.json
          --eligibility ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-eligibility-v2.json
          --output ${CMAKE_CURRENT_BINARY_DIR}/phase5-reference-qualification.json)
        set_tests_properties(phase5_reference_qualify PROPERTIES TIMEOUT 1800
          LABELS "phase5-capability;local-mame;opt-in;private-historical-admission")
      endif()
    endif()
    add_test(NAME phase5_baseline_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase5_baseline_contract.py --self-test)
    set_tests_properties(phase5_baseline_contract PROPERTIES TIMEOUT 30)
    add_test(NAME phase5_game_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/phase5_game.py --self-test)
    set_tests_properties(phase5_game_contract PROPERTIES TIMEOUT 30)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.planning/phases/GW-05-candidate-admission-and-baseline/05-02-SUMMARY.md")
      add_test(NAME phase5_admitted_pair COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase5_admission_contract.py --verify-admitted-pair)
      set_tests_properties(phase5_admitted_pair PROPERTIES TIMEOUT 60 LABELS "private-historical-admission")
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.planning/phases/GW-05-candidate-admission-and-baseline/05-02-SUMMARY.md")
      add_test(NAME phase5_baseline_evidence COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/phase5_baseline.py
        --validate-handoff ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-failure-inventory.json
        --baseline ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-baseline.json)
      set_tests_properties(phase5_baseline_evidence PROPERTIES TIMEOUT 30 LABELS "private-historical-admission")
    endif()
    option(GENEWHIP_PHASE5_ENABLE_BASELINE_COLLECTION
      "Enable the opt-in, bounded local Phase 5 Genewhip baseline collection" OFF)
    if(GENEWHIP_PHASE5_ENABLE_BASELINE_COLLECTION)
      add_test(NAME phase5_baseline_collect COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/phase5_game.py --collect $<TARGET_FILE:gw_headless>
        --roster ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-baseline-roster.json
        --output ${CMAKE_CURRENT_BINARY_DIR}/phase5-baseline.json)
      set_tests_properties(phase5_baseline_collect PROPERTIES TIMEOUT 1800
        LABELS "phase5-capability;local-baseline;opt-in")
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-admission-a.json")
      add_test(NAME phase5_tracer COMMAND ${Python3_EXECUTABLE} -I
        ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/phase5_baseline.py
        --tracer $<TARGET_FILE:gw_headless> --output ${PROJECT_SOURCE_DIR}/build/phase5/phase5-tracer.json)
      set_tests_properties(phase5_tracer PROPERTIES TIMEOUT 60)
    endif()
    add_test(NAME evidence_integration COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/integration.py
      $<TARGET_FILE:gw_diagnostic_runner> $<TARGET_FILE:gw_validate_evidence>
      ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin)
    set_tests_properties(evidence_integration PROPERTIES TIMEOUT 30)
    add_test(NAME evidence_configuration COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/configuration.py
      ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_COMMAND})
    set_tests_properties(evidence_configuration PROPERTIES TIMEOUT 120)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-admission-a.json"
     OR EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase5-public-admissions.json")
    add_test(NAME fixture_manifest COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/fixture_manifest.py
      ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin repository)
    set_tests_properties(fixture_manifest PROPERTIES TIMEOUT 15)
  endif()
  add_test(NAME battery_save_admission COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/save_fixture_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(battery_save_admission PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} RESOURCE_LOCK "gw-binutils-cache")
  add_test(NAME mapper_fixture_admission COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/mapper_fixture_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(mapper_fixture_admission PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} RESOURCE_LOCK "gw-binutils-cache")
  add_test(NAME bootcheck_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/bootcheck_contract.py)
  set_tests_properties(bootcheck_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME rebaseline_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/rebaseline_contract.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR}
    --bootcheck ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/bootcheck.py)
  set_tests_properties(rebaseline_contract PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME observation_emission_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/observation_emission_contract.py
    --headless $<TARGET_FILE:gw_headless>
    --bootcheck ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/bootcheck.py)
  set_tests_properties(observation_emission_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME policy_docs_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/policy_docs_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(policy_docs_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME triage_fixture_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/triage_fixture_contract.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  # CPU-bound: it runs a real headless workload, so under the gate's bounded
  # -j it shares cores with its neighbours and takes roughly twice its serial
  # 42 s. The timeout covers contention; it does not hide a hang.
  set_tests_properties(triage_fixture_contract PROPERTIES TIMEOUT 300
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME triage_boot_checkpoint_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/triage_boot_checkpoint_contract.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR}
    --bootcheck ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/bootcheck.py
    --policy ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/boot_policy.py)
  set_tests_properties(triage_boot_checkpoint_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME header_classifier_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/header_classifier_contract.py
    --classifier ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/header_classify.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(header_classifier_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME black_frame_classifier_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/black_frame_classifier_contract.py
    --classifier ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/black_frame_classify.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(black_frame_classifier_contract PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME sprite_visibility_classifier_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/sprite_visibility_classifier_contract.py
    --classifier ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/sprite_visibility_classify.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(sprite_visibility_classifier_contract PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME progression_classifier_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/progression_classifier_contract.py
    --classifier ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/progression_classify.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(progression_classifier_contract PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME rejection_taxonomy_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/rejection_taxonomy_contract.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(rejection_taxonomy_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME region_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/region_contract.py
    --headless $<TARGET_FILE:gw_headless>
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(region_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME disposition_matrix_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/disposition_matrix_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR} --require-named-set --require-public-summary)
  set_tests_properties(disposition_matrix_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME invalidation_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/invalidation_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR} --require-record)
  set_tests_properties(invalidation_contract PROPERTIES TIMEOUT 90
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME release_source_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/release_source_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR}
    --headless $<TARGET_FILE:gw_headless>
    --bootcheck ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/bootcheck.py
    --policy ${CMAKE_CURRENT_SOURCE_DIR}/scripts/evidence/boot_policy.py)
  set_tests_properties(release_source_contract PROPERTIES TIMEOUT 240
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME release_staging_hygiene_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/release_staging_hygiene_contract.py
    --root ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(release_staging_hygiene_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v09_package_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v09_package_contract.py)
  set_tests_properties(v09_package_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v12_package_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v12_package_contract.py)
  set_tests_properties(v12_package_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v08_inventory_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v08_inventory_contract.py)
  set_tests_properties(v08_inventory_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v08_delivery_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v08_delivery_contract.py)
  set_tests_properties(v08_delivery_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v08_adoption_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v08_adoption_contract.py)
  set_tests_properties(v08_adoption_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v09_delivery_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v09_delivery_contract.py)
  set_tests_properties(v09_delivery_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v09_adoption_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v09_adoption_contract.py)
  set_tests_properties(v09_adoption_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v09_inventory_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v09_inventory_contract.py)
  set_tests_properties(v09_inventory_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v07_inventory_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v07_inventory_contract.py)
  set_tests_properties(v07_inventory_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v07_delivery_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v07_delivery_contract.py)
  set_tests_properties(v07_delivery_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v05_inventory_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v05_inventory_contract.py)
  set_tests_properties(v05_inventory_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v06_inventory_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v06_inventory_contract.py)
  set_tests_properties(v06_inventory_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v05_required_lane_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v05_required_lane_contract.py)
  set_tests_properties(v05_required_lane_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v05_delivery_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v05_delivery_contract.py)
  set_tests_properties(v05_delivery_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v06_delivery_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v06_delivery_contract.py)
  set_tests_properties(v06_delivery_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v05_adoption_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v05_adoption_contract.py)
  set_tests_properties(v05_adoption_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v06_adoption_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v06_adoption_contract.py)
  set_tests_properties(v06_adoption_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v07_adoption_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v07_adoption_contract.py)
  set_tests_properties(v07_adoption_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The Phase 35 adoption records are written after the published release is
  # adopted, so they are guarded on presence. Register each record as its own
  # named check so a lane cannot pass by running only the combined summary.
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-adoption-macos.json)
    add_test(NAME phase35_adoption_macos_record COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v07_adoption_contract.py
      --check-macos ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-adoption-macos.json)
    set_tests_properties(phase35_adoption_macos_record PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-adoption-linux.json)
    add_test(NAME phase35_adoption_linux_record COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v07_adoption_contract.py
      --check-linux ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-adoption-linux.json)
    set_tests_properties(phase35_adoption_linux_record PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-adoption.json)
    add_test(NAME phase35_adoption_combined_record COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v07_adoption_contract.py
      --check-combined ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-adoption.json)
    set_tests_properties(phase35_adoption_combined_record PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  # The Phase 28 adoption validator implements per-record modes; register each
  # committed record as its own named check so a lane cannot pass by running
  # only the combined summary.
  add_test(NAME v06_adoption_macos_record COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v06_adoption_contract.py
    --check-macos ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase28-adoption-macos.json)
  set_tests_properties(v06_adoption_macos_record PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v06_adoption_linux_record COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v06_adoption_contract.py
    --check-linux ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase28-adoption-linux.json)
  set_tests_properties(v06_adoption_linux_record PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME v06_adoption_combined_record COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/v06_adoption_contract.py
    --check-combined ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase28-adoption.json)
  set_tests_properties(v06_adoption_combined_record PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The release-source record is written after the sanitized snapshot is
  # measured, so it is a local provenance artifact and is intentionally absent
  # from the public snapshot. Register the check only when the record exists;
  # the sanitized source has no record to reconcile.
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase28-release-source-evidence.json)
    add_test(NAME phase28_release_evidence_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase28_release_evidence_contract.py
      --check --require-merge --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase28-release-source-evidence.json)
    set_tests_properties(phase28_release_evidence_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  add_test(NAME phase28_release_docs_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase28_release_docs_contract.py)
  set_tests_properties(phase28_release_docs_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The Phase 35 release-source record is written after the sanitized snapshot
  # is measured and the milestone regression record is written at the plan
  # boundary, so both are guarded on presence: the sanitized source without a
  # record still configures, and a tree with one reconciles it.
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-release-source-evidence.json)
    add_test(NAME phase35_release_evidence_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase35_release_evidence_contract.py
      --check --require-merge --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-release-source-evidence.json)
    set_tests_properties(phase35_release_evidence_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-regression.json)
    add_test(NAME phase35_regression_evidence_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase35_release_evidence_contract.py
      --check-regression --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-regression.json)
    set_tests_properties(phase35_regression_evidence_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  # The v0.8.0 milestone-exit regression record is written at the plan boundary,
  # so guard it on presence like the phase35 record. It reconciles the recorded
  # denominator and bounds against the measured full-lane report when present.
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase42-regression.json)
    add_test(NAME phase42_regression_evidence_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase42_release_evidence_contract.py
      --check-regression --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase42-regression.json)
    set_tests_properties(phase42_regression_evidence_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  # The v0.9.0 milestone-exit regression record is written at the release
  # boundary, so guard it on presence like the phase42 record. It reconciles the
  # recorded denominator and bounds against the measured full-lane report.
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-regression.json)
    add_test(NAME phase48_regression_evidence_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase48_release_evidence_contract.py
      --check-regression --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-regression.json)
    set_tests_properties(phase48_regression_evidence_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  # The v0.9.0 release and combined adoption records are committed with the
  # release, so register the record-binding modes guarded on their presence,
  # mirroring the phase35 pattern. --check additionally needs downloaded bytes,
  # so it runs in the adoption lane (libretro-adoption.yml), not here.
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-release.json AND
     EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-release-source-evidence.json)
    add_test(NAME phase48_release_record_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase48_release_evidence_contract.py
      --require-merge --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-release.json
      --source-evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-release-source-evidence.json)
    set_tests_properties(phase48_release_record_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-adoption.json)
    add_test(NAME phase48_adoption_record_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase48_release_evidence_contract.py
      --check-adoption --evidence ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase48-adoption.json)
    set_tests_properties(phase48_adoption_record_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  # The refreshed baseline identity is the only proof that the rebaseline record
  # binds the current measured-input set, so register the mode guarded on the
  # record's presence. A skipped host-busy record is accepted by the contract.
  # The newest record wins: a later phase that changes a measured input writes
  # its own record rather than rewriting an earlier phase's history.
  set(GENEWHIP_REBASELINE_RECORD "")
  if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase42-rtf-rebaseline.json)
    set(GENEWHIP_REBASELINE_RECORD ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase42-rtf-rebaseline.json)
  elseif(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase36-rtf-rebaseline.json)
    set(GENEWHIP_REBASELINE_RECORD ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase36-rtf-rebaseline.json)
  elseif(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-rtf-rebaseline.json)
    set(GENEWHIP_REBASELINE_RECORD ${CMAKE_CURRENT_SOURCE_DIR}/evidence/phase35-rtf-rebaseline.json)
  endif()
  if(GENEWHIP_REBASELINE_RECORD)
    add_test(NAME phase35_rebaseline_contract COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase35_release_evidence_contract.py
      --check-rebaseline --evidence ${GENEWHIP_REBASELINE_RECORD})
    set_tests_properties(phase35_rebaseline_contract PROPERTIES TIMEOUT 60
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endif()
  # The v0.7.0 release documentation contract recomputes the ledger delta, the
  # vector denominator and the refreshed RTF medians, and enforces every release
  # body limitation token. It stays unconditional; its published-section check is
  # guarded inside the contract on evidence/phase35-release.json.
  add_test(NAME phase35_release_docs_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase35_release_docs_contract.py)
  set_tests_properties(phase35_release_docs_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The Phase 42 image and v0.8.0 documentation contract asserts the image page,
  # the four adopter pages and the pre-publication delivery section. It stays
  # unconditional; its published-release and adoption checks are guarded inside
  # the contract on evidence/phase42-release.json and phase42-adoption.json.
  add_test(NAME phase42_release_docs_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase42_release_docs_contract.py)
  set_tests_properties(phase42_release_docs_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The Phase 48 release documentation contract fails by name on any surviving
  # stale "no serialize" / "no snapshot" claim across the public header, docs/,
  # the shipped packaging metadata and the generated package metadata strings.
  # It also asserts the v0.9.0 Deck human-observation row, the PRIV-01 state
  # invariants and the live API-13 surface. It reads only tracked files, so it
  # registers unconditionally.
  add_test(NAME phase48_release_docs_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase48_release_docs_contract.py)
  set_tests_properties(phase48_release_docs_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # Phase 27 calibration provenance, the evidence-authority policy clauses and
  # the zero-VDP-behaviour guard are unconditional so both the hooks-enabled
  # and production lanes enforce them.
  add_test(NAME phase27_provenance COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/phase27_provenance_contract.py --check)
  set_tests_properties(phase27_provenance PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME evidence_authority_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/evidence_authority_contract.py)
  set_tests_properties(evidence_authority_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME vdp_free_a_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/vdp_free_a_contract.py --check)
  set_tests_properties(vdp_free_a_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME vdp_sources_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/vdp_sources_contract.py --check)
  set_tests_properties(vdp_sources_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME image_sources_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/image_sources_contract.py --check)
  set_tests_properties(image_sources_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The Phase 41 bus-window ledger binds the serial window and the Z80 word
  # lanes to authored fixture digests and to the mutation gate's assertions.
  add_test(NAME bus_sources_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/bus_sources_contract.py --check)
  set_tests_properties(bus_sources_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # REG-03: every bound ledger row's fixture must be a CTest-registered binary
  # and the committed ledger delta is regenerated and recomputed here. The
  # historical boundary commits live on public main, so the check is meaningful
  # in both the private tree and the sanitized snapshot.
  add_test(NAME control_roster_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/control_roster_contract.py --check)
  set_tests_properties(control_roster_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # The Phase 30 authority, interlace decision and state inventory contracts read
  # committed source and docs, so they stay unconditional: the release-source
  # tree has no .planning/ and the interlace contract degrades its private scope
  # note to a visible SKIP there rather than failing or skipping the test.
  add_test(NAME slot_authority_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/slot_authority_contract.py --check)
  set_tests_properties(slot_authority_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME vdp_event_order_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/vdp_event_order_contract.py --check)
  set_tests_properties(vdp_event_order_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME interlace_decision_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/interlace_decision_contract.py --check)
  set_tests_properties(interlace_decision_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME state_inventory_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_inventory_contract.py --check)
  set_tests_properties(state_inventory_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME state_roster_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_roster_contract.py --check)
  set_tests_properties(state_roster_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME state_format_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_format_contract.py --check)
  set_tests_properties(state_format_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # PROOF-07: every saving test validates the loader against the bytes it saved.
  # The scan refuses a bare gw_get_state_data/gw_state_write call in any tracked
  # tests C source or header that is not on the documented exemption table, and
  # proves the gate falsifiable by rewriting a saving test in a copied source
  # mapping (both inside and outside tests/api).
  add_test(NAME state_save_validate_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_save_validate_contract.py --check)
  set_tests_properties(state_save_validate_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  add_test(NAME libretro_package_v04_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/libretro_package_v04_contract.py)
  set_tests_properties(libretro_package_v04_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # These release and roster contracts were named by the Phase 20 plans but never
  # registered, so they existed and passed only when run by hand. Register them
  # so drift in the v0.4 records or the v0.5 release surface fails a lane.
  foreach(contract hosted_dependency_contract v04_inventory_contract
      v04_required_lane_contract v04_delivery_contract
      public_snapshot_export_contract)
    add_test(NAME ${contract} COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/${contract}.py)
    set_tests_properties(${contract} PROPERTIES TIMEOUT 120
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  endforeach()
  add_test(NAME independent_game_admission COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/independent_game_admission.py
    ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin)
  set_tests_properties(independent_game_admission PROPERTIES TIMEOUT 1800 SKIP_RETURN_CODE 77 LABELS mame
    RESOURCE_LOCK "gw-mame-route")
  add_test(NAME independent_game_consumer COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/independent_game_admission.py
    ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin --consumer-gate)
  set_tests_properties(independent_game_consumer PROPERTIES TIMEOUT 1800 SKIP_RETURN_CODE 77 LABELS mame
    RESOURCE_LOCK "gw-mame-route")
  add_executable(diagnostics_contract tests/diagnostics/diagnostics_contract.c)
  target_link_libraries(diagnostics_contract PRIVATE Genewhip::core)
  set_target_properties(diagnostics_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(GENEWHIP_TEST_HOOKS)
    target_compile_definitions(diagnostics_contract PRIVATE GW_TEST_HOOKS)
  endif()
  add_test(NAME diagnostics_contract COMMAND diagnostics_contract ${CMAKE_CURRENT_BINARY_DIR}/diagnostic.bin)
  set_tests_properties(diagnostics_contract PROPERTIES TIMEOUT 15)
  foreach(contract load_contract time_contract reset_contract bus_boundary_contract gameplay_bus_contract movem_contract phase6_repairs_contract phase6_safety save_contract mapper_contract load_result_contract cpu_timing_scaffold_contract cpu_helpers_contract cpu_register_families_contract cpu_exception_path_contract image_contract)
    add_executable(${contract} tests/api/${contract}.c)
    target_link_libraries(${contract} PRIVATE Genewhip::core)
    set_target_properties(${contract} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    add_test(NAME ${contract} COMMAND ${contract})
    set_tests_properties(${contract} PROPERTIES TIMEOUT 15)
  endforeach()
  add_executable(region_notice_contract tests/api/region_notice_contract.c)
  target_link_libraries(region_notice_contract PRIVATE Genewhip::core)
  set_target_properties(region_notice_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME region_notice_contract COMMAND region_notice_contract
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-E.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/region-U.bin)
  set_tests_properties(region_notice_contract PROPERTIES TIMEOUT 15 LABELS triage-contract)
  # Every one of the 256^3 region fields against the frozen v0.9.1 admission.
  add_executable(region_admission_sweep tests/api/region_admission_sweep.c)
  target_link_libraries(region_admission_sweep PRIVATE Genewhip::core)
  set_target_properties(region_admission_sweep PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME region_admission_sweep COMMAND region_admission_sweep)
  set_tests_properties(region_admission_sweep PROPERTIES TIMEOUT 300 LABELS triage-contract)
  # Independent API-13 E/U observations and source-bound region/timing targets.
  add_executable(region_probe tests/api/region_probe.c)
  target_link_libraries(region_probe PRIVATE Genewhip::core)
  set_target_properties(region_probe PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME region_probe_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/region_probe_contract.py
    --helper $<TARGET_FILE:region_probe>)
  set_tests_properties(region_probe_contract PROPERTIES TIMEOUT 30
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  if(GENEWHIP_BUILD_LIBRETRO)
    # The libretro lane builds libretro_host by name, so the probe comes with it.
    add_dependencies(libretro_host region_probe)
    add_test(NAME libretro_region_state_upgrade COMMAND ${Python3_EXECUTABLE} -I
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/libretro/region_state_upgrade.py
      --host $<TARGET_FILE:libretro_host>
      --library $<TARGET_FILE:genewhip_libretro>
      --probe $<TARGET_FILE:region_probe>)
    set_tests_properties(libretro_region_state_upgrade PROPERTIES TIMEOUT 60
      LABELS triage-contract)
  endif()
  # Public-API-only twin contract: the committed raw/SMD twins and the save API,
  # so it needs no test hooks and registers unconditionally.
  add_executable(save_twin_contract tests/api/save_twin_contract.c)
  target_link_libraries(save_twin_contract PRIVATE Genewhip::core)
  set_target_properties(save_twin_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME save_twin_contract COMMAND save_twin_contract
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1)
  set_tests_properties(save_twin_contract PROPERTIES TIMEOUT 30 LABELS triage-contract)
  # The state serializer contract reads struct gw_machine internals in both lanes
  # and registers unconditionally, so it runs in the hooks-off production lane too.
  # It needs no GW_TEST_HOOKS define: "save allocates nothing" is proven by the
  # static no-allocation scan in tests/evidence/state_format_contract.py, which has
  # a real-malloc control that can fail. The hooks-only allocation counters cannot
  # observe this path — the accounting wrappers need a non-const owner and both
  # public state functions hold a const machine.
  add_executable(state_contract tests/api/state_contract.c)
  target_link_libraries(state_contract PRIVATE Genewhip::core)
  set_target_properties(state_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  # The pin file carries the published size and the deterministic minimal
  # machine's CRC-32; the size_pin leg binds both to the compiled constants in
  # every lane, so a changed byte or body fails here rather than only in prose.
  target_compile_definitions(state_contract PRIVATE
    GW_STATE_SIZE_PIN="${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_size.txt")
  add_test(NAME state_contract COMMAND state_contract)
  set_tests_properties(state_contract PROPERTIES TIMEOUT 60 LABELS triage-contract)
  # The state loader contract reads struct gw_machine internals and the private
  # cursor accessors only in the hooks build, but the public load path is the
  # same in both lanes, so it registers unconditionally. The fixture directory
  # carries the raw/SMD twins the identity leg loads.
  add_executable(state_load_contract tests/api/state_load_contract.c)
  target_link_libraries(state_load_contract PRIVATE Genewhip::core)
  set_target_properties(state_load_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME state_load_contract COMMAND state_load_contract
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/battery-save-v1)
  set_tests_properties(state_load_contract PROPERTIES TIMEOUT 60 LABELS triage-contract)
  if(GENEWHIP_TEST_HOOKS)
    target_compile_definitions(state_load_contract PRIVATE GW_TEST_HOOKS)
  endif()
  # The bounded, body-aware mutation and fuzz lane. NDEBUG is defined explicitly
  # so the mapper-bank assert in src/bus.c is compiled out and the real range gate
  # is what protects; run under ASan/UBSan a missing gate is a memory error. It
  # uses only the public loader and the internal serializer, so it registers
  # unconditionally.
  add_executable(state_load_fuzz tests/api/state_load_fuzz.c)
  target_link_libraries(state_load_fuzz PRIVATE Genewhip::core)
  set_target_properties(state_load_fuzz PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  target_compile_definitions(state_load_fuzz PRIVATE NDEBUG)
  add_test(NAME state_load_fuzz COMMAND state_load_fuzz)
  set_tests_properties(state_load_fuzz PROPERTIES TIMEOUT 120 LABELS triage-contract)
  # Public-API serialized replay equivalence (PROOF-01): a saved raster-toy state
  # restored into a fresh same-config machine must deliver the same published
  # pictures and PCM as the straight continuation. It reads the public API (and
  # internal.h only for the mid-field predicate), so it registers unconditionally
  # and runs in the hooks-off production lane too.
  add_executable(state_replay_equivalence tests/api/state_replay_equivalence.c)
  target_link_libraries(state_replay_equivalence PRIVATE Genewhip::core)
  set_target_properties(state_replay_equivalence PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME state_replay_equivalence COMMAND state_replay_equivalence
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/raster-toy/toy.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/state-stress/state-stress.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/phase5-a/game.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/phase5-b/game.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/independent-game-v2/game.bin)
  set_tests_properties(state_replay_equivalence PROPERTIES TIMEOUT 120 LABELS triage-contract)
  # Cross-process state replay (PROOF-02): the helper has no test hooks and writes
  # only to a caller-supplied temporary path, so it registers unconditionally and
  # the two-process driver runs in the hooks-off production lane too.
  add_executable(state_replay_process tests/api/state_replay_process.c)
  target_link_libraries(state_replay_process PRIVATE Genewhip::core)
  set_target_properties(state_replay_process PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME state_replay_process_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_replay_process_contract.py
    --helper $<TARGET_FILE:state_replay_process>
    --fixture ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/raster-toy/toy.bin)
  set_tests_properties(state_replay_process_contract PROPERTIES TIMEOUT 120
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract
    SKIP_RETURN_CODE 77)
  # PROOF-05 golden state pin: the helper is hooks-free, so the hashing contract
  # registers unconditionally and runs in the hooks-off production lane too. It
  # hashes the emitted state bytes and the continued trajectory against a
  # committed digest pin and proves the pin fails for the right reason.
  add_test(NAME state_golden_contract COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_golden_contract.py
    --helper $<TARGET_FILE:state_replay_process>
    --fixture ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/raster-toy/toy.bin
    --pin ${CMAKE_CURRENT_SOURCE_DIR}/tests/evidence/state_golden.txt --check)
  set_tests_properties(state_golden_contract PROPERTIES TIMEOUT 60
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} LABELS triage-contract)
  # Public-API-only bus-window contract: the authored serial/Z80 fixtures need no
  # test hooks, so it registers unconditionally.
  add_executable(bus_window_contract tests/api/bus_window_contract.c)
  target_link_libraries(bus_window_contract PRIVATE Genewhip::core)
  set_target_properties(bus_window_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  add_test(NAME bus_window_contract COMMAND bus_window_contract
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/io_window.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/z80_ram_word.bin
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/devices/roms/init_combined.bin)
  set_tests_properties(bus_window_contract PROPERTIES TIMEOUT 60 LABELS triage-contract)
  set_tests_properties(movem_contract PROPERTIES TIMEOUT 30)
  set_tests_properties(cpu_timing_scaffold_contract cpu_helpers_contract PROPERTIES TIMEOUT 30)
  set_tests_properties(cpu_register_families_contract PROPERTIES TIMEOUT 60)
  set_tests_properties(cpu_exception_path_contract PROPERTIES TIMEOUT 60)
  if(GENEWHIP_TEST_HOOKS)
    target_compile_definitions(movem_contract PRIVATE GW_TEST_HOOKS)
    target_compile_definitions(phase6_repairs_contract PRIVATE GW_TEST_HOOKS)
    target_compile_definitions(phase6_safety PRIVATE GW_TEST_HOOKS)
  endif()
  if(GENEWHIP_TEST_HOOKS)
    target_include_directories(save_contract PRIVATE src)
    target_compile_definitions(save_contract PRIVATE GW_TEST_HOOKS)
  endif()
  if(GENEWHIP_TEST_HOOKS)
    target_include_directories(mapper_contract PRIVATE src)
    target_compile_definitions(mapper_contract PRIVATE GW_TEST_HOOKS)
  endif()
  if(GENEWHIP_TEST_HOOKS)
    target_include_directories(load_contract PRIVATE src)
    target_compile_definitions(load_contract PRIVATE GW_TEST_HOOKS)
  endif()
  target_compile_definitions(load_contract PRIVATE GW_FIXTURE_TANK=\"${CMAKE_CURRENT_SOURCE_DIR}/fixtures/phase5-a/game.bin\")
  set_tests_properties(load_result_contract PROPERTIES LABELS triage-contract)
  set_tests_properties(region_notice_contract PROPERTIES LABELS triage-contract)
  if(GENEWHIP_TEST_HOOKS)
    target_include_directories(load_result_contract PRIVATE src)
    target_compile_definitions(load_result_contract PRIVATE GW_TEST_HOOKS)
  endif()
  set_tests_properties(image_contract PROPERTIES TIMEOUT 60 LABELS triage-contract)
  if(GENEWHIP_TEST_HOOKS)
    target_include_directories(image_contract PRIVATE src)
    target_compile_definitions(image_contract PRIVATE GW_TEST_HOOKS)
  endif()
  # The SMD contract reads the internal gw_image_smd_* primitives and the
  # gw_test_* counters, so it only has a meaningful hooks build. The
  # public-API-only image coverage stays in the unconditional image_contract.
  if(GENEWHIP_TEST_HOOKS)
    add_executable(image_smd_contract tests/api/image_smd_contract.c)
    target_link_libraries(image_smd_contract PRIVATE Genewhip::core)
    set_target_properties(image_smd_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(image_smd_contract PRIVATE src)
    target_compile_definitions(image_smd_contract PRIVATE GW_TEST_HOOKS)
    add_test(NAME image_smd_contract COMMAND image_smd_contract)
    set_tests_properties(image_smd_contract PROPERTIES TIMEOUT 60 LABELS triage-contract)
  endif()
  # The MDX contract reads the internal gw_image_mdx_* primitives and the
  # gw_test_* counters, so it only has a meaningful hooks build.
  if(GENEWHIP_TEST_HOOKS)
    add_executable(image_mdx_contract tests/api/image_mdx_contract.c)
    target_link_libraries(image_mdx_contract PRIVATE Genewhip::core)
    set_target_properties(image_mdx_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(image_mdx_contract PRIVATE src)
    target_compile_definitions(image_mdx_contract PRIVATE GW_TEST_HOOKS)
    add_test(NAME image_mdx_contract COMMAND image_mdx_contract)
    set_tests_properties(image_mdx_contract PROPERTIES TIMEOUT 60 LABELS triage-contract)
  endif()
  # The observation contract programs private VDP registers directly and then
  # asserts the display it enabled, so it only has a meaningful hooks build.
  # Registering it unconditionally made the hooks-off production lane compile the
  # fallback path, which loads a zeroed-register ROM and fails at
  # "display enabled reported".
  if(GENEWHIP_TEST_HOOKS)
    add_executable(observation_contract tests/api/observation_contract.c)
    target_link_libraries(observation_contract PRIVATE Genewhip::core)
    set_target_properties(observation_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(observation_contract PRIVATE src)
    target_compile_definitions(observation_contract PRIVATE GW_TEST_HOOKS)
    add_test(NAME observation_contract COMMAND observation_contract)
    set_tests_properties(observation_contract PROPERTIES TIMEOUT 15 LABELS triage-contract)
  endif()
  # The state-roster differential replay copies struct gw_machine and applies the
  # roster's load policy, so it reads hooks-only internals and only has a hooks
  # build. The three tracked corpus fixtures are passed as argv[1..3]; the bounded
  # first-90-field sampling window keeps the lane inside its timeout.
  if(GENEWHIP_TEST_HOOKS)
    add_executable(state_roster_replay tests/api/state_roster_replay.c)
    target_link_libraries(state_roster_replay PRIVATE Genewhip::core)
    set_target_properties(state_roster_replay PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(state_roster_replay PRIVATE src)
    target_compile_definitions(state_roster_replay PRIVATE GW_TEST_HOOKS)
    add_test(NAME state_roster_replay COMMAND state_roster_replay
      ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/phase5-a/game.bin
      ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/phase5-b/game.bin
      ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/independent-game-v2/game.bin)
    set_tests_properties(state_roster_replay PROPERTIES TIMEOUT 120 LABELS triage-contract)
    # Hooks companion to the serialized replay: restores the same bytes and names
    # the diverging roster row, with five delivered-dimension controls. It reads
    # struct gw_machine internals and the roster walker, so it is hooks-only.
    add_executable(state_replay_roster tests/api/state_replay_roster.c)
    target_link_libraries(state_replay_roster PRIVATE Genewhip::core)
    set_target_properties(state_replay_roster PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(state_replay_roster PRIVATE src)
    target_compile_definitions(state_replay_roster PRIVATE GW_TEST_HOOKS)
    add_test(NAME state_replay_roster COMMAND state_replay_roster
      ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/raster-toy/toy.bin)
    set_tests_properties(state_replay_roster PROPERTIES TIMEOUT 120 LABELS triage-contract)
    # PROOF-04 in-memory serialized-byte mutation gate: it reads struct
    # gw_machine internals and walks the roster to name the diverging row, so it
    # only has a hooks build. It mutates serialized bytes in memory and repairs
    # the CRC, so it runs under ASan/UBSan with no tree copy or rebuild.
    add_executable(state_mutation_gate tests/api/state_mutation_gate.c)
    target_link_libraries(state_mutation_gate PRIVATE Genewhip::core)
    set_target_properties(state_mutation_gate PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(state_mutation_gate PRIVATE src)
    target_compile_definitions(state_mutation_gate PRIVATE GW_TEST_HOOKS)
    add_test(NAME state_mutation_gate COMMAND state_mutation_gate
      ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/raster-toy/toy.bin)
    set_tests_properties(state_mutation_gate PROPERTIES TIMEOUT 60 LABELS triage-contract)
  endif()
  # The ordered access trace and its accessors are private test surface, so this
  # contract body reads the hooks-only struct and only has a hooks build.
  if(GENEWHIP_TEST_HOOKS)
    add_executable(cpu_rmw_order_contract tests/api/cpu_rmw_order_contract.c)
    target_link_libraries(cpu_rmw_order_contract PRIVATE Genewhip::core)
    set_target_properties(cpu_rmw_order_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(cpu_rmw_order_contract PRIVATE src)
    target_compile_definitions(cpu_rmw_order_contract PRIVATE GW_TEST_HOOKS)
    add_test(NAME cpu_rmw_order_contract COMMAND cpu_rmw_order_contract)
    set_tests_properties(cpu_rmw_order_contract PROPERTIES TIMEOUT 30)
  endif()
  # Phase 25's ordered read-modify-write contract reads the hooks-only trace and
  # the private machine struct, so it also only has a hooks build.
  if(GENEWHIP_TEST_HOOKS)
    add_executable(cpu_memory_rmw_contract tests/api/cpu_memory_rmw_contract.c)
    target_link_libraries(cpu_memory_rmw_contract PRIVATE Genewhip::core)
    set_target_properties(cpu_memory_rmw_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(cpu_memory_rmw_contract PRIVATE src)
    target_compile_definitions(cpu_memory_rmw_contract PRIVATE GW_TEST_HOOKS)
    add_test(NAME cpu_memory_rmw_contract COMMAND cpu_memory_rmw_contract)
    set_tests_properties(cpu_memory_rmw_contract PROPERTIES TIMEOUT 60)
  endif()
  # Phase 27's independent exact-total contract presets stacked and memory
  # operands through the hooks-only machine struct, so it only has a hooks build.
  if(GENEWHIP_TEST_HOOKS)
    add_executable(cpu_timing_contract tests/api/cpu_timing_contract.c)
    target_link_libraries(cpu_timing_contract PRIVATE Genewhip::core)
    set_target_properties(cpu_timing_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    target_include_directories(cpu_timing_contract PRIVATE src)
    target_compile_definitions(cpu_timing_contract PRIVATE GW_TEST_HOOKS)
    add_test(NAME cpu_timing_contract COMMAND cpu_timing_contract)
    set_tests_properties(cpu_timing_contract PROPERTIES TIMEOUT 60)
  endif()
  if(GENEWHIP_TEST_HOOKS)
    add_executable(memory_accounting tests/api/memory_accounting.c)
    target_link_libraries(memory_accounting PRIVATE Genewhip::core)
    target_include_directories(memory_accounting PRIVATE src)
    target_compile_definitions(memory_accounting PRIVATE GW_TEST_HOOKS)
    set_target_properties(memory_accounting PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    add_test(NAME memory_accounting COMMAND memory_accounting)
    set_tests_properties(memory_accounting PROPERTIES TIMEOUT 15)
  endif()
  if(GENEWHIP_TEST_HOOKS)
    target_compile_definitions(time_contract PRIVATE GW_TEST_HOOKS)
    target_compile_definitions(gw_bounded_fuzz PRIVATE GW_TEST_HOOKS)
  endif()
  add_test(NAME installed_consumer COMMAND ${CMAKE_COMMAND}
    -DGW_SOURCE=${CMAKE_CURRENT_SOURCE_DIR} -DGW_BUILD=${CMAKE_CURRENT_BINARY_DIR}
    -DGW_CONFIG=$<CONFIG> -DGW_HOOKS=${GENEWHIP_TEST_HOOKS}
    -DGW_PACKAGE_VERSION=${GENEWHIP_INSTALL_PACKAGE_VERSION}
    -DGW_C_COMPILER=${CMAKE_C_COMPILER} -DGW_C_FLAGS=${CMAKE_C_FLAGS}
    -DGW_LINK_FLAGS=${CMAKE_EXE_LINKER_FLAGS}
    -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer/install_smoke.cmake)
  set_tests_properties(installed_consumer PROPERTIES TIMEOUT 120
    RESOURCE_LOCK "gw-install-tree")
endif()
