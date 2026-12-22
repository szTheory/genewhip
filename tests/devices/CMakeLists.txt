# Device-level contracts and their original ROM sources (SPDX MIT, see root).
set(GW_BACKDROP_ROM ${CMAKE_CURRENT_BINARY_DIR}/backdrop.bin)
add_custom_command(OUTPUT ${GW_BACKDROP_ROM}
  COMMAND gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/backdrop.S ${GW_BACKDROP_ROM}
  DEPENDS gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/backdrop.S VERBATIM)
add_custom_target(gw_backdrop_rom ALL DEPENDS ${GW_BACKDROP_ROM})

set(GW_PSG_SWEEP_ROM ${CMAKE_CURRENT_BINARY_DIR}/psg_sweep.bin)
add_custom_command(OUTPUT ${GW_PSG_SWEEP_ROM}
  COMMAND gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/psg_sweep.S ${GW_PSG_SWEEP_ROM}
  DEPENDS gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/psg_sweep.S VERBATIM)
add_custom_target(gw_psg_sweep_rom ALL DEPENDS ${GW_PSG_SWEEP_ROM})

set(GW_Z80_ARB_TRACER_ROM ${CMAKE_CURRENT_BINARY_DIR}/z80_arb_tracer.bin)
add_custom_command(OUTPUT ${GW_Z80_ARB_TRACER_ROM}
  COMMAND gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/z80_arb_tracer.S ${GW_Z80_ARB_TRACER_ROM}
  DEPENDS gw_build_rom ${CMAKE_CURRENT_SOURCE_DIR}/z80_arb_tracer.S VERBATIM)
add_custom_target(gw_z80_arb_tracer_rom ALL DEPENDS ${GW_Z80_ARB_TRACER_ROM})

foreach(contract backdrop_field video_contract vdp_modes_contract pad_event_contract split_run_equivalence cram_expansion)
  add_executable(${contract} ${contract}.c)
  target_include_directories(${contract} PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(${contract} PRIVATE Genewhip::core)
  set_target_properties(${contract} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${contract} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
endforeach()
add_dependencies(backdrop_field gw_backdrop_rom)
add_test(NAME backdrop_field COMMAND backdrop_field ${GW_BACKDROP_ROM})
add_test(NAME video_contract COMMAND video_contract)
add_test(NAME cram_expansion COMMAND cram_expansion)
set_tests_properties(cram_expansion PROPERTIES TIMEOUT 15)
add_test(NAME vdp_modes_contract COMMAND vdp_modes_contract)
set_tests_properties(backdrop_field video_contract vdp_modes_contract PROPERTIES TIMEOUT 15)
add_test(NAME pad_event_contract COMMAND pad_event_contract ${CMAKE_CURRENT_SOURCE_DIR}/roms/pad_echo.bin)
set_tests_properties(pad_event_contract PROPERTIES TIMEOUT 15)
add_test(NAME split_run_equivalence COMMAND split_run_equivalence ${CMAKE_CURRENT_SOURCE_DIR}/roms/pad_echo.bin)
set_tests_properties(split_run_equivalence PROPERTIES TIMEOUT 60)

add_executable(audio_chunk_equivalence audio_chunk_equivalence.c)
target_include_directories(audio_chunk_equivalence PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(audio_chunk_equivalence PRIVATE Genewhip::core)
set_target_properties(audio_chunk_equivalence PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(audio_chunk_equivalence PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endif()
if(GENEWHIP_TEST_HOOKS)
  target_compile_definitions(split_run_equivalence PRIVATE GW_TEST_HOOKS)
  target_compile_definitions(audio_chunk_equivalence PRIVATE GW_TEST_HOOKS)
  add_test(NAME audio_chunk_equivalence COMMAND audio_chunk_equivalence chunk ${GW_PSG_SWEEP_ROM})
  add_test(NAME audio_disabled_equivalence COMMAND audio_chunk_equivalence disabled ${GW_PSG_SWEEP_ROM})
  add_test(NAME z80_bank_split_equivalence COMMAND audio_chunk_equivalence chunk ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_bank.bin)
  add_test(NAME bus_arb_midinstr_split_equivalence COMMAND audio_chunk_equivalence chunk ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb_midinstr.bin)
  set_tests_properties(audio_chunk_equivalence audio_disabled_equivalence PROPERTIES TIMEOUT 120)
  set_tests_properties(z80_bank_split_equivalence bus_arb_midinstr_split_equivalence PROPERTIES TIMEOUT 120)
else()
  add_test(NAME audio_chunk_equivalence COMMAND audio_chunk_equivalence chunk ${GW_PSG_SWEEP_ROM})
  add_test(NAME state_digest_symbols_absent COMMAND ${Python3_EXECUTABLE} -c
    "import sys; data = open(sys.argv[1], 'rb').read(); names = (b'gw_test_state_digest', b'gw_test_audio_frames_at'); found = [n.decode() for n in names if n in data]; sys.exit('test-only symbols present: ' + ', '.join(found) if found else 0)"
    $<TARGET_FILE:genewhip_core>)
  set_tests_properties(state_digest_symbols_absent PROPERTIES TIMEOUT 15)
  set_tests_properties(audio_chunk_equivalence PROPERTIES TIMEOUT 120)
endif()
add_dependencies(audio_chunk_equivalence gw_psg_sweep_rom)

# Required public gameplay roster and call-chunking equivalence (GW-04-05).
add_executable(game_chunking ${PROJECT_SOURCE_DIR}/tests/fixtures/game_chunking.c)
target_include_directories(game_chunking PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/include)
target_link_libraries(game_chunking PRIVATE Genewhip::core)
set_target_properties(game_chunking PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(game_chunking PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endif()
add_test(NAME phase4_game_chunking COMMAND game_chunking
  ${PROJECT_SOURCE_DIR}/fixtures/independent-game-v2/game.bin)
set_tests_properties(phase4_game_chunking PROPERTIES TIMEOUT 600)

add_test(NAME phase4_game COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/tests/fixtures/phase4_game.py $<TARGET_FILE:gw_headless>)
add_test(NAME phase4_game_negative_control COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/tests/fixtures/phase4_game.py $<TARGET_FILE:gw_headless> --negative-control)
set_tests_properties(phase4_game phase4_game_negative_control PROPERTIES TIMEOUT 900)

add_executable(z80_arbitration_contract z80_arbitration_contract.c)
target_include_directories(z80_arbitration_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(z80_arbitration_contract PRIVATE Genewhip::core)
set_target_properties(z80_arbitration_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(z80_arbitration_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endif()
add_dependencies(z80_arbitration_contract gw_z80_arb_tracer_rom)
add_test(NAME z80_arb_tracer COMMAND z80_arbitration_contract tracer ${GW_Z80_ARB_TRACER_ROM})
add_test(NAME z80_poll_order_negative COMMAND z80_arbitration_contract poll-order-negative)
set_tests_properties(z80_arb_tracer z80_poll_order_negative PROPERTIES TIMEOUT 60)
if(GENEWHIP_TEST_HOOKS)
  target_compile_definitions(z80_arbitration_contract PRIVATE GW_TEST_HOOKS)
  add_test(NAME z80_arbitration_contract COMMAND z80_arbitration_contract grant)
  add_test(NAME z80_midinstr_contract COMMAND z80_arbitration_contract midinstr)
  add_test(NAME z80_map_contract COMMAND z80_arbitration_contract map)
  add_test(NAME z80_sync_limit COMMAND z80_arbitration_contract sync-limit)
  add_test(NAME z80_sync_idempotence COMMAND z80_arbitration_contract idempotence ${GW_Z80_ARB_TRACER_ROM})
  add_test(NAME z80_sync_idempotence_bus_arb COMMAND z80_arbitration_contract idempotence
    ${PROJECT_SOURCE_DIR}/tests/devices/roms/bus_arb.bin)
  add_test(NAME z80_arbitration_order_negative COMMAND z80_arbitration_contract arbitration-order-negative)
  set_tests_properties(z80_arbitration_contract z80_midinstr_contract z80_map_contract z80_sync_limit z80_sync_idempotence
    z80_sync_idempotence_bus_arb z80_arbitration_order_negative
    PROPERTIES TIMEOUT 60)
endif()

# VDP FIFO/DMA scheduling model conformance (plan GW-02-08): hooks-gated, observes work-RAM
# store ticks through the private gw_test_bus_write hook; not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(vdp_timing_contract vdp_timing_contract.c)
  target_include_directories(vdp_timing_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(vdp_timing_contract PRIVATE Genewhip::core)
  target_compile_definitions(vdp_timing_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(vdp_timing_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(vdp_timing_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME vdp_timing_contract COMMAND vdp_timing_contract)
  set_tests_properties(vdp_timing_contract PROPERTIES TIMEOUT 30)
endif()

# VDP DMA Transfer Capacity and slot-table model conformance (plan GW-34-01): hooks-gated;
# pins the p.45 manual table, the 16/166/18/204 slot table and the declared two-cell
# reconciliation. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(vdp_dma_timing_contract vdp_dma_timing_contract.c)
  target_include_directories(vdp_dma_timing_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(vdp_dma_timing_contract PRIVATE Genewhip::core)
  target_compile_definitions(vdp_dma_timing_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(vdp_dma_timing_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(vdp_dma_timing_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME vdp_dma_timing_contract COMMAND vdp_dma_timing_contract)
  set_tests_properties(vdp_dma_timing_contract PROPERTIES TIMEOUT 30)
endif()

# VDP timing-spine model conformance (plan GW-31-01): hooks-gated; pins the scheduled
# VINT due tick and the live countdown. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(vdp_timing_spine_contract vdp_timing_spine_contract.c)
  target_include_directories(vdp_timing_spine_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(vdp_timing_spine_contract PRIVATE Genewhip::core)
  target_compile_definitions(vdp_timing_spine_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(vdp_timing_spine_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(vdp_timing_spine_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME vdp_timing_spine_contract COMMAND vdp_timing_spine_contract)
  set_tests_properties(vdp_timing_spine_contract PROPERTIES TIMEOUT 30)
endif()

# VDP HV counter anchor model conformance (plan GW-31-03): hooks-gated; pins the
# measured-secondary H anchors and jump points for H32/H40, the V anchors and the
# interlace field bit. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(vdp_hv_anchor_contract vdp_hv_anchor_contract.c)
  target_include_directories(vdp_hv_anchor_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(vdp_hv_anchor_contract PRIVATE Genewhip::core)
  target_compile_definitions(vdp_hv_anchor_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(vdp_hv_anchor_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(vdp_hv_anchor_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME vdp_hv_anchor_contract COMMAND vdp_hv_anchor_contract)
  set_tests_properties(vdp_hv_anchor_contract PROPERTIES TIMEOUT 30)

  # CD5 command with register 1 M1 clear (alisia-vdp-control-latch): the command/address
  # registers update and no DMA starts; M1-set validation stays fail-closed.
  add_executable(vdp_dma_m1_contract vdp_dma_m1_contract.c)
  target_include_directories(vdp_dma_m1_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(vdp_dma_m1_contract PRIVATE Genewhip::core)
  target_compile_definitions(vdp_dma_m1_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(vdp_dma_m1_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(vdp_dma_m1_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
  endif()
  add_test(NAME vdp_dma_m1_contract COMMAND vdp_dma_m1_contract)
  set_tests_properties(vdp_dma_m1_contract PROPERTIES TIMEOUT 30)
endif()

# Left-column blanking model conformance (plan GW-32-01): hooks-gated; proves the
# output-only mask at x=0..7 leaves every counter, sprite flag and status bit unchanged.
if(GENEWHIP_TEST_HOOKS)
  add_executable(display_contract display_contract.c)
  target_include_directories(display_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(display_contract PRIVATE Genewhip::core)
  target_compile_definitions(display_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(display_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(display_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME display_contract COMMAND display_contract)
  set_tests_properties(display_contract PROPERTIES TIMEOUT 30)
endif()

# Display-edge region model conformance (plan GW-32-02): hooks-gated; pins the four
# inclusive region spans and the 223/224/225 and even/odd field boundaries.
if(GENEWHIP_TEST_HOOKS)
  add_executable(display_region_contract display_region_contract.c)
  target_include_directories(display_region_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(display_region_contract PRIVATE Genewhip::core)
  target_compile_definitions(display_region_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(display_region_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(display_region_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME display_region_contract COMMAND display_region_contract)
  set_tests_properties(display_region_contract PROPERTIES TIMEOUT 30)
endif()

# Inert-register model conformance (plan GW-32-03): hooks-gated; proves registers 6, 8,
# 9 and 14 change no pixel, counter, sprite flag, status or HV word, that the raw digest
# still hashes them, and that a register-7 control is observable.
if(GENEWHIP_TEST_HOOKS)
  add_executable(inert_registers_contract inert_registers_contract.c)
  target_include_directories(inert_registers_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(inert_registers_contract PRIVATE Genewhip::core)
  target_compile_definitions(inert_registers_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(inert_registers_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(inert_registers_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME inert_registers_contract COMMAND inert_registers_contract)
  set_tests_properties(inert_registers_contract PROPERTIES TIMEOUT 30)
endif()

# Window edge matrix model conformance (plan GW-32-04): hooks-gated; proves the
# left/right and top/bottom window regions, both WVP=0/DOWN pairs, the union rule,
# absolute-column indexing and the H40 base bit-1 mask, each with a negative control.
if(GENEWHIP_TEST_HOOKS)
  add_executable(window_matrix_contract window_matrix_contract.c)
  target_include_directories(window_matrix_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(window_matrix_contract PRIVATE Genewhip::core)
  target_compile_definitions(window_matrix_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(window_matrix_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(window_matrix_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME window_matrix_contract COMMAND window_matrix_contract)
  set_tests_properties(window_matrix_contract PROPERTIES TIMEOUT 30)
endif()

# Interlace mode 2 geometry model conformance (plan GW-32-06): hooks-gated; proves
# the 448 source lines across two 224-line fields, the two-cell-tall sprite source
# row and whole-sprite flip, sprite Y bits 9-1, VSRAM bit 0 ignored, the two-field
# hscroll pair and the ODD status bit. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(interlace_mode2_contract interlace_mode2_contract.c)
  target_include_directories(interlace_mode2_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(interlace_mode2_contract PRIVATE Genewhip::core)
  target_compile_definitions(interlace_mode2_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(interlace_mode2_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(interlace_mode2_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME interlace_mode2_contract COMMAND interlace_mode2_contract)
  set_tests_properties(interlace_mode2_contract PROPERTIES TIMEOUT 30)
endif()

# Unified VRAM write path and attribute cache conformance (plan GW-33-01, SPR-01):
# hooks-gated; proves FIFO/68k-DMA/fill update the cache, a copy does not, and a
# register-5 change does not reload it. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(vdp_vram_write_path_contract vdp_vram_write_path_contract.c)
  target_include_directories(vdp_vram_write_path_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(vdp_vram_write_path_contract PRIVATE Genewhip::core)
  target_compile_definitions(vdp_vram_write_path_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(vdp_vram_write_path_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(vdp_vram_write_path_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME vdp_vram_write_path_contract COMMAND vdp_vram_write_path_contract)
  set_tests_properties(vdp_vram_write_path_contract PROPERTIES TIMEOUT 30)
endif()

# Sprite attribute cache behaviour conformance (plan GW-33-01, SPR-02): hooks-gated;
# proves digest sensitivity and observation exclusion, the current-window bounds
# including the uint16 wrap, traversal bounds and cyclic termination, base-change
# no-reload and rebuild coherence. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(sprite_cache_contract sprite_cache_contract.c)
  target_include_directories(sprite_cache_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sprite_cache_contract PRIVATE Genewhip::core)
  target_compile_definitions(sprite_cache_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(sprite_cache_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(sprite_cache_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME sprite_cache_contract COMMAND sprite_cache_contract)
  set_tests_properties(sprite_cache_contract PROPERTIES TIMEOUT 30)
endif()

# Two-tap sprite evaluation order conformance (plan GW-33-02, SPR-04): hooks-gated;
# proves the three FIFO commit-tick buckets around a line, the eval buffer's digest
# sensitivity, and that console reset clears a pre-reset selection.
if(GENEWHIP_TEST_HOOKS)
  add_executable(sprite_evaluation_order_contract sprite_evaluation_order_contract.c)
  target_include_directories(sprite_evaluation_order_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sprite_evaluation_order_contract PRIVATE Genewhip::core)
  target_compile_definitions(sprite_evaluation_order_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(sprite_evaluation_order_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(sprite_evaluation_order_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME sprite_evaluation_order_contract COMMAND sprite_evaluation_order_contract)
  set_tests_properties(sprite_evaluation_order_contract PROPERTIES TIMEOUT 30)
endif()

# Sprite limit rules conformance (plan GW-33-04, SPR-05): hooks-gated; proves SOVR
# is count-only, SCOL is opaque-overlap only, the X=0 masking matrix, the pixel
# budget convention and the select-owned between-taps X decision. Not hardware
# evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(sprite_limits_contract sprite_limits_contract.c)
  target_include_directories(sprite_limits_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sprite_limits_contract PRIVATE Genewhip::core)
  target_compile_definitions(sprite_limits_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(sprite_limits_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(sprite_limits_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME sprite_limits_contract COMMAND sprite_limits_contract)
  set_tests_properties(sprite_limits_contract PROPERTIES TIMEOUT 30)
endif()

# Console-reset clearing of the sprite attribute cache and the evaluation buffer
# (plans GW-33-01/GW-33-02, SPR-02/SPR-04): hooks-gated; proves a pre-reset entry
# and selection cannot survive the reset. Not hardware evidence.
if(GENEWHIP_TEST_HOOKS)
  add_executable(sprite_reset_contract sprite_reset_contract.c)
  target_include_directories(sprite_reset_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sprite_reset_contract PRIVATE Genewhip::core)
  target_compile_definitions(sprite_reset_contract PRIVATE GW_TEST_HOOKS)
  set_target_properties(sprite_reset_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(sprite_reset_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME sprite_reset_contract COMMAND sprite_reset_contract)
  set_tests_properties(sprite_reset_contract PROPERTIES TIMEOUT 30)
endif()

# Seam diagnostics (D-30): a generic public-API runner plus per-seam authored expectations.
add_test(NAME original_rom_bytes COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/original_rom_bytes.py ${PROJECT_SOURCE_DIR})
set_tests_properties(original_rom_bytes PROPERTIES TIMEOUT 15)
add_test(NAME original_rom_extract COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/original_rom_extract.py ${PROJECT_SOURCE_DIR})
set_tests_properties(original_rom_extract PROPERTIES TIMEOUT 15)
if(GENEWHIP_BUILD_TOOLS)
  add_executable(gw_seam_runner seam_runner.c)
  target_link_libraries(gw_seam_runner PRIVATE Genewhip::core)
  add_dependencies(gw_seam_runner gw_evidence_identity)
  target_include_directories(gw_seam_runner PRIVATE ${PROJECT_BINARY_DIR}/evidence-$<CONFIG>)
  set_target_properties(gw_seam_runner PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(gw_seam_runner PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
  endif()
  add_test(NAME vdp_ports_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/ports.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/ports.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/ports-seam.json)
  add_test(NAME vdp_ports_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/ports.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/ports.expect.json --negative-control)
  set_tests_properties(vdp_ports_seam vdp_ports_seam_negative_control PROPERTIES TIMEOUT 30)
  add_test(NAME pad_th_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/th.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/th.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/th-seam.json)
  add_test(NAME pad_th_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/th.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/th.expect.json --negative-control)
  add_test(NAME seam_events_reject COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/events_reject.py $<TARGET_FILE:gw_seam_runner>
    ${CMAKE_CURRENT_SOURCE_DIR}/roms/th.bin)
  set_tests_properties(pad_th_seam pad_th_seam_negative_control seam_events_reject PROPERTIES TIMEOUT 30)
  add_test(NAME vdp_dma_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/dma.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/dma.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/dma-seam.json)
  add_test(NAME vdp_dma_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/dma.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/dma.expect.json --negative-control)
  set_tests_properties(vdp_dma_seam vdp_dma_seam_negative_control PROPERTIES TIMEOUT 60)
  add_test(NAME vdp_fifo_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/fifo.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/fifo.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/fifo-seam.json)
  add_test(NAME vdp_fifo_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/fifo.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/fifo.expect.json --negative-control)
  set_tests_properties(vdp_fifo_seam vdp_fifo_seam_negative_control PROPERTIES TIMEOUT 60)
  add_test(NAME vdp_irq_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/irq.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/irq.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/irq-seam.json)
  add_test(NAME vdp_irq_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/irq.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/irq.expect.json --negative-control)
  set_tests_properties(vdp_irq_seam vdp_irq_seam_negative_control PROPERTIES TIMEOUT 60)
  add_test(NAME psg_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/psg-seam.json)
  add_test(NAME psg_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py --runner $<TARGET_FILE:gw_seam_runner>
    --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.bin --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.expect.json
    --negative-control)
  set_tests_properties(psg_seam psg_seam_negative_control PROPERTIES TIMEOUT 60)
  add_test(NAME psg_seam_repeat COMMAND ${Python3_EXECUTABLE} -I -c
    "import pathlib,subprocess,sys,tempfile; checker,runner,rom,expect=sys.argv[1:]; t=tempfile.TemporaryDirectory(); a=pathlib.Path(t.name)/'a.json'; b=pathlib.Path(t.name)/'b.json'; base=[sys.executable,'-I',checker,'--runner',runner,'--rom',rom,'--expect',expect]; subprocess.run(base+['--report',str(a)],check=True); subprocess.run(base+['--report',str(b)],check=True); subprocess.run([sys.executable,'-I',checker,'--compare',str(a),str(b)],check=True)"
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py $<TARGET_FILE:gw_seam_runner>
    ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.bin ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.expect.json)
  set_tests_properties(psg_seam_repeat PROPERTIES TIMEOUT 120)

  if(GENEWHIP_TEST_HOOKS)
    add_executable(psg_contract psg_contract.c)
    target_include_directories(psg_contract PRIVATE ${PROJECT_SOURCE_DIR}/tests/api ${PROJECT_SOURCE_DIR}/src)
    target_link_libraries(psg_contract PRIVATE Genewhip::core)
    target_compile_definitions(psg_contract PRIVATE GW_TEST_HOOKS)
    set_target_properties(psg_contract PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
      target_compile_options(psg_contract PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
    endif()
    add_test(NAME psg_contract_protocol COMMAND psg_contract protocol)
    add_test(NAME psg_contract_lfsr COMMAND psg_contract lfsr)
    add_test(NAME psg_chunk_equivalence COMMAND audio_chunk_equivalence chunk ${CMAKE_CURRENT_SOURCE_DIR}/roms/psg.bin)
    set_tests_properties(psg_contract_protocol psg_contract_lfsr psg_chunk_equivalence PROPERTIES TIMEOUT 120)
  endif()
  add_test(NAME vdp_sprites_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/sprites.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/sprites.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/sprites-seam.json)
  add_test(NAME vdp_sprites_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/sprites.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/sprites.expect.json --negative-control)
  set_tests_properties(vdp_sprites_seam vdp_sprites_seam_negative_control PROPERTIES TIMEOUT 60)

  add_test(NAME bus_arb_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb.expect.json
    --report ${CMAKE_CURRENT_BINARY_DIR}/bus-arb-seam.json)
  add_test(NAME bus_arb_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb.expect.json --negative-control)
  set_tests_properties(bus_arb_seam bus_arb_seam_negative_control PROPERTIES TIMEOUT 60)

  add_test(NAME z80_bank_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_bank.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_bank.expect.json)
  add_test(NAME z80_bank_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_bank.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_bank.expect.json --negative-control)
  add_test(NAME z80_guest_checks COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_guest.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_guest.expect.json)
  add_test(NAME z80_guest_checks_negative_control COMMAND ${Python3_EXECUTABLE} -I
    ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_guest.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/z80_guest.expect.json --negative-control)
  add_test(NAME bus_arb_midinstr_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb_midinstr.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb_midinstr.expect.json)
  add_test(NAME bus_arb_midinstr_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb_midinstr.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/bus_arb_midinstr.expect.json --negative-control)
  add_test(NAME fm_script_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/fm_script.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/fm_script.expect.json
    --trace-output ${CMAKE_CURRENT_BINARY_DIR}/fm_script.trace.jsonl
    --report ${CMAKE_CURRENT_BINARY_DIR}/fm_script-seam.json)
  add_test(NAME fm_script_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/fm_script.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/fm_script.expect.json --negative-control)
  add_test(NAME dac_seam COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/dac.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/dac.expect.json
    --trace-output ${CMAKE_CURRENT_BINARY_DIR}/dac.trace.jsonl
    --report ${CMAKE_CURRENT_BINARY_DIR}/dac-seam.json)
  add_test(NAME dac_seam_negative_control COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_CURRENT_SOURCE_DIR}/seam_check.py
    --runner $<TARGET_FILE:gw_seam_runner> --rom ${CMAKE_CURRENT_SOURCE_DIR}/roms/dac.bin
    --expect ${CMAKE_CURRENT_SOURCE_DIR}/roms/dac.expect.json --negative-control)
  set_tests_properties(fm_script_seam fm_script_seam_negative_control PROPERTIES TIMEOUT 120)
  set_tests_properties(dac_seam dac_seam_negative_control PROPERTIES TIMEOUT 60)
  if(GENEWHIP_TEST_HOOKS)
    add_test(NAME fm_script_split_equivalence COMMAND audio_chunk_equivalence chunk
      ${CMAKE_CURRENT_SOURCE_DIR}/roms/fm_script.bin 64 62)
    add_test(NAME dac_split_equivalence COMMAND audio_chunk_equivalence chunk
      ${CMAKE_CURRENT_SOURCE_DIR}/roms/dac.bin 4 257)
    set_tests_properties(fm_script_split_equivalence dac_split_equivalence PROPERTIES TIMEOUT 180)
  endif()
  set_tests_properties(z80_bank_seam z80_bank_seam_negative_control z80_guest_checks
    z80_guest_checks_negative_control bus_arb_midinstr_seam
    bus_arb_midinstr_seam_negative_control PROPERTIES TIMEOUT 60)
endif()

# Raster toy (plan GW-02-11): independent pixel oracle driven through gw_headless --dump-fields.
add_test(NAME raster_toy_planes COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless>)
add_test(NAME raster_toy_negative_control COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless> --negative-control)
set_tests_properties(raster_toy_planes raster_toy_negative_control PROPERTIES TIMEOUT 60)
add_test(NAME raster_toy_scroll COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless> --test scroll)
set_tests_properties(raster_toy_scroll PROPERTIES TIMEOUT 60)
add_test(NAME raster_toy_sprites COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless> --test sprites)
add_test(NAME raster_toy_sprites_negative_control COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless> --test sprites --negative-control)
set_tests_properties(raster_toy_sprites raster_toy_sprites_negative_control PROPERTIES TIMEOUT 60)
add_test(NAME raster_toy_sound COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy_sound.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless>)
add_test(NAME raster_toy_sound_negative_control COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/raster_toy_sound.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless> --negative-control)
set_tests_properties(raster_toy_sound raster_toy_sound_negative_control PROPERTIES TIMEOUT 120)

# Independent game through the core (plan GW-02-13, D-31): non-gating smoke. The outcome is
# printed and recorded; the test fails only on infrastructure errors. Not a compatibility claim.
add_test(NAME independent_game_core_smoke COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/tests/fixtures/independent_game_core_smoke.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless>)
add_test(NAME independent_game_core_smoke_digest COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/tests/fixtures/independent_game_core_smoke.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless>
  --check-digest-rejection)
set_tests_properties(independent_game_core_smoke independent_game_core_smoke_digest PROPERTIES TIMEOUT 120 LABELS non-gating)

# Phase 2 evidence report contract (plan GW-02-13): builds the versioned report from this build
# directory and requires each named-reason negative control to be rejected for its own reason.
if(GENEWHIP_BUILD_TOOLS AND GENEWHIP_TEST_HOOKS)
  add_test(NAME phase2_report_contract COMMAND ${Python3_EXECUTABLE} -I
    ${PROJECT_SOURCE_DIR}/tests/evidence/phase2_report_contract.py ${PROJECT_SOURCE_DIR} ${PROJECT_BINARY_DIR})
  set_tests_properties(phase2_report_contract PROPERTIES TIMEOUT 300)
  add_test(NAME phase3_report_contract COMMAND ${Python3_EXECUTABLE} -I
    ${PROJECT_SOURCE_DIR}/tests/evidence/phase3_report_contract.py ${PROJECT_SOURCE_DIR} ${PROJECT_BINARY_DIR})
  set_tests_properties(phase3_report_contract PROPERTIES TIMEOUT 600
    RESOURCE_LOCK "gw-fm-ledger")
add_test(NAME phase4_report_contract COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/scripts/ci/run_test_module.py
  ${PROJECT_SOURCE_DIR}/tests/evidence/phase4_report_contract.py)
set_tests_properties(phase4_report_contract PROPERTIES TIMEOUT 30)
endif()

add_test(NAME independent_game_audio_smoke COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/tests/fixtures/independent_game_audio_smoke.py ${PROJECT_SOURCE_DIR} $<TARGET_FILE:gw_headless>)
set_tests_properties(independent_game_audio_smoke PROPERTIES TIMEOUT 120 LABELS non-gating)

# Signed, digest-pinned Z80 assembler; unavailable hosts skip visibly (D-63).
add_test(NAME z80_toolchain COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/z80_toolchain.py)
add_test(NAME z80_toolchain_negative_control COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/z80_toolchain.py --negative-control)
set_tests_properties(z80_toolchain z80_toolchain_negative_control
  PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77)
# Both assembler builds share the cold build/tool-cache; serialise them so a
# parallel CTest worker cannot race the assembler download/build.
set_tests_properties(z80_toolchain z80_toolchain_negative_control
  PROPERTIES RESOURCE_LOCK "gw-binutils-cache")

add_test(NAME independent_game_toolchain COMMAND ${Python3_EXECUTABLE} -I
  ${PROJECT_SOURCE_DIR}/tests/evidence/independent_game_toolchain.py --self-test-lock)
set_tests_properties(independent_game_toolchain PROPERTIES TIMEOUT 30)
add_test(NAME z80_original_rom_pipeline COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/z80_pipeline.py)
set_tests_properties(z80_original_rom_pipeline PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77
  RESOURCE_LOCK "gw-binutils-cache")
# The three Phase 41 authored fixtures have no manifest row, so the default
# reproduction pass never reaches them. Rebuild each cited `.s` twice with the
# pinned assembler and require the committed `.bin` to match, so a digest-bound
# but unrelated binary cannot satisfy the ledger.
add_test(NAME bus_window_reproduction COMMAND ${Python3_EXECUTABLE} -I
  ${CMAKE_CURRENT_SOURCE_DIR}/bus_window_reproduction.py)
set_tests_properties(bus_window_reproduction PROPERTIES TIMEOUT 120 SKIP_RETURN_CODE 77
  RESOURCE_LOCK "gw-binutils-cache")
