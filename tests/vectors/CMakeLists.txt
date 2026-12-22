# Manifest hashes/denominators are checked at test execution, not just configure.
# The vector adapter needs the private sparse-memory overlay, which exists only in
# hooks builds. Hooks-off builds register no vector test and instead prove that the
# library carries no overlay symbol.
find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
# Generated README tables are checked against the committed baseline in every build.
add_test(NAME vector_readme COMMAND ${Python3_EXECUTABLE}
  ${CMAKE_CURRENT_SOURCE_DIR}/generate_readme.py --check
  --baseline ${CMAKE_CURRENT_SOURCE_DIR}/vector_pass_baseline.json)
set_tests_properties(vector_readme PROPERTIES TIMEOUT 60)
# The timing classification is manifest data; this needs neither the runner nor the overlay.
add_test(NAME vector_timing_manifest COMMAND ${Python3_EXECUTABLE}
  ${CMAKE_CURRENT_SOURCE_DIR}/timing_manifest_contract.py)
set_tests_properties(vector_timing_manifest PROPERTIES TIMEOUT 60)
# The calibration record is committed evidence; this needs neither the runner nor
# the corpus.
add_test(NAME vector_timing_calibration COMMAND ${Python3_EXECUTABLE}
  ${CMAKE_CURRENT_SOURCE_DIR}/calibration_contract.py --check)
set_tests_properties(vector_timing_calibration PROPERTIES TIMEOUT 15)
# The published timing boundary is docs and metadata; this needs neither the
# runner nor the overlay.
add_test(NAME vector_timing_docs COMMAND ${Python3_EXECUTABLE}
  ${CMAKE_CURRENT_SOURCE_DIR}/timing_docs_contract.py)
set_tests_properties(vector_timing_docs PROPERTIES TIMEOUT 15)
if(GENEWHIP_TEST_HOOKS)
  add_executable(cpu_vector_runner cpu_vectors.c)
  target_link_libraries(cpu_vector_runner PRIVATE Genewhip::core)
  set_target_properties(cpu_vector_runner PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  target_compile_definitions(cpu_vector_runner PRIVATE GW_TEST_HOOKS)
  add_test(NAME cpu_vectors COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/run_vectors.py --runner $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME cpu_vectors_negative_control COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/run_vectors.py --runner $<TARGET_FILE:cpu_vector_runner> --negative-control)
  add_test(NAME cpu_vectors_integrity COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/integrity_contract.py $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME vector_manifest COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/manifest_contract.py $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME vector_denominator COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/denominator_contract.py $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME vector_protocol COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/protocol_contract.py $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME vector_undefined_ccr COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/undefined_ccr_contract.py $<TARGET_FILE:cpu_vector_runner>)
  set_tests_properties(vector_undefined_ccr PROPERTIES TIMEOUT 60)
  add_test(NAME vector_transactions COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/transaction_contract.py $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME vector_taxonomy COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/exclusion_contract.py $<TARGET_FILE:cpu_vector_runner>)
  add_test(NAME vector_selection COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/selection_contract.py)
  add_test(NAME vector_baseline_selected COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/baseline_contract.py --lane selected
    --runner $<TARGET_FILE:cpu_vector_runner>
    --baseline ${CMAKE_CURRENT_SOURCE_DIR}/vector_pass_baseline.json)
  add_test(NAME vector_timing COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/timing_contract.py
    --runner $<TARGET_FILE:cpu_vector_runner>)
  set_tests_properties(vector_timing PROPERTIES TIMEOUT 60)
  add_test(NAME vector_timing_probe COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/timing_probe_contract.py
    --runner $<TARGET_FILE:cpu_vector_runner>)
  set_tests_properties(vector_timing_probe PROPERTIES TIMEOUT 60)
  add_test(NAME vector_baseline_mutation COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/baseline_mutation_contract.py)
  # A full configure plus nine clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME cpu_family_mutation COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/cpu_family_mutation_gate.py)
  # A full configure plus three clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME cpu_exception_mutation COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/cpu_exception_mutation_gate.py)
  # A full configure plus ten clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1800 s so a loaded runner does not report infrastructure.
  add_test(NAME cpu_memory_rmw_mutation COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/cpu_memory_rmw_mutation_gate.py)
  # A full configure plus two clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME cpu_timing_mutation COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/cpu_timing_mutation_gate.py)
  # A full configure plus three clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner is not reported as infrastructure.
  add_test(NAME helper_mutation_gate COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/helper_mutation_gate.py)
  # A full configure plus six clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME image_mutation_gate COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/image_mutation_gate.py)
  # A full configure plus five clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME smd_decode_mutation_gate COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/smd_decode_mutation_gate.py)
  # A full configure plus six clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME mdx_decode_mutation_gate COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/mdx_decode_mutation_gate.py)
  # A full configure plus six clean-first rebuilds of a copied tree; the plan
  # bounds this gate at 1200 s so a loaded runner does not report infrastructure.
  add_test(NAME bus_window_mutation_gate COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/../api/bus_window_mutation_gate.py)
  add_test(NAME gameplay_family_contract COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/gameplay_family_contract.py
    $<TARGET_FILE:gw_headless>)
  set_tests_properties(cpu_vectors cpu_vectors_negative_control cpu_vectors_integrity PROPERTIES TIMEOUT 30)
  set_tests_properties(vector_manifest vector_denominator vector_protocol vector_transactions
    vector_taxonomy vector_selection vector_baseline_selected PROPERTIES TIMEOUT 60)
  # Two full configures and builds of a copied tree; 600 s keeps a loaded
  # runner from surfacing a timeout as an infrastructure failure.
  set_tests_properties(vector_baseline_mutation PROPERTIES TIMEOUT 600
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build")
  set_tests_properties(cpu_family_mutation PROPERTIES TIMEOUT 1200
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(cpu_exception_mutation PROPERTIES TIMEOUT 1200
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(cpu_memory_rmw_mutation PROPERTIES TIMEOUT 1800
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(cpu_timing_mutation PROPERTIES TIMEOUT 1200
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(helper_mutation_gate PROPERTIES TIMEOUT 1200 LABELS "hooks;mutation"
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(image_mutation_gate PROPERTIES TIMEOUT 1200 LABELS "hooks;mutation"
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(smd_decode_mutation_gate PROPERTIES TIMEOUT 1200 LABELS "hooks;mutation"
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(mdx_decode_mutation_gate PROPERTIES TIMEOUT 1200 LABELS "hooks;mutation"
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(bus_window_mutation_gate PROPERTIES TIMEOUT 1200 LABELS "hooks;mutation"
    RUN_SERIAL TRUE RESOURCE_LOCK "gw-mutation-build;gw-repo-untracked")
  set_tests_properties(gameplay_family_contract PROPERTIES TIMEOUT 180)
  # Authored MC68000UM-derived interrupt-entry tests (plan GW-02-10); hooks only.
  add_executable(cpu_interrupt cpu_interrupt.c)
  target_link_libraries(cpu_interrupt PRIVATE Genewhip::core)
  set_target_properties(cpu_interrupt PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
  target_compile_definitions(cpu_interrupt PRIVATE GW_TEST_HOOKS)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(cpu_interrupt PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  endif()
  add_test(NAME cpu_interrupt COMMAND cpu_interrupt)
  set_tests_properties(cpu_interrupt PROPERTIES TIMEOUT 15)
else()
  add_test(NAME cpu_overlay_absent COMMAND ${Python3_EXECUTABLE} -c
    "import sys; data = open(sys.argv[1], 'rb').read(); present = [n for n in ('gw_test_memory', 'gw_test_bus_access') if n.encode() in data]; sys.exit('test symbol present: ' + ', '.join(present) if present else 0)"
    $<TARGET_FILE:genewhip_core>)
  set_tests_properties(cpu_overlay_absent PROPERTIES TIMEOUT 15)
endif()
