/* SPDX-License-Identifier: MIT */
#ifndef GW_STATE_ROSTER_H
#define GW_STATE_ROSTER_H

/*
 * The leaf-level state roster for `struct gw_machine`: one row per scalar leaf
 * and one row per array member, each carrying exactly one class, one disposition
 * and one kind. This header is the only field list; the struct
 * headers are the only source. `tests/evidence/state_roster_contract.py`
 * re-derives the leaf set from those headers and refuses by name when the two
 * disagree.
 *
 * Derivation rule: descend every non-array struct-typed member; stop at a
 * scalar, a pointer, or any array (one row per array). `config.*` and
 * `observation.*` expand through their embedded structs. The `GW_TEST_HOOKS`
 * tail of `struct gw_machine` is build-conditional test state and is skipped,
 * so `TEST_ONLY` is defined for vocabulary completeness and has zero rows.
 *
 * Classes: EXECUTION (a later run can differ), OUTPUT_CONTINUATION (produced
 * output carried forward: the resampler, `ym.last_output`, the PCM queue and
 * its indices, and the pixel buffers), IDENTITY (the copied ROM and its
 * digest), CONFIG (fixed per instance) and EXCLUDED (never travels).
 *
 * Excluded dispositions: RESET (cleared to zero on load), CLEAR_PRESERVE_CAPACITY
 * (content cleared, host-configured capacity preserved by a separate NONE row
 * on the capacity scalar), PER_RUN_SCRATCH (per-call scratch), TEST_ONLY
 * (unused) and NONE. `NONE` on an EXCLUDED row is the sentinel for "not in the
 * state and the destination is left unchanged"; it also covers `rom`,
 * the two capacity scalars, the image-provenance fields and the C-ABI/host
 * config values that must never enter a state byte.
 *
 * KIND carries the on-disk element type. A serialized row names the type the
 * writer emits: `U8`/`U16`/`U32`/`U64` and `I16`/`I32`/`I64` for scalars,
 * `ARR_U8`/`ARR_U16`/`ARR_U32`/`ARR_U64` and `ARR_I16`/`ARR_I32`/`ARR_I64` for
 * scalar arrays, and one marker per struct-array element layout (`ARR_EVENT`,
 * `ARR_SAT`, `ARR_CAND`, `ARR_FIFO`, `ARR_YM_CH`, `ARR_YM_OP`). An IDENTITY row,
 * an EXCLUDED row, or a CONFIG row with no on-disk form keeps `SCALAR`/`ARRAY`.
 * `HDR_U64` means the header carries the value (`tick` is `emulated_tick`), so
 * the body contributes zero bytes. KIND is therefore the single membership
 * fact: `SCALAR`, `ARRAY` and `HDR_U64` are the "no body form" tokens, and the
 * writer and the size fold both treat them as no-ops. A CONFIG row is written
 * exactly when it carries an on-disk KIND, so the six canonical identity rows
 * are written and the four config-derived live duplicates (which keep
 * `SCALAR`/`ARRAY`) are not. The config write-set is a named list in
 * `tests/evidence/state_roster_contract.py`, never a disposition token.
 *
 * Serialized rows carry NONE (carried forward unchanged) or ACTIVE_ONLY. Only
 * `video.buffers` uses ACTIVE_ONLY: only the element selected by `video.back`
 * is serialized and restored, and the other element is neither written nor
 * read, because a load clears `has_field` so the destination re-renders it.
 *
 * A few rows are worth stating explicitly. `video.buffers` is one row with the
 * ACTIVE_ONLY disposition because only `buffers[video.back]` travels;
 * `video.back` is EXECUTION with NONE
 * because it is an index the renderer reads and the digest hashes, while the
 * buffers carry the pixels. `io.version` and `ym.waveform` are pure constants
 * already identical in every machine. `cpu.stop_reason` is terminal execution
 * state, so it is EXECUTION. `video.next_line_tick` is derived on load as
 * `next_line * GW_LINE_TICKS` and never stored, so it is EXCLUDED, RESET. No
 * row other than `video.next_line_tick` is re-derived; it is a pure function of
 * the serialized `video.next_line`, and the rest are pure constants or
 * config-derived values after config validation. `video.front_sequence` is
 * EXCLUDED, RESET: the body does not carry it and a load resets it. The
 * header's `emulated_field_sequence` records the save-time value for inspection
 * and cross-checking only; a reader does not restore it into `front_sequence`.
 *
 * Rows use the class, disposition and kind tokens directly, so a consumer can
 * define them as enumerators, strings or comparisons without this header
 * choosing a representation.
 */

#define GW_STATE_CLASS_EXECUTION 1
#define GW_STATE_CLASS_OUTPUT_CONTINUATION 2
#define GW_STATE_CLASS_IDENTITY 3
#define GW_STATE_CLASS_CONFIG 4
#define GW_STATE_CLASS_EXCLUDED 5

#define GW_STATE_DISP_NONE 0
#define GW_STATE_DISP_RESET 1
#define GW_STATE_DISP_CLEAR_PRESERVE_CAPACITY 2
#define GW_STATE_DISP_PER_RUN_SCRATCH 3
#define GW_STATE_DISP_TEST_ONLY 4
#define GW_STATE_DISP_ACTIVE_ONLY 5

#define GW_STATE_KIND_SCALAR 1
#define GW_STATE_KIND_ARRAY 2
#define GW_STATE_KIND_U8 3
#define GW_STATE_KIND_U16 4
#define GW_STATE_KIND_U32 5
#define GW_STATE_KIND_U64 6
#define GW_STATE_KIND_I16 7
#define GW_STATE_KIND_I32 8
#define GW_STATE_KIND_I64 9
#define GW_STATE_KIND_ARR_U8 10
#define GW_STATE_KIND_ARR_U16 11
#define GW_STATE_KIND_ARR_U32 12
#define GW_STATE_KIND_ARR_U64 13
#define GW_STATE_KIND_ARR_I16 14
#define GW_STATE_KIND_ARR_I32 15
#define GW_STATE_KIND_ARR_I64 16
#define GW_STATE_KIND_ARR_SAT 17
#define GW_STATE_KIND_ARR_CAND 18
#define GW_STATE_KIND_ARR_FIFO 19
#define GW_STATE_KIND_ARR_EVENT 20
#define GW_STATE_KIND_ARR_YM_CH 21
#define GW_STATE_KIND_ARR_YM_OP 22
#define GW_STATE_KIND_HDR_U64 23

#define GW_STATE_ROSTER(X) \
    X(config.struct_size, EXCLUDED, NONE, SCALAR) \
    X(config.version, EXCLUDED, NONE, SCALAR) \
    X(requested_profile, EXCLUDED, NONE, SCALAR) \
    X(selection_reason, EXCLUDED, NONE, SCALAR) \
    X(config.profile, CONFIG, NONE, U32) \
    X(config.reset_policy, CONFIG, NONE, U32) \
    X(config.diagnostics, EXCLUDED, NONE, SCALAR) \
    X(config.port_device, CONFIG, NONE, ARR_U32) \
    X(config.audio_rate_hz, CONFIG, NONE, U32) \
    X(config.save_profile, CONFIG, NONE, U32) \
    X(config.mapper_profile, CONFIG, NONE, U32) \
    X(cpu.d, EXECUTION, NONE, ARR_U32) \
    X(cpu.a, EXECUTION, NONE, ARR_U32) \
    X(cpu.pc, EXECUTION, NONE, U32) \
    X(cpu.usp, EXECUTION, NONE, U32) \
    X(cpu.sr, EXECUTION, NONE, U16) \
    X(cpu.instruction_address, EXECUTION, NONE, U32) \
    X(cpu.opcode, EXECUTION, NONE, U32) \
    X(cpu.fault_address, EXECUTION, NONE, U32) \
    X(cpu.stop_reason, EXECUTION, NONE, U32) \
    X(ram, EXECUTION, NONE, ARR_U8) \
    X(rom, IDENTITY, NONE, SCALAR) \
    X(rom_size, IDENTITY, NONE, SCALAR) \
    X(tick, EXECUTION, NONE, HDR_U64) \
    X(initial_ssp, EXECUTION, NONE, U32) \
    X(initial_pc, EXECUTION, NONE, U32) \
    X(events, EXECUTION, NONE, ARR_EVENT) \
    X(event_count, EXECUTION, NONE, U32) \
    X(instructions, EXCLUDED, RESET, SCALAR) \
    X(exceptions, EXCLUDED, RESET, SCALAR) \
    X(exception_returns, EXCLUDED, RESET, SCALAR) \
    X(external_resets, EXCLUDED, RESET, SCALAR) \
    X(diagnostic_events, EXCLUDED, CLEAR_PRESERVE_CAPACITY, ARRAY) \
    X(diagnostic_capacity, EXCLUDED, NONE, SCALAR) \
    X(diagnostic_count, EXCLUDED, RESET, SCALAR) \
    X(diagnostic_dropped, EXCLUDED, RESET, SCALAR) \
    X(io.version, EXCLUDED, NONE, SCALAR) \
    X(io.device, CONFIG, NONE, ARRAY) \
    X(io.data, EXECUTION, NONE, ARR_U8) \
    X(io.ctrl, EXECUTION, NONE, ARR_U8) \
    X(io.buttons, EXECUTION, NONE, ARR_U8) \
    X(io.ext_data, EXECUTION, NONE, U8) \
    X(io.ext_ctrl, EXECUTION, NONE, U8) \
    X(vdp.reg, EXECUTION, NONE, ARR_U8) \
    X(vdp.vram, EXECUTION, NONE, ARR_U8) \
    X(vdp.cram, EXECUTION, NONE, ARR_U16) \
    X(vdp.vsram, EXECUTION, NONE, ARR_U16) \
    X(vdp.sat_cache, EXECUTION, NONE, ARR_SAT) \
    X(vdp.sprite_eval.line, EXECUTION, NONE, U16) \
    X(vdp.sprite_eval.count, EXECUTION, NONE, U8) \
    X(vdp.sprite_eval.overflow, EXECUTION, NONE, U8) \
    X(vdp.sprite_eval.masked, EXECUTION, NONE, U8) \
    X(vdp.sprite_eval.valid, EXECUTION, NONE, U8) \
    X(vdp.sprite_eval.fetched, EXECUTION, NONE, U8) \
    X(vdp.sprite_eval.visited_delta, EXCLUDED, RESET, SCALAR) \
    X(vdp.sprite_eval.clipped_delta, EXCLUDED, RESET, SCALAR) \
    X(vdp.sprite_eval.overflow_entries_delta, EXCLUDED, RESET, SCALAR) \
    X(vdp.sprite_eval.entries, EXECUTION, NONE, ARR_CAND) \
    X(vdp.latch_first, EXECUTION, NONE, U16) \
    X(vdp.latch_pending, EXECUTION, NONE, U8) \
    X(vdp.code, EXECUTION, NONE, U8) \
    X(vdp.address, EXECUTION, NONE, U16) \
    X(vdp.fifo, EXECUTION, NONE, ARR_FIFO) \
    X(vdp.fifo_count, EXECUTION, NONE, U8) \
    X(vdp.dma.mode, EXECUTION, NONE, U8) \
    X(vdp.dma.fill_pending, EXECUTION, NONE, U8) \
    X(vdp.dma.target_code, EXECUTION, NONE, U8) \
    X(vdp.dma.fill_byte, EXECUTION, NONE, U8) \
    X(vdp.dma.increment, EXECUTION, NONE, U8) \
    X(vdp.dma.dest, EXECUTION, NONE, U16) \
    X(vdp.dma.source, EXECUTION, NONE, U32) \
    X(vdp.dma.remaining, EXECUTION, NONE, U32) \
    X(vdp.dma.next_tick, EXECUTION, NONE, U64) \
    X(vdp.vint_pending, EXECUTION, NONE, U8) \
    X(vdp.hint_pending, EXECUTION, NONE, U8) \
    X(vdp.hint_counter, EXECUTION, NONE, U8) \
    X(vdp.vint_scheduled, EXECUTION, NONE, U8) \
    X(vdp.vint_tick, EXECUTION, NONE, U64) \
    X(vdp.hint_tick, EXECUTION, NONE, U64) \
    X(vdp.hint_scheduled, EXECUTION, NONE, U8) \
    X(vdp.hint_reload, EXECUTION, NONE, U8) \
    X(vdp.sprite_flags, EXECUTION, NONE, U8) \
    X(vdp.interlace2, EXECUTION, NONE, U8) \
    X(vdp.advanced_tick, EXECUTION, NONE, U64) \
    X(vdp.fast_forward_fields, EXCLUDED, RESET, SCALAR) \
    X(video.buffers, OUTPUT_CONTINUATION, ACTIVE_ONLY, ARR_U32) \
    X(video.back, EXECUTION, NONE, U8) \
    X(video.has_field, EXCLUDED, RESET, SCALAR) \
    X(video.back_width, EXECUTION, NONE, U32) \
    X(video.front_width, EXCLUDED, RESET, SCALAR) \
    X(video.front_sequence, EXCLUDED, RESET, SCALAR) \
    X(video.dropped, EXCLUDED, RESET, SCALAR) \
    X(video.fields_this_run, EXCLUDED, PER_RUN_SCRATCH, SCALAR) \
    X(video.next_line, EXECUTION, NONE, U64) \
    X(video.next_line_tick, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_visited, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_drawn, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_clipped, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_overflow_lines, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_collision_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.plane_a_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.plane_b_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.display_enabled_lines, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.display_disabled_lines, EXCLUDED, RESET, SCALAR) \
    X(observation.partial.sprite_overflow_entries, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_visited, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_drawn, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_clipped, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_overflow_lines, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_collision_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.last.plane_a_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.last.plane_b_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_pixels, EXCLUDED, RESET, SCALAR) \
    X(observation.last.display_enabled_lines, EXCLUDED, RESET, SCALAR) \
    X(observation.last.display_disabled_lines, EXCLUDED, RESET, SCALAR) \
    X(observation.last.sprite_overflow_entries, EXCLUDED, RESET, SCALAR) \
    X(observation.last_field_sequence, EXCLUDED, RESET, SCALAR) \
    X(psg.period, EXECUTION, NONE, ARR_U16) \
    X(psg.attenuation, EXECUTION, NONE, ARR_U8) \
    X(psg.latched_register, EXECUTION, NONE, U8) \
    X(psg.counter, EXECUTION, NONE, ARR_U16) \
    X(psg.output, EXECUTION, NONE, ARR_U8) \
    X(psg.noise_counter, EXECUTION, NONE, U16) \
    X(psg.lfsr, EXECUTION, NONE, U16) \
    X(psg.noise_output, EXECUTION, NONE, U8) \
    X(psg.next_step_tick, EXECUTION, NONE, U64) \
    X(ym.lfo_counter, EXECUTION, NONE, U32) \
    X(ym.lfo_am, EXECUTION, NONE, U8) \
    X(ym.regdata, EXECUTION, NONE, ARR_U8) \
    X(ym.waveform, EXCLUDED, NONE, ARRAY) \
    X(ym.env_counter, EXECUTION, NONE, U32) \
    X(ym.status, EXECUTION, NONE, U8) \
    X(ym.clock_prescale, EXECUTION, NONE, U8) \
    X(ym.irq_mask, EXECUTION, NONE, U8) \
    X(ym.irq_state, EXECUTION, NONE, U8) \
    X(ym.timer_running, EXECUTION, NONE, ARR_U8) \
    X(ym.total_clocks, EXECUTION, NONE, U8) \
    X(ym.active_channels, EXECUTION, NONE, U32) \
    X(ym.modified_channels, EXECUTION, NONE, U32) \
    X(ym.prepare_count, EXECUTION, NONE, U32) \
    X(ym.channel, EXECUTION, NONE, ARR_YM_CH) \
    X(ym.operator, EXECUTION, NONE, ARR_YM_OP) \
    X(ym.address, EXECUTION, NONE, U16) \
    X(ym.dac_data, EXECUTION, NONE, U16) \
    X(ym.dac_enable, EXECUTION, NONE, U8) \
    X(ym.reset_held, EXECUTION, NONE, U8) \
    X(ym.next_sample_tick, EXECUTION, NONE, U64) \
    X(ym.timer_tick, EXECUTION, NONE, ARR_U64) \
    X(ym.busy_end_tick, EXECUTION, NONE, U64) \
    X(ym.advanced_tick, EXECUTION, NONE, U64) \
    X(ym.last_output, OUTPUT_CONTINUATION, NONE, ARR_I32) \
    X(z80.af, EXECUTION, NONE, U16) \
    X(z80.bc, EXECUTION, NONE, U16) \
    X(z80.de, EXECUTION, NONE, U16) \
    X(z80.hl, EXECUTION, NONE, U16) \
    X(z80.af_alt, EXECUTION, NONE, U16) \
    X(z80.bc_alt, EXECUTION, NONE, U16) \
    X(z80.de_alt, EXECUTION, NONE, U16) \
    X(z80.hl_alt, EXECUTION, NONE, U16) \
    X(z80.ix, EXECUTION, NONE, U16) \
    X(z80.iy, EXECUTION, NONE, U16) \
    X(z80.sp, EXECUTION, NONE, U16) \
    X(z80.pc, EXECUTION, NONE, U16) \
    X(z80.wz, EXECUTION, NONE, U16) \
    X(z80.i, EXECUTION, NONE, U8) \
    X(z80.r, EXECUTION, NONE, U8) \
    X(z80.iff1, EXECUTION, NONE, U8) \
    X(z80.iff2, EXECUTION, NONE, U8) \
    X(z80.im, EXECUTION, NONE, U8) \
    X(z80.q, EXECUTION, NONE, U8) \
    X(z80.halted, EXECUTION, NONE, U8) \
    X(z80.ei_delay, EXECUTION, NONE, U8) \
    X(z80.reset_asserted, EXECUTION, NONE, U8) \
    X(z80.busreq, EXECUTION, NONE, U8) \
    X(z80.busreq_pending, EXECUTION, NONE, U8) \
    X(z80.reset_pending, EXECUTION, NONE, U8) \
    X(z80.micro_op, EXECUTION, NONE, U8) \
    X(z80.opcode, EXECUTION, NONE, U8) \
    X(z80.instruction_active, EXECUTION, NONE, U8) \
    X(z80.source_reg, EXECUTION, NONE, U8) \
    X(z80.destination_reg, EXECUTION, NONE, U8) \
    X(z80.cycle_kind, EXECUTION, NONE, U8) \
    X(z80.retired, EXECUTION, NONE, U8) \
    X(z80.operand_lo, EXECUTION, NONE, U8) \
    X(z80.operand_hi, EXECUTION, NONE, U8) \
    X(z80.temp, EXECUTION, NONE, U8) \
    X(z80.stage, EXECUTION, NONE, U8) \
    X(z80.pending_cycles, EXECUTION, NONE, U8) \
    X(z80.prefix, EXECUTION, NONE, U8) \
    X(z80.subopcode, EXECUTION, NONE, U8) \
    X(z80.displacement, EXECUTION, NONE, U8) \
    X(z80.prefix_count, EXECUTION, NONE, U8) \
    X(z80.prefetched, EXECUTION, NONE, U8) \
    X(z80.index_active, EXECUTION, NONE, U8) \
    X(z80.effective_address, EXECUTION, NONE, U16) \
    X(z80.temporary_pc, EXECUTION, NONE, U16) \
    X(z80.bank, EXECUTION, NONE, U16) \
    X(z80.bank_shift_count, EXECUTION, NONE, U8) \
    X(z80.next_cycle_tick, EXECUTION, NONE, U64) \
    X(z80.busreq_tick, EXECUTION, NONE, U64) \
    X(z80.reset_tick, EXECUTION, NONE, U64) \
    X(z80.ram, EXECUTION, NONE, ARR_U8) \
    X(audio.rate_hz, CONFIG, NONE, SCALAR) \
    X(audio.delta_ring, OUTPUT_CONTINUATION, NONE, ARR_I32) \
    X(audio.integrator, OUTPUT_CONTINUATION, NONE, ARR_I64) \
    X(audio.finalised_frames, OUTPUT_CONTINUATION, NONE, U64) \
    X(audio.queue, OUTPUT_CONTINUATION, NONE, ARR_I16) \
    X(audio.queue_head, OUTPUT_CONTINUATION, NONE, U32) \
    X(audio.queue_count, OUTPUT_CONTINUATION, NONE, U32) \
    X(audio.first_index, OUTPUT_CONTINUATION, NONE, U64) \
    X(audio.lost, EXCLUDED, RESET, SCALAR) \
    X(audio.clipped, EXCLUDED, RESET, SCALAR) \
    X(audio.trace_capacity, EXCLUDED, NONE, SCALAR) \
    X(audio.trace, EXCLUDED, CLEAR_PRESERVE_CAPACITY, ARRAY) \
    X(audio.trace_count, EXCLUDED, RESET, SCALAR) \
    X(audio.trace_dropped, EXCLUDED, RESET, SCALAR) \
    X(save, EXECUTION, NONE, ARR_U8) \
    X(save_enabled, EXECUTION, NONE, U8) \
    X(save_profile, CONFIG, NONE, SCALAR) \
    X(rom_digest, IDENTITY, NONE, SCALAR) \
    X(image_format, EXCLUDED, NONE, SCALAR) \
    X(image_input_size, EXCLUDED, NONE, SCALAR) \
    X(image_input_digest, EXCLUDED, NONE, SCALAR) \
    X(mapper_profile, CONFIG, NONE, SCALAR) \
    X(mapper_bank, EXECUTION, NONE, ARR_U8)

#endif
