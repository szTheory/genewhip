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
 * `config.*`, the two capacity scalars and the image-provenance fields.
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
 * state, so it is EXECUTION. No row is re-derived from live execution or output
 * state; only pure constants and config-derived values after config validation
 * may be re-derived.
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

#define GW_STATE_ROSTER(X) \
    X(config.struct_size, CONFIG, NONE, SCALAR) \
    X(config.version, CONFIG, NONE, SCALAR) \
    X(config.profile, CONFIG, NONE, SCALAR) \
    X(config.reset_policy, CONFIG, NONE, SCALAR) \
    X(config.diagnostics, CONFIG, NONE, SCALAR) \
    X(config.port_device, CONFIG, NONE, ARRAY) \
    X(config.audio_rate_hz, CONFIG, NONE, SCALAR) \
    X(config.save_profile, CONFIG, NONE, SCALAR) \
    X(config.mapper_profile, CONFIG, NONE, SCALAR) \
    X(cpu.d, EXECUTION, NONE, ARRAY) \
    X(cpu.a, EXECUTION, NONE, ARRAY) \
    X(cpu.pc, EXECUTION, NONE, SCALAR) \
    X(cpu.usp, EXECUTION, NONE, SCALAR) \
    X(cpu.sr, EXECUTION, NONE, SCALAR) \
    X(cpu.instruction_address, EXECUTION, NONE, SCALAR) \
    X(cpu.opcode, EXECUTION, NONE, SCALAR) \
    X(cpu.fault_address, EXECUTION, NONE, SCALAR) \
    X(cpu.stop_reason, EXECUTION, NONE, SCALAR) \
    X(ram, EXECUTION, NONE, ARRAY) \
    X(rom, IDENTITY, NONE, SCALAR) \
    X(rom_size, IDENTITY, NONE, SCALAR) \
    X(tick, EXECUTION, NONE, SCALAR) \
    X(initial_ssp, EXECUTION, NONE, SCALAR) \
    X(initial_pc, EXECUTION, NONE, SCALAR) \
    X(events, EXECUTION, NONE, ARRAY) \
    X(event_count, EXECUTION, NONE, SCALAR) \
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
    X(io.data, EXECUTION, NONE, ARRAY) \
    X(io.ctrl, EXECUTION, NONE, ARRAY) \
    X(io.buttons, EXECUTION, NONE, ARRAY) \
    X(io.ext_data, EXECUTION, NONE, SCALAR) \
    X(io.ext_ctrl, EXECUTION, NONE, SCALAR) \
    X(vdp.reg, EXECUTION, NONE, ARRAY) \
    X(vdp.vram, EXECUTION, NONE, ARRAY) \
    X(vdp.cram, EXECUTION, NONE, ARRAY) \
    X(vdp.vsram, EXECUTION, NONE, ARRAY) \
    X(vdp.sat_cache, EXECUTION, NONE, ARRAY) \
    X(vdp.sprite_eval.line, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_eval.count, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_eval.overflow, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_eval.masked, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_eval.valid, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_eval.fetched, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_eval.visited_delta, EXCLUDED, RESET, SCALAR) \
    X(vdp.sprite_eval.clipped_delta, EXCLUDED, RESET, SCALAR) \
    X(vdp.sprite_eval.overflow_entries_delta, EXCLUDED, RESET, SCALAR) \
    X(vdp.sprite_eval.entries, EXECUTION, NONE, ARRAY) \
    X(vdp.latch_first, EXECUTION, NONE, SCALAR) \
    X(vdp.latch_pending, EXECUTION, NONE, SCALAR) \
    X(vdp.code, EXECUTION, NONE, SCALAR) \
    X(vdp.address, EXECUTION, NONE, SCALAR) \
    X(vdp.fifo, EXECUTION, NONE, ARRAY) \
    X(vdp.fifo_count, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.mode, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.fill_pending, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.target_code, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.fill_byte, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.increment, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.dest, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.source, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.remaining, EXECUTION, NONE, SCALAR) \
    X(vdp.dma.next_tick, EXECUTION, NONE, SCALAR) \
    X(vdp.vint_pending, EXECUTION, NONE, SCALAR) \
    X(vdp.hint_pending, EXECUTION, NONE, SCALAR) \
    X(vdp.hint_counter, EXECUTION, NONE, SCALAR) \
    X(vdp.vint_scheduled, EXECUTION, NONE, SCALAR) \
    X(vdp.vint_tick, EXECUTION, NONE, SCALAR) \
    X(vdp.hint_tick, EXECUTION, NONE, SCALAR) \
    X(vdp.hint_scheduled, EXECUTION, NONE, SCALAR) \
    X(vdp.hint_reload, EXECUTION, NONE, SCALAR) \
    X(vdp.sprite_flags, EXECUTION, NONE, SCALAR) \
    X(vdp.interlace2, EXECUTION, NONE, SCALAR) \
    X(vdp.advanced_tick, EXECUTION, NONE, SCALAR) \
    X(vdp.fast_forward_fields, EXCLUDED, RESET, SCALAR) \
    X(video.buffers, OUTPUT_CONTINUATION, ACTIVE_ONLY, ARRAY) \
    X(video.back, EXECUTION, NONE, SCALAR) \
    X(video.has_field, EXCLUDED, RESET, SCALAR) \
    X(video.back_width, EXECUTION, NONE, SCALAR) \
    X(video.front_width, EXCLUDED, RESET, SCALAR) \
    X(video.front_sequence, EXCLUDED, RESET, SCALAR) \
    X(video.dropped, EXCLUDED, RESET, SCALAR) \
    X(video.fields_this_run, EXCLUDED, PER_RUN_SCRATCH, SCALAR) \
    X(video.next_line, EXECUTION, NONE, SCALAR) \
    X(video.next_line_tick, EXECUTION, NONE, SCALAR) \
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
    X(psg.period, EXECUTION, NONE, ARRAY) \
    X(psg.attenuation, EXECUTION, NONE, ARRAY) \
    X(psg.latched_register, EXECUTION, NONE, SCALAR) \
    X(psg.counter, EXECUTION, NONE, ARRAY) \
    X(psg.output, EXECUTION, NONE, ARRAY) \
    X(psg.noise_counter, EXECUTION, NONE, SCALAR) \
    X(psg.lfsr, EXECUTION, NONE, SCALAR) \
    X(psg.noise_output, EXECUTION, NONE, SCALAR) \
    X(psg.next_step_tick, EXECUTION, NONE, SCALAR) \
    X(ym.lfo_counter, EXECUTION, NONE, SCALAR) \
    X(ym.lfo_am, EXECUTION, NONE, SCALAR) \
    X(ym.regdata, EXECUTION, NONE, ARRAY) \
    X(ym.waveform, EXCLUDED, NONE, ARRAY) \
    X(ym.env_counter, EXECUTION, NONE, SCALAR) \
    X(ym.status, EXECUTION, NONE, SCALAR) \
    X(ym.clock_prescale, EXECUTION, NONE, SCALAR) \
    X(ym.irq_mask, EXECUTION, NONE, SCALAR) \
    X(ym.irq_state, EXECUTION, NONE, SCALAR) \
    X(ym.timer_running, EXECUTION, NONE, ARRAY) \
    X(ym.total_clocks, EXECUTION, NONE, SCALAR) \
    X(ym.active_channels, EXECUTION, NONE, SCALAR) \
    X(ym.modified_channels, EXECUTION, NONE, SCALAR) \
    X(ym.prepare_count, EXECUTION, NONE, SCALAR) \
    X(ym.channel, EXECUTION, NONE, ARRAY) \
    X(ym.operator, EXECUTION, NONE, ARRAY) \
    X(ym.address, EXECUTION, NONE, SCALAR) \
    X(ym.dac_data, EXECUTION, NONE, SCALAR) \
    X(ym.dac_enable, EXECUTION, NONE, SCALAR) \
    X(ym.reset_held, EXECUTION, NONE, SCALAR) \
    X(ym.next_sample_tick, EXECUTION, NONE, SCALAR) \
    X(ym.timer_tick, EXECUTION, NONE, ARRAY) \
    X(ym.busy_end_tick, EXECUTION, NONE, SCALAR) \
    X(ym.advanced_tick, EXECUTION, NONE, SCALAR) \
    X(ym.last_output, OUTPUT_CONTINUATION, NONE, ARRAY) \
    X(z80.af, EXECUTION, NONE, SCALAR) \
    X(z80.bc, EXECUTION, NONE, SCALAR) \
    X(z80.de, EXECUTION, NONE, SCALAR) \
    X(z80.hl, EXECUTION, NONE, SCALAR) \
    X(z80.af_alt, EXECUTION, NONE, SCALAR) \
    X(z80.bc_alt, EXECUTION, NONE, SCALAR) \
    X(z80.de_alt, EXECUTION, NONE, SCALAR) \
    X(z80.hl_alt, EXECUTION, NONE, SCALAR) \
    X(z80.ix, EXECUTION, NONE, SCALAR) \
    X(z80.iy, EXECUTION, NONE, SCALAR) \
    X(z80.sp, EXECUTION, NONE, SCALAR) \
    X(z80.pc, EXECUTION, NONE, SCALAR) \
    X(z80.wz, EXECUTION, NONE, SCALAR) \
    X(z80.i, EXECUTION, NONE, SCALAR) \
    X(z80.r, EXECUTION, NONE, SCALAR) \
    X(z80.iff1, EXECUTION, NONE, SCALAR) \
    X(z80.iff2, EXECUTION, NONE, SCALAR) \
    X(z80.im, EXECUTION, NONE, SCALAR) \
    X(z80.q, EXECUTION, NONE, SCALAR) \
    X(z80.halted, EXECUTION, NONE, SCALAR) \
    X(z80.ei_delay, EXECUTION, NONE, SCALAR) \
    X(z80.reset_asserted, EXECUTION, NONE, SCALAR) \
    X(z80.busreq, EXECUTION, NONE, SCALAR) \
    X(z80.busreq_pending, EXECUTION, NONE, SCALAR) \
    X(z80.reset_pending, EXECUTION, NONE, SCALAR) \
    X(z80.micro_op, EXECUTION, NONE, SCALAR) \
    X(z80.opcode, EXECUTION, NONE, SCALAR) \
    X(z80.instruction_active, EXECUTION, NONE, SCALAR) \
    X(z80.source_reg, EXECUTION, NONE, SCALAR) \
    X(z80.destination_reg, EXECUTION, NONE, SCALAR) \
    X(z80.cycle_kind, EXECUTION, NONE, SCALAR) \
    X(z80.retired, EXECUTION, NONE, SCALAR) \
    X(z80.operand_lo, EXECUTION, NONE, SCALAR) \
    X(z80.operand_hi, EXECUTION, NONE, SCALAR) \
    X(z80.temp, EXECUTION, NONE, SCALAR) \
    X(z80.stage, EXECUTION, NONE, SCALAR) \
    X(z80.pending_cycles, EXECUTION, NONE, SCALAR) \
    X(z80.prefix, EXECUTION, NONE, SCALAR) \
    X(z80.subopcode, EXECUTION, NONE, SCALAR) \
    X(z80.displacement, EXECUTION, NONE, SCALAR) \
    X(z80.prefix_count, EXECUTION, NONE, SCALAR) \
    X(z80.prefetched, EXECUTION, NONE, SCALAR) \
    X(z80.index_active, EXECUTION, NONE, SCALAR) \
    X(z80.effective_address, EXECUTION, NONE, SCALAR) \
    X(z80.temporary_pc, EXECUTION, NONE, SCALAR) \
    X(z80.bank, EXECUTION, NONE, SCALAR) \
    X(z80.bank_shift_count, EXECUTION, NONE, SCALAR) \
    X(z80.next_cycle_tick, EXECUTION, NONE, SCALAR) \
    X(z80.busreq_tick, EXECUTION, NONE, SCALAR) \
    X(z80.reset_tick, EXECUTION, NONE, SCALAR) \
    X(z80.ram, EXECUTION, NONE, ARRAY) \
    X(audio.rate_hz, CONFIG, NONE, SCALAR) \
    X(audio.delta_ring, OUTPUT_CONTINUATION, NONE, ARRAY) \
    X(audio.integrator, OUTPUT_CONTINUATION, NONE, ARRAY) \
    X(audio.finalised_frames, OUTPUT_CONTINUATION, NONE, SCALAR) \
    X(audio.queue, OUTPUT_CONTINUATION, NONE, ARRAY) \
    X(audio.queue_head, OUTPUT_CONTINUATION, NONE, SCALAR) \
    X(audio.queue_count, OUTPUT_CONTINUATION, NONE, SCALAR) \
    X(audio.first_index, OUTPUT_CONTINUATION, NONE, SCALAR) \
    X(audio.lost, EXCLUDED, RESET, SCALAR) \
    X(audio.clipped, EXCLUDED, RESET, SCALAR) \
    X(audio.trace_capacity, EXCLUDED, NONE, SCALAR) \
    X(audio.trace, EXCLUDED, CLEAR_PRESERVE_CAPACITY, ARRAY) \
    X(audio.trace_count, EXCLUDED, RESET, SCALAR) \
    X(audio.trace_dropped, EXCLUDED, RESET, SCALAR) \
    X(save, EXECUTION, NONE, ARRAY) \
    X(save_enabled, EXECUTION, NONE, SCALAR) \
    X(save_profile, CONFIG, NONE, SCALAR) \
    X(rom_digest, IDENTITY, NONE, SCALAR) \
    X(image_format, EXCLUDED, NONE, SCALAR) \
    X(image_input_size, EXCLUDED, NONE, SCALAR) \
    X(image_input_digest, EXCLUDED, NONE, SCALAR) \
    X(mapper_profile, CONFIG, NONE, SCALAR) \
    X(mapper_bank, EXECUTION, NONE, ARRAY)

#endif
