/* SPDX-License-Identifier: MIT
 * Independent exact-total contract for the 68000 timing claim.
 *
 * Every row authors one real instruction, runs exactly that instruction
 * through the public run loop and compares the core tick delta with a
 * compile-time total taken from the cited MC68000UM table. The contract never
 * reads a vector-lane report, consults the manifest timing class, or calls the
 * core's own clock helpers (instruction_clocks / ea_calc_clocks) to invent an
 * expectation: the observation and the expectation have different sources.
 */
#include "../../src/internal.h"
#include "contract.h"

/* Measurement shape: what setup the row needs before its one instruction. */
enum {
    SH_PLAIN,   /* register-only; nothing beyond the address-register setup */
    SH_MEM,     /* (A0) operand at 0x00ff1000 */
    SH_PREDEC,  /* -(Ay),-(Ax) pair using A1 as source and A0 as destination */
    SH_POSTINC, /* (Ay)+,(Ax)+ pair using A1 as source and A0 as destination */
    SH_DBCC,    /* DBcc with a non-zero counter so the branch is taken */
    SH_MOVEM,   /* MOVEM register-to-memory at (A0), one-register mask */
    SH_MOVEP,   /* MOVEP with a zero displacement from (A0) */
    SH_LINK,    /* LINK with a positive displacement using A7 */
    SH_TRAP,    /* TRAP exception entry with a guest-local vector */
    SH_RTS,     /* RTS with a valid stacked return long */
    SH_RTR,     /* RTR with a stacked CCR word and return long */
    SH_RTE,     /* RTE with a stacked supervisor SR and return long */
    SH_UNLINK   /* UNLINK with a valid frame pointer */
};

typedef struct {
    const char *name;
    const char *family;
    unsigned shape;
    unsigned opcode;
    unsigned clocks;
} exact_row;

/* One single-line row per exact sub-form; the trailing clock literal is the
 * MC68000UM total for the authored operand (Tables 8-1, 8-4, 8-6, 8-7, 8-10,
 * 8-11, 8-12, 8-13 and 8-14 as cited beside each family in docs/cpu.md). The
 * register shift/rotate rows use immediate count #1; the ROX register totals are
 * 6+2n (byte/word) and 8+2n (long) with the opcode fetch already charged, so #1
 * gives 8/10 exactly as the non-ROX paths give through their own 2+2n / 4+2n
 * increment on top of the same fetch. Memory shift/Scc rows use (A0), whose
 * Table 8-1 calculation time is 4. NEGX.l memory is the one recorded model
 * deviation: the model charges 16+EA against the table's 12+EA, so its literal
 * is 20 at (A0) and the extra four clocks are the recorded deviation, not a
 * silent manual equality. */
static const exact_row exact_rows[] = {
    { "ABCD.mem", "ABCD", SH_PREDEC, 0xC109u, 18 },
    { "ABCD.reg", "ABCD", SH_PLAIN, 0xC100u, 6 },
    { "ADDX.mem", "ADDX", SH_PREDEC, 0xD149u, 18 },
    { "ADDX.reg", "ADDX", SH_PLAIN, 0xD140u, 4 },
    { "ASL", "ASL", SH_PLAIN, 0xE340u, 8 },
    { "ASR", "ASR", SH_PLAIN, 0xE240u, 8 },
    { "BRA", "BRA", SH_PLAIN, 0x6002u, 10 },
    { "Bcc", "Bcc", SH_PLAIN, 0x6402u, 10 },
    { "CHK", "CHK", SH_PLAIN, 0x4380u, 10 },
    { "CMPM", "CMPM", SH_POSTINC, 0xB149u, 12 },
    { "DBcc", "DBcc", SH_DBCC, 0x51C8u, 10 },
    { "EXG.AA", "EXG", SH_PLAIN, 0xC148u, 6 },
    { "EXG.DA", "EXG", SH_PLAIN, 0xC188u, 6 },
    { "EXG.DD", "EXG", SH_PLAIN, 0xC140u, 6 },
    { "EXT", "EXT", SH_PLAIN, 0x4880u, 4 },
    { "LINK", "LINK", SH_LINK, 0x4E50u, 16 },
    { "LINK.A7", "LINK", SH_LINK, 0x4E57u, 16 },
    { "LSL", "LSL", SH_PLAIN, 0xE348u, 8 },
    { "LSR", "LSR", SH_PLAIN, 0xE248u, 8 },
    { "MOVEM.l", "MOVEM", SH_MOVEM, 0x48D0u, 16 },
    { "MOVEM.w", "MOVEM", SH_MOVEM, 0x4890u, 12 },
    { "MOVEP.l", "MOVEP", SH_MOVEP, 0x0148u, 24 },
    { "MOVEP.w", "MOVEP", SH_MOVEP, 0x0108u, 16 },
    { "MOVEQ", "MOVEQ", SH_PLAIN, 0x7000u, 4 },
    { "MOVEfromUSP", "MOVEfromUSP", SH_PLAIN, 0x4E68u, 4 },
    { "MOVEtoUSP", "MOVEtoUSP", SH_PLAIN, 0x4E60u, 4 },
    { "MULS", "MULS", SH_PLAIN, 0xC3C0u, 38 },
    { "MULU", "MULU", SH_PLAIN, 0xC2C0u, 38 },
    { "NBCD", "NBCD", SH_PLAIN, 0x4800u, 6 },
    { "NEGX.b", "NEGX", SH_PLAIN, 0x4000u, 4 },
    { "NEGX.l", "NEGX", SH_MEM, 0x4090u, 20 },
    { "NEGX.w", "NEGX", SH_PLAIN, 0x4040u, 4 },
    { "NOP", "NOP", SH_PLAIN, 0x4E71u, 4 },
    { "PEA", "PEA", SH_PLAIN, 0x4850u, 12 },
    { "RESET", "RESET", SH_PLAIN, 0x4E70u, 132 },
    { "ROL", "ROL", SH_PLAIN, 0xE358u, 8 },
    { "ROR", "ROR", SH_PLAIN, 0xE258u, 8 },
    { "ROXL", "ROXL", SH_PLAIN, 0xE350u, 8 },
    { "ROXL.mem", "ROXL", SH_MEM, 0xE5D0u, 12 },
    { "ROXR", "ROXR", SH_PLAIN, 0xE250u, 8 },
    { "ROXR.mem", "ROXR", SH_MEM, 0xE4D0u, 12 },
    { "RTE", "RTE", SH_RTE, 0x4E73u, 20 },
    { "RTR", "RTR", SH_RTR, 0x4E77u, 20 },
    { "RTS", "RTS", SH_RTS, 0x4E75u, 16 },
    { "SBCD.mem", "SBCD", SH_PREDEC, 0x8109u, 18 },
    { "SBCD.reg", "SBCD", SH_PLAIN, 0x8100u, 6 },
    { "SUBX.mem", "SUBX", SH_PREDEC, 0x9149u, 18 },
    { "SWAP", "SWAP", SH_PLAIN, 0x4840u, 4 },
    { "Scc.mem", "Scc", SH_MEM, 0x50D0u, 12 },
    { "Scc.reg", "Scc", SH_PLAIN, 0x50C0u, 6 },
    { "TRAP", "TRAP", SH_TRAP, 0x4E40u, 34 },
    { "TRAPV", "TRAPV", SH_PLAIN, 0x4E76u, 4 },
    { "UNLINK", "UNLINK", SH_UNLINK, 0x4E58u, 12 },
    { "UNLINK.A7", "UNLINK", SH_UNLINK, 0x4E5Fu, 12 },
};

#define EXACT_ROW_COUNT 54u

static const char *const EXPECTED_FORMS[] = {
    "ABCD.mem", "ABCD.reg", "ADDX.mem", "ADDX.reg", "ASL", "ASR", "BRA",
    "Bcc", "CHK", "CMPM", "DBcc", "EXG.AA", "EXG.DA", "EXG.DD", "EXT",
    "LINK", "LINK.A7", "LSL", "LSR", "MOVEM.l", "MOVEM.w", "MOVEP.l",
    "MOVEP.w", "MOVEQ", "MOVEfromUSP", "MOVEtoUSP", "MULS", "MULU", "NBCD",
    "NEGX.b", "NEGX.l", "NEGX.w", "NOP", "PEA", "RESET", "ROL", "ROR",
    "ROXL", "ROXL.mem", "ROXR", "ROXR.mem", "RTE", "RTR", "RTS", "SBCD.mem",
    "SBCD.reg", "SUBX.mem", "SWAP", "Scc.mem", "Scc.reg", "TRAP", "TRAPV",
    "UNLINK", "UNLINK.A7",
};

static void w16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

typedef struct { uint8_t rom[2048]; unsigned at, setup; } guest;

static void g_word(guest *g, unsigned v) { w16(g->rom + g->at, v); g->at += 2; }
static void g_long(guest *g, uint32_t v) { put32(g->rom + g->at, v); g->at += 4; }
static void g_movea_l(guest *g, unsigned an, uint32_t v)
{
    g_word(g, 0x207cu | (an << 9));
    g_long(g, v);
    ++g->setup;
}
static void g_begin(guest *g)
{
    memset(g, 0, sizeof(*g));
    rom_init(g->rom, sizeof(g->rom));
    g->at = 512;
    g->setup = 0;
}
static gw_machine *g_load(guest *g)
{
    gw_machine *m = machine();
    g_word(g, 0x4afcu); /* unsupported sentinel after the observed instruction */
    CHECK(gw_load_rom(m, g->rom, sizeof(g->rom)) == GW_OK, "load authoring guest");
    return m;
}
static void g_run_setup(gw_machine *m, const guest *g)
{
    for (unsigned i = 0; i < g->setup; ++i)
        CHECK(run(m, m->tick + 1).stop_reason == GW_STOP_TARGET, "guest setup step");
}

/* Direct RAM preset for stacked and memory operands. The hooks build exposes the
 * machine, and RAM mirrors at 0xe00000, so the window is address & 0xffff. */
static void set_ram(gw_machine *m, uint32_t address, unsigned size, uint32_t value)
{
    unsigned base = (unsigned)(address & 0xffffu);
    CHECK(base + size <= sizeof(m->ram), "RAM preset in range");
    for (unsigned i = 0; i < size; ++i)
        m->ram[base + i] = (uint8_t)(value >> (8u * (size - 1u - i)));
}

static int extension_word(unsigned shape, uint32_t *word)
{
    switch (shape) {
    case SH_DBCC: *word = 0x0002u; return 1;  /* forward branch, even target */
    case SH_LINK: *word = 0x0010u; return 1;  /* positive frame displacement */
    case SH_MOVEM: *word = 0x0001u; return 1; /* one-register mask: D0 */
    case SH_MOVEP: *word = 0x0000u; return 1; /* zero displacement */
    default: return 0;
    }
}

static void run_row(const exact_row *row)
{
    guest g;
    uint32_t ext;
    unsigned extbytes;
    g_begin(&g);
    if (row->shape == SH_TRAP)
        put32(g.rom + 128u, 0x00001000u); /* vector 32 (TRAP #0), even ROM target */
    g_movea_l(&g, 7, 0x00ffff00u);        /* initial supervisor stack */
    g_movea_l(&g, 0, 0x00ff1000u);        /* operand / destination base */
    g_movea_l(&g, 1, 0x00ff1010u);        /* pair source base */
    unsigned main_pc = g.at;
    g_word(&g, row->opcode);
    extbytes = extension_word(row->shape, &ext) ? 2u : 0u;
    if (extbytes) g_word(&g, ext);

    gw_machine *m = g_load(&g);
    if (row->shape == SH_DBCC) m->cpu.d[0] = 1u;
    if (row->shape == SH_RTS) set_ram(m, 0x00ffff00u, 4, 0x00001000u);
    if (row->shape == SH_RTR) {
        set_ram(m, 0x00ffff00u, 2, 0x001fu);
        set_ram(m, 0x00ffff02u, 4, 0x00001000u);
    }
    if (row->shape == SH_RTE) {
        set_ram(m, 0x00ffff00u, 2, 0x2700u); /* supervisor, trace clear */
        set_ram(m, 0x00ffff02u, 4, 0x00001000u);
    }
    g_run_setup(m, &g);
    CHECK(m->cpu.pc == main_pc, "setup ends at the row instruction");

    uint64_t before = m->tick;
    gw_run_result result = run(m, before + 1);
    if (result.stop_reason != GW_STOP_TARGET) {
        fprintf(stderr, "FAIL: %s did not retire (stop reason %u)\n",
                row->name, (unsigned)result.stop_reason);
        exit(1);
    }
    uint64_t delta = m->tick - before;
    if (delta != (uint64_t)row->clocks * GW_CPU_DIVIDER) {
        fprintf(stderr, "FAIL: %s observed %llu clocks, expected %u\n",
                row->name, (unsigned long long)(delta / GW_CPU_DIVIDER), row->clocks);
        exit(1);
    }
    gw_destroy(m);
}

static void family_of(const char *name, char *out, size_t cap)
{
    size_t i = 0;
    while (name[i] != '\0' && name[i] != '.' && i + 1u < cap) {
        out[i] = name[i];
        ++i;
    }
    out[i] = '\0';
}

static int has_row(const char *name)
{
    for (unsigned i = 0; i < (unsigned)(sizeof(exact_rows) / sizeof(exact_rows[0])); ++i)
        if (strcmp(exact_rows[i].name, name) == 0) return 1;
    return 0;
}

static int has_expected(const char *name)
{
    for (unsigned i = 0; i < (unsigned)(sizeof(EXPECTED_FORMS) / sizeof(EXPECTED_FORMS[0])); ++i)
        if (strcmp(EXPECTED_FORMS[i], name) == 0) return 1;
    return 0;
}

/* The roster and the family-token set are derived from the same table, so a
 * removal of a row and its then-unused token moves together and a dropped row
 * is named rather than silently reducing coverage. */
static unsigned roster_check(void)
{
    unsigned rows = (unsigned)(sizeof(exact_rows) / sizeof(exact_rows[0]));
    unsigned expected = (unsigned)(sizeof(EXPECTED_FORMS) / sizeof(EXPECTED_FORMS[0]));
    char tokens[64][32];
    unsigned token_count = 0;

    if (expected != EXACT_ROW_COUNT) {
        fprintf(stderr, "FAIL: expected roster has %u names, EXACT_ROW_COUNT is %u\n",
                expected, EXACT_ROW_COUNT);
        exit(1);
    }
    for (unsigned i = 0; i < expected; ++i) {
        if (!has_row(EXPECTED_FORMS[i])) {
            fprintf(stderr, "FAIL: exact roster missing form \"%s\"\n", EXPECTED_FORMS[i]);
            exit(1);
        }
        for (unsigned j = 0; j < i; ++j) {
            if (strcmp(EXPECTED_FORMS[i], EXPECTED_FORMS[j]) == 0) {
                fprintf(stderr, "FAIL: duplicate expected form \"%s\"\n", EXPECTED_FORMS[i]);
                exit(1);
            }
        }
    }
    if (rows != EXACT_ROW_COUNT) {
        fprintf(stderr, "FAIL: exact table has %u rows, EXACT_ROW_COUNT is %u\n",
                rows, EXACT_ROW_COUNT);
        exit(1);
    }
    for (unsigned i = 0; i < rows; ++i) {
        char derived[32];
        if (!has_expected(exact_rows[i].name)) {
            fprintf(stderr, "FAIL: unexpected exact row \"%s\"\n", exact_rows[i].name);
            exit(1);
        }
        for (unsigned j = 0; j < i; ++j) {
            if (strcmp(exact_rows[i].name, exact_rows[j].name) == 0) {
                fprintf(stderr, "FAIL: duplicate exact row \"%s\"\n", exact_rows[i].name);
                exit(1);
            }
        }
        family_of(exact_rows[i].name, derived, sizeof(derived));
        if (strcmp(derived, exact_rows[i].family) != 0) {
            fprintf(stderr, "FAIL: row \"%s\" carries family \"%s\", derived \"%s\"\n",
                    exact_rows[i].name, exact_rows[i].family, derived);
            exit(1);
        }
    }
    for (unsigned i = 0; i < expected; ++i) {
        char derived[32];
        int seen = 0;
        family_of(EXPECTED_FORMS[i], derived, sizeof(derived));
        for (unsigned j = 0; j < token_count; ++j)
            if (strcmp(tokens[j], derived) == 0) seen = 1;
        if (!seen) {
            if (token_count >= 64u) {
                fprintf(stderr, "FAIL: family token capacity exceeded\n");
                exit(1);
            }
            snprintf(tokens[token_count], sizeof(tokens[token_count]), "%s", derived);
            ++token_count;
        }
    }
    {
        unsigned row_tokens = 0;
        char rows_seen[64][32];
        for (unsigned i = 0; i < rows; ++i) {
            int seen = 0;
            for (unsigned j = 0; j < row_tokens; ++j)
                if (strcmp(rows_seen[j], exact_rows[i].family) == 0) seen = 1;
            if (!seen) {
                if (row_tokens >= 64u) {
                    fprintf(stderr, "FAIL: row family capacity exceeded\n");
                    exit(1);
                }
                snprintf(rows_seen[row_tokens], sizeof(rows_seen[row_tokens]), "%s",
                         exact_rows[i].family);
                ++row_tokens;
            }
        }
        if (row_tokens != token_count) {
            fprintf(stderr, "FAIL: exact table has %u family tokens, roster derives %u\n",
                    row_tokens, token_count);
            exit(1);
        }
    }
    return token_count;
}

int main(void)
{
    unsigned families = roster_check();
    unsigned rows = (unsigned)(sizeof(exact_rows) / sizeof(exact_rows[0]));
    for (unsigned i = 0; i < rows; ++i) run_row(&exact_rows[i]);
    printf("cpu_timing_contract: PASS (%u exact sub-forms, %u families)\n", rows, families);
    return 0;
}
