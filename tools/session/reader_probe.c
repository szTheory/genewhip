/* SPDX-License-Identifier: MIT
 * gw_reader_probe: a small SDL-free reader route. It reads a cartridge with
 * the bounded host reader, loads it through the shared session image path and
 * reports the typed load outcome and image facts. It never opens SDL, so a
 * hosted CI lane can prove the reader route without a display dependency.
 */
#include "rom_file.h"
#include "session.h"
#include <genewhip/genewhip.h>
#include <stdio.h>
#include <string.h>

static uint8_t rom_buffer[GW_MAX_IMAGE_SIZE];

static int usage(void)
{
    fputs("usage: gw_reader_probe ROM [--print-image-info]\n", stderr);
    return 2;
}

int main(int argc, char **argv)
{
    gw_config config = {sizeof(gw_config), GW_API_VERSION, GW_PROFILE_VA3_NTSC_U,
        GW_RESET_DETERMINISTIC_ZERO, 0, {GW_DEVICE_PAD3, GW_DEVICE_PAD3}, 0, 0, 0};
    gw_session session;
    const char *rom_path = NULL;
    const char *reason = NULL;
    char name[256];
    size_t rom_size = 0;
    int print_image_info = 0;
    int status;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--print-image-info")) {
            print_image_info = 1;
        } else if (argv[i][0] == '-' && argv[i][1] == '-') {
            return usage();
        } else if (!rom_path) {
            rom_path = argv[i];
        } else {
            return usage();
        }
    }
    if (!rom_path) return usage();
    gw_sanitize_display(rom_path, name, sizeof(name));

    if (gw_read_rom_file(rom_path, rom_buffer, sizeof(rom_buffer), &rom_size, &reason)) {
        fprintf(stderr, "REJECT: %s %s\n", reason, name);
        return 1;
    }
    status = gw_session_open(&session, &config, rom_buffer, rom_size);
    if (status != 0) {
        (void)gw_session_print_load_rejection(&session, stderr, name);
        return 1;
    }
    if (print_image_info && gw_session_print_image_info(&session, stdout, "reader-probe") != 0) {
        gw_session_close(&session);
        return 1;
    }
    gw_session_close(&session);
    return 0;
}
