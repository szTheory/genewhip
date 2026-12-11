/* SPDX-License-Identifier: MIT
 * Test-only frontend input-to-pixel probe. No Genewhip core is linked. */
#include "libretro.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static retro_environment_t environment_cb;
static retro_video_refresh_t video_cb;
static retro_input_poll_t poll_cb;
static retro_input_state_t state_cb;
static uint32_t pixels[320u * 224u];
static bool start_seen, right_seen, right_now, loaded;
static const uint8_t payload[] = "GENEWHIP INPUT PROBE V1\n";

RETRO_API void retro_set_environment(retro_environment_t cb) { environment_cb = cb; }
RETRO_API void retro_set_video_refresh(retro_video_refresh_t cb) { video_cb = cb; }
RETRO_API void retro_set_audio_sample(retro_audio_sample_t cb) { (void)cb; }
RETRO_API void retro_set_audio_sample_batch(retro_audio_sample_batch_t cb) { (void)cb; }
RETRO_API void retro_set_input_poll(retro_input_poll_t cb) { poll_cb = cb; }
RETRO_API void retro_set_input_state(retro_input_state_t cb) { state_cb = cb; }
RETRO_API unsigned retro_api_version(void) { return RETRO_API_VERSION; }
RETRO_API void retro_init(void) { }
RETRO_API void retro_deinit(void) { loaded = false; }
RETRO_API void retro_get_system_info(struct retro_system_info *i) {
    if (i != NULL) { i->library_name="Genewhip Input Probe"; i->library_version="0.1-probe"; i->valid_extensions="gwprobe"; i->need_fullpath=false; i->block_extract=false; }
}
RETRO_API void retro_get_system_av_info(struct retro_system_av_info *i) {
    if (i != NULL) { i->geometry.base_width=320; i->geometry.base_height=224; i->geometry.max_width=320; i->geometry.max_height=224; i->geometry.aspect_ratio=320.0f/224.0f; i->timing.fps=60.0; i->timing.sample_rate=0.0; }
}
RETRO_API void retro_set_controller_port_device(unsigned p, unsigned d) { (void)p; (void)d; }
RETRO_API void retro_reset(void) { start_seen=false; right_seen=false; right_now=false; }
RETRO_API void retro_run(void) {
    unsigned x,y;
    if (!loaded || video_cb == NULL) return;
    if (poll_cb != NULL) poll_cb();
    if (state_cb != NULL) {
        if (state_cb(0, RETRO_DEVICE_JOYPAD, 0, RETRO_DEVICE_ID_JOYPAD_START) != 0) start_seen=true;
        right_now=state_cb(0, RETRO_DEVICE_JOYPAD, 0, RETRO_DEVICE_ID_JOYPAD_RIGHT) != 0;
        if (right_now) right_seen=true;
    } else right_now=false;
    for (y=0;y<224u;y++) for (x=0;x<320u;x++) pixels[y*320u+x]=UINT32_C(0x00101010);
    for (x=0;x<320u;x++) { pixels[x]=UINT32_C(0x000000ff); pixels[223u*320u+x]=UINT32_C(0x000000ff); }
    for (y=0;y<224u;y++) { pixels[y*320u]=UINT32_C(0x000000ff); pixels[y*320u+319u]=UINT32_C(0x000000ff); }
    for (y=40;y<70u;y++) for(x=40;x<100u;x++) pixels[y*320u+x]=start_seen?UINT32_C(0x00ffffff):UINT32_C(0x00303030);
    for (y=90;y<120u;y++) for(x=40;x<100u;x++) pixels[y*320u+x]=right_now?UINT32_C(0x0000ff00):UINT32_C(0x00303030);
    for (y=140;y<170u;y++) for(x=40;x<100u;x++) pixels[y*320u+x]=right_seen?UINT32_C(0x0000ff00):UINT32_C(0x00303030);
    video_cb(pixels,320,224,320u*sizeof(uint32_t));
}
RETRO_API size_t retro_serialize_size(void) { return 0; }
RETRO_API bool retro_serialize(void *d,size_t s) { (void)d;(void)s;return false; }
RETRO_API bool retro_unserialize(const void *d,size_t s) { (void)d;(void)s;return false; }
RETRO_API void retro_cheat_reset(void) { }
RETRO_API void retro_cheat_set(unsigned i,bool e,const char *c) { (void)i;(void)e;(void)c; }
RETRO_API bool retro_load_game(const struct retro_game_info *g) {
    enum retro_pixel_format f=RETRO_PIXEL_FORMAT_XRGB8888;
    retro_reset(); loaded=false;
    if (g==NULL || g->data==NULL || g->size!=sizeof(payload)-1u || memcmp(g->data,payload,sizeof(payload)-1u)!=0 || environment_cb==NULL || !environment_cb(RETRO_ENVIRONMENT_SET_PIXEL_FORMAT,&f)) return false;
    loaded=true; return true;
}
RETRO_API bool retro_load_game_special(unsigned t,const struct retro_game_info *g,size_t n) { (void)t;(void)g;(void)n;return false; }
RETRO_API void retro_unload_game(void) { loaded=false; retro_reset(); }
RETRO_API unsigned retro_get_region(void) { return RETRO_REGION_NTSC; }
RETRO_API void *retro_get_memory_data(unsigned id) { (void)id;return NULL; }
RETRO_API size_t retro_get_memory_size(unsigned id) { (void)id;return 0; }
