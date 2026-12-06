#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <orbis/libkernel.h>
#include <orbis/Pad.h>
#include <GoldHEN.h>
#include <GoldHEN/Common.h>
#include <GoldHEN/Patcher.h>

__attribute__((visibility("default"))) const char *g_pluginName = "AntiDrift Pro";
__attribute__((visibility("default"))) const char *g_pluginDesc = "Calibrador adaptativo";
__attribute__((visibility("default"))) const char *g_pluginAuth = "wagnerb527";
__attribute__((visibility("default"))) uint32_t g_pluginVersion = 0x00000300;

struct StickAxis { int center; int min_seen; int max_seen; int mem_drift; };
static StickAxis rx = {128, 15, 240, 0}, ry = {128, 15, 240, 0}, lx = {128, 15, 240, 0}, ly = {128, 15, 240, 0};
static int read_count = 0, hold_frames = 0, reset_frames = 0;
static bool auto_calibrated = false;
#define DEADZONE 18

static void notify(const char *msg) {
    OrbisNotificationRequest req = {};
    req.type = NotificationRequest; req.useIconImageUri = 1; req.targetId = -1;
    snprintf(req.message, sizeof(req.message), "%s", msg);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static uint8_t apply_fix(uint8_t raw, StickAxis &axis) {
    int r = (int)raw;
    if (r < axis.min_seen && r >= 0) axis.min_seen = r;
    if (r > axis.max_seen && r <= 255) axis.max_seen = r;
    int diff = r - axis.center;
    if (axis.mem_drift != 0 && abs(r - (128 + axis.mem_drift)) <= DEADZONE) {
        axis.center += ((128 + axis.mem_drift) - axis.center) / 4;
        diff = r - axis.center;
    }
    if (abs(diff) <= DEADZONE) return 128;
    int span = (diff < 0) ? ((axis.center - DEADZONE) - axis.min_seen) : (axis.max_seen - (axis.center + DEADZONE));
    if (span < 10) span = 10;
    int val = (diff < 0) ? (128 + ((diff + DEADZONE) * 128) / span) : (128 + ((diff - DEADZONE) * 128) / span);
    return (uint8_t)(val < 0 ? 0 : (val > 255 ? 255 : val));
}

static void save_center(OrbisPadData *data, const char *prefix) {
    rx.center = data->rightStick.x; ry.center = data->rightStick.y;
    lx.center = data->leftStick.x; ly.center = data->leftStick.y;
    rx.mem_drift = rx.center - 128; ry.mem_drift = ry.center - 128;
    lx.mem_drift = lx.center - 128; ly.mem_drift = ly.center - 128;
    if (rx.max_seen - rx.center < 25) rx.max_seen = 255;
    if (rx.center - rx.min_seen < 25) rx.min_seen = 0;
    if (ry.max_seen - ry.center < 25) ry.max_seen = 255;
    if (ry.center - ry.min_seen < 25) ry.min_seen = 0;
    char msg[128]; snprintf(msg, sizeof(msg), "%s RX=%d RY=%d", prefix, rx.mem_drift, ry.mem_drift);
    notify(msg);
}

static void process_pad(OrbisPadData *data) {
    if (!data) return;
    if (++read_count == 1) notify("Anti-Drift Pro: Solte analogicos (2s)...");
    if (!auto_calibrated && read_count >= 120) { auto_calibrated = true; save_center(data, "Auto-Calibrado!"); }
    uint32_t combo = ORBIS_PAD_BUTTON_L1 | ORBIS_PAD_BUTTON_R1;
    if ((data->buttons & combo) == combo) { if (++hold_frames == 20) save_center(data, "Drift Memorizado!"); } else hold_frames = 0;
    if ((data->buttons & (combo | ORBIS_PAD_BUTTON_L3)) == (combo | ORBIS_PAD_BUTTON_L3)) {
        if (++reset_frames == 30) { rx = ry = lx = ly = {128, 15, 240, 0}; notify("Memoria resetada!"); }
    } else reset_frames = 0;
    data->rightStick.x = apply_fix(data->rightStick.x, rx); data->rightStick.y = apply_fix(data->rightStick.y, ry);
    data->leftStick.x = apply_fix(data->leftStick.x, lx); data->leftStick.y = apply_fix(data->leftStick.y, ly);
}

struct SafeHook { uint64_t target; uint8_t orig_bytes[16]; uint8_t patch_bytes[16]; bool active; };
static SafeHook hook_read_state, hook_read;
static void rw_mem(uint64_t addr, void *buf, size_t len, int write) { struct proc_rw rw = { addr, buf, len, (uint64_t)write }; sys_sdk_proc_rw(&rw); }
static void install_safe_hook(SafeHook *h, uint64_t target_addr, void *hook_fn) {
    if (!target_addr || !hook_fn) return;
    h->target = target_addr; rw_mem(target_addr, h->orig_bytes, 12, 0);
    uint64_t dest = (uint64_t)hook_fn;
    h->patch_bytes[0] = 0x48; h->patch_bytes[1] = 0xB8; memcpy(&h->patch_bytes[2], &dest, 8);
    h->patch_bytes[10] = 0xFF; h->patch_bytes[11] = 0xE0;
    rw_mem(target_addr, h->patch_bytes, 12, 1); h->active = true;
}
int my_scePadReadState(int32_t handle, OrbisPadData *data) {
    rw_mem(hook_read_state.target, hook_read_state.orig_bytes, 12, 1);
    int ret = ((int (*)(int32_t, OrbisPadData *))hook_read_state.target)(handle, data);
    rw_mem(hook_read_state.target, hook_read_state.patch_bytes, 12, 1);
    if (ret == 0 && data) process_pad(data);
    return ret;
}
int my_scePadRead(int32_t handle, OrbisPadData *data, int32_t num) {
    rw_mem(hook_read.target, hook_read.orig_bytes, 12, 1);
    int ret = ((int (*)(int32_t, OrbisPadData *, int32_t))hook_read.target)(handle, data, num);
    rw_mem(hook_read.target, hook_read.patch_bytes, 12, 1);
    if (ret > 0 && data) for (int i = 0; i < ret; i++) process_pad(&data[i]);
    return ret;
}
void *init_thread(void *arg) {
    sceKernelSleep(6);
    int pad_mod = sceKernelLoadStartModule("libScePad.sprx", 0, NULL, 0, NULL, NULL);
    if (pad_mod >= 0) {
        void *a1 = NULL, *a2 = NULL;
        sceKernelDlsym(pad_mod, "scePadReadState", &a1); sceKernelDlsym(pad_mod, "scePadRead", &a2);
        if (a1) install_safe_hook(&hook_read_state, (uint64_t)a1, (void *)my_scePadReadState);
        if (a2) install_safe_hook(&hook_read, (uint64_t)a2, (void *)my_scePadRead);
        notify("Anti-Drift v3: Memoria ativa!");
    }
    return NULL;
}
extern "C" {
    int32_t __attribute__((visibility("default"))) module_start(size_t argc, const void *args) { OrbisPthread t; scePthreadCreate(&t, NULL, init_thread, NULL, "antidrift_init"); return 0; }
    int32_t __attribute__((visibility("default"))) module_stop(size_t argc, const void *args) {
        if (hook_read_state.active) rw_mem(hook_read_state.target, hook_read_state.orig_bytes, 12, 1);
        if (hook_read.active) rw_mem(hook_read.target, hook_read.orig_bytes, 12, 1);
        return 0;
    }
}
