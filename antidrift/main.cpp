#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <orbis/libkernel.h>
#include <orbis/Pad.h>
#include <GoldHEN.h>
#include <GoldHEN/Common.h>
#include <GoldHEN/Patcher.h>

__attribute__((visibility("default"))) const char *g_pluginName = "AntiDrift";
__attribute__((visibility("default"))) const char *g_pluginDesc = "Calibrador automatico";
__attribute__((visibility("default"))) const char *g_pluginAuth = "wagnerb527";
__attribute__((visibility("default"))) uint32_t g_pluginVersion = 0x00000200;

static int offset_rx = 0, offset_ry = 0, offset_lx = 0, offset_ly = 0;
static int read_count = 0, hold_frames = 0;
static bool auto_calibrated = false;
#define DEADZONE 22

static void notify(const char *msg) {
    OrbisNotificationRequest req = {};
    req.type = NotificationRequest;
    req.useIconImageUri = 1;
    req.targetId = -1;
    snprintf(req.message, sizeof(req.message), "%s", msg);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static uint8_t apply_fix(uint8_t raw, int offset) {
    int center = 128 + offset;
    if (center < 15) center = 15;
    if (center > 240) center = 240;
    int diff = (int)raw - center;
    if (abs(diff) <= DEADZONE) return 128;
    int val = 128;
    if (diff < 0) {
        int span = center - DEADZONE;
        if (span < 1) span = 1;
        val = 128 + ((diff + DEADZONE) * 128) / span;
    } else {
        int span = (255 - center) - DEADZONE;
        if (span < 1) span = 1;
        val = 128 + ((diff - DEADZONE) * 128) / span;
    }
    if (val < 0) val = 0;
    if (val > 255) val = 255;
    return (uint8_t)val;
}

static void save_center(OrbisPadData *data, const char *prefix) {
    offset_rx = (int)data->rightStick.x - 128;
    offset_ry = (int)data->rightStick.y - 128;
    offset_lx = (int)data->leftStick.x - 128;
    offset_ly = (int)data->leftStick.y - 128;
    char msg[128];
    snprintf(msg, sizeof(msg), "%s RX=%d RY=%d LX=%d LY=%d", prefix, offset_rx, offset_ry, offset_lx, offset_ly);
    notify(msg);
}

static void process_pad(OrbisPadData *data) {
    if (!data) return;
    read_count++;
    if (read_count == 1) notify("Anti-Drift: Solte analogicos, calibrando em 2s...");
    if (!auto_calibrated && read_count >= 120) {
        auto_calibrated = true;
        save_center(data, "Auto-Calibrado!");
    }
    uint32_t combo = ORBIS_PAD_BUTTON_L1 | ORBIS_PAD_BUTTON_R1;
    if ((data->buttons & combo) == combo) {
        if (++hold_frames == 20) save_center(data, "Recalibrado!");
    } else hold_frames = 0;
    data->rightStick.x = apply_fix(data->rightStick.x, offset_rx);
    data->rightStick.y = apply_fix(data->rightStick.y, offset_ry);
    data->leftStick.x = apply_fix(data->leftStick.x, offset_lx);
    data->leftStick.y = apply_fix(data->leftStick.y, offset_ly);
}
struct SafeHook { uint64_t target; uint8_t orig_bytes[16]; uint8_t patch_bytes[16]; bool active; };
static SafeHook hook_read_state, hook_read;

static void rw_mem(uint64_t addr, void *buf, size_t len, int write) {
    struct proc_rw rw = { addr, buf, len, (uint64_t)write };
    sys_sdk_proc_rw(&rw);
}

static void install_safe_hook(SafeHook *h, uint64_t target_addr, void *hook_fn) {
    if (!target_addr || !hook_fn) return;
    h->target = target_addr;
    rw_mem(target_addr, h->orig_bytes, 12, 0);
    uint64_t dest = (uint64_t)hook_fn;
    h->patch_bytes[0] = 0x48; h->patch_bytes[1] = 0xB8;
    memcpy(&h->patch_bytes[2], &dest, 8);
    h->patch_bytes[10] = 0xFF; h->patch_bytes[11] = 0xE0;
    rw_mem(target_addr, h->patch_bytes, 12, 1);
    h->active = true;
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
        sceKernelDlsym(pad_mod, "scePadReadState", &a1);
        sceKernelDlsym(pad_mod, "scePadRead", &a2);
        if (a1) install_safe_hook(&hook_read_state, (uint64_t)a1, (void *)my_scePadReadState);
        if (a2) install_safe_hook(&hook_read, (uint64_t)a2, (void *)my_scePadRead);
        notify("Anti-Drift v2: Hooks instalados!");
    }
    return NULL;
}

extern "C" {
    int32_t __attribute__((visibility("default"))) module_start(size_t argc, const void *args) {
        OrbisPthread t; scePthreadCreate(&t, NULL, init_thread, NULL, "antidrift_init"); return 0;
    }
    int32_t __attribute__((visibility("default"))) module_stop(size_t argc, const void *args) {
        if (hook_read_state.active) rw_mem(hook_read_state.target, hook_read_state.orig_bytes, 12, 1);
        if (hook_read.active) rw_mem(hook_read.target, hook_read.orig_bytes, 12, 1);
        return 0;
    }
}
