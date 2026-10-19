/*
 * seeker_store_nvs.c — ESP-IDF storage and clock backend for seeker_safe.
 *
 * Production settings (sdkconfig), per Espressif's ESP32-S3 security guide:
 *   CONFIG_SECURE_BOOT_V2_ENABLED=y        signed firmware only
 *   CONFIG_SECURE_FLASH_ENC_ENABLED=y      flash encryption (release mode)
 *   CONFIG_NVS_ENCRYPTION=y                encrypted NVS for stops, revocation seq, command IDs
 * Keep these settings off while developing; once release-mode flash encryption is
 * enabled, the device can't be flashed in plain text again.
 */
#ifdef ESP_PLATFORM

#include "seeker_safe.h"

#include "esp_timer.h"
#include "nvs.h"
#include "nvs_flash.h"

#define SEEKER_NVS_NAMESPACE "seeker"

static int nvs_load(void *ctx, const char *key, void *buf, size_t len) {
    (void)ctx;
    nvs_handle_t h;
    esp_err_t e = nvs_open(SEEKER_NVS_NAMESPACE, NVS_READONLY, &h);
    if (e == ESP_ERR_NVS_NOT_FOUND) return 1; /* namespace not created yet: first boot */
    if (e != ESP_OK) return -1;
    size_t got = len;
    e = nvs_get_blob(h, key, buf, &got);
    nvs_close(h);
    if (e == ESP_ERR_NVS_NOT_FOUND) return 1;
    if (e != ESP_OK || got != len) return -1; /* wrong size = corrupt, fails closed */
    return 0;
}

static int nvs_save(void *ctx, const char *key, const void *buf, size_t len) {
    (void)ctx;
    nvs_handle_t h;
    if (nvs_open(SEEKER_NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK) return -1;
    esp_err_t e = nvs_set_blob(h, key, buf, len);
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e == ESP_OK ? 0 : -1;
}

static uint64_t mono_ms(void) { return (uint64_t)(esp_timer_get_time() / 1000); }

/* Fill in store and clock for seeker_safe_init(). Call nvs_flash_init() first. */
void seeker_safe_esp_config(seeker_config_t *cfg) {
    cfg->store.load = nvs_load;
    cfg->store.save = nvs_save;
    cfg->store.ctx = NULL;
    cfg->mono_ms = mono_ms;
}

#endif /* ESP_PLATFORM */
