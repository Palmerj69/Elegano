# Seeker Safe firmware — ESP32-S3 (first component)

`components/seeker_safe` holds the node-side safety rules from the Python prototype, written in C for ESP-IDF. It covers the stop path and the local state a node has to keep across power loss. Networking, TLS and capability drivers are not included yet.

## What it enforces

| Rule | Function |
| --- | --- |
| Stops match structured fields (`module`, `capability`), never split strings | `seeker_stop_set`, `seeker_is_stopped` |
| A stop that matches nothing is refused (`SEEKER_ERR_UNKNOWN_SCOPE`), with no side effects | `seeker_scope_resolve` |
| Outputs are cut first, then the stop is saved and read back | `seeker_stop_set` |
| If saving fails, outputs stay cut and the stop stays active in RAM, but the call returns `SEEKER_ERR_STORAGE` so the node reports it | `seeker_stop_set` |
| A full stop table (16) widens to a node-wide stop instead of dropping one | `seeker_stop_set` |
| Stops survive power loss, and safe responses are re-applied at boot | `seeker_safe_init` |
| Corrupt or unreadable storage fails closed: everything stopped until an owner-approved clear | `seeker_safe_init` |
| Clearing a stop needs a verified owner approval. No verifier means stops can't be cleared | `seeker_stop_clear` |
| Time is unknown after every boot. Until it's set, every grant counts as expired | `seeker_time_set`, `seeker_cap_permitted` |
| The revocation sequence number never goes backwards, including across reboots | `seeker_revseq_accept` |
| Repeated command IDs return the stored status, and an ID reused with different contents is refused | `seeker_cmd_lookup`, `seeker_cmd_record` |
| Not initialized means stopped | all |

Name rules match `elegana/authority.py`. Modules are lowercase dot-separated segments (`sim.actuator`) and capabilities are lowercase with underscores (`pulse`), 31 characters at most.

## Host tests (no ESP-IDF needed)

```bash
make -C components/seeker_safe/test/host
```

There are 13 test groups and 188 checks, built with `-Wall -Wextra -Werror`. They also pass under AddressSanitizer and UBSan:

```bash
CFLAGS="-fsanitize=address,undefined" make -C components/seeker_safe/test/host
```

## Using it in an ESP-IDF project

Copy or symlink `components/seeker_safe` into your project's `components/` folder. Then:

```c
#include "nvs_flash.h"
#include "seeker_safe.h"

static void motor_off(void *ctx) { gpio_set_level(MOTOR_EN_GPIO, 0); }

static const seeker_cap_t CAPS[] = {
    {"robocar.drive", "move", motor_off, NULL},
};

void app_main(void) {
    ESP_ERROR_CHECK(nvs_flash_init());
    seeker_config_t cfg = {.caps = CAPS, .n_caps = 1, .verify_clear = my_verify_clear};
    seeker_safe_esp_config(&cfg);              /* NVS storage + esp_timer clock */
    seeker_err_t e = seeker_safe_init(&cfg);   /* SEEKER_ERR_CORRUPT = fully stopped */
    /* ... connect to Seeker Core; on its hello reply: seeker_time_set(core_unix_time); */
}
```

Before every effect, run `seeker_cap_permitted(module, capability, grant_expires)`. It runs after the grant's signature, scope and tier checks, not instead of them.

## Production settings

These follow [Espressif's ESP32-S3 security guide](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/security.html) and [Secure Boot v2](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/secure-boot-v2.html):

- `CONFIG_SECURE_BOOT_V2_ENABLED=y`
- `CONFIG_SECURE_FLASH_ENC_ENABLED=y` (release mode)
- `CONFIG_NVS_ENCRYPTION=y`

Leave them off while developing. Release-mode flash encryption is permanent on that chip.

## Still to do

- **`verify_clear`:** ECDSA P-256 verification with mbedTLS against the pinned Seeker Root of Trust certificate, bound to node, module, capability and request ID. The same check is needed for grants and execute approvals.
- **mutual TLS 1.3** to Seeker Core (esp-tls), with the node key kept in encrypted flash or the Digital Signature peripheral.
- **Hardware interlock:** for safety-critical outputs, firmware isn't enough. A physical cut-off has to work even if this code doesn't run.

## Known limits

- **The command ring remembers 64 IDs.** An older ID can be accepted again, so Core must never reuse IDs, and grant expiry bounds the window.
- **Flash wear:** each stop, revocation update and command rewrites a small NVS blob. NVS spreads the writes out, but a high-rate actuator would need batching.
- **Erased NVS looks like a first boot.** With flash encryption on, erasing NVS also removes the node's credentials, so the node has to be paired again before it can act.
- **Host-tested only.** It hasn't been built with ESP-IDF or run on an ESP32-S3 yet.
