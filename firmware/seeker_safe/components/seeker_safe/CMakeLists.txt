idf_component_register(SRCS "seeker_safe.c" "seeker_store_nvs.c"
                       INCLUDE_DIRS "include"
                       REQUIRES nvs_flash esp_timer)
