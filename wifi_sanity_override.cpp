// Обход ограничения ESP-IDF: разрешаем передачу deauth/disassoc кадров
// Без этого esp_wifi_80211_tx() возвращает ESP_ERR_INVALID_ARG (258)
// для кадров типа 0xC0 (deauth), блокируя их через ieee80211_raw_frame_sanity_check()
//
// Источник: https://github.com/GeneralDussDuss/poseidon,
//           https://github.com/l3tchupkt/esp32-deauth-bypass
//
// ВАЖНО: Для Arduino IDE нужно добавить в настройки компиляции флаг:
//   -Wl,--allow-multiple-definition
// Или использовать метод с __attribute__((weak)) (см. ниже)

#include <Arduino.h>

// Вариант 1: Простое переопределение (работает если символ weak в библиотеке)
// Если не работает — используй Вариант 2 ниже

extern "C" int ieee80211_raw_frame_sanity_check(int32_t ifx, int32_t buffer, int32_t len) {
  // Всегда разрешаем передачу любого типа кадров
  (void)ifx;
  (void)buffer;
  (void)len;
  return 0;  // 0 = OK, разрешить передачу
}

// Вариант 2: Если Вариант 1 не работает (multiple definition error),
// раскомментируй этот код и закомментируй Вариант 1:
/*
#include "esp_wifi.h"

extern "C" {
  // Объявляем оригинальную функцию как weak
  __attribute__((weak)) int ieee80211_raw_frame_sanity_check(int32_t ifx, int32_t buffer, int32_t len);
}

// Переопределяем
extern "C" int ieee80211_raw_frame_sanity_check(int32_t ifx, int32_t buffer, int32_t len) {
  return 0;
}
*/