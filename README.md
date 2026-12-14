# MARADER-ESP32-WROOM32

Прошивка для ESP32 с функцией марадёра, которая может сканировать сети, перехватывать хэндшэйки выбранных сетей и складывать на SD карту. Для экрана IPS TFT 0.96 дюймов с разрешением 160×80.

## Аппаратная платформа

- ESP32 WROOM-32
- Дисплей: ST7735S 80×160 (IPS TFT 0.96")
- Энкодер: EC11 с кнопкой
- RF модуль: CC1101 433MHz (TODO)

## Пины

| Компонент | Пин |
|-----------|-----|
| TFT CS | 5 |
| TFT DC | 17 |
| TFT RST | 16 |
| TFT MOSI | 23 |
| TFT SCLK | 18 |
| CC1101 SCK | 14 |
| CC1101 MISO | 27 |
| CC1101 MOSI | 13 |
| CC1101 CSN | 15 |
| CC1101 GDO0 | 4 |
| CC1101 GDO2 | 2 |
| EC11 CLK | 32 |
| EC11 DT | 33 |
| EC11 SW | 25 |

## Функционал

### WiFi Scan
Сканирует WiFi сети, показывает SSID и RSSI. Выбор точки для деаут-атаки.

### Beacon Spam
Генерирует фейковые WiFi точки (5–40 SSID). Работает в AP-режиме с скрытыми beacon'ами. Настройка: количество, интервал (1–100 мс), TX power (3/5/10/20 dBm).

### Deauth
Sniffing станций на канале целевой AP → directed deauth (AP→client) каждые 50 мс. Broadcast mode атакует все станции за тик. Остановка: long-press 300 мс.

### Create AP
Создаёт WiFi точку доступа (WPA2, SSID/пароль на выбор). IP показывается на экране.

### BLE
- **Scan**: поиск BLE устройств (до 32), активный скан 10 секунд
- **Spam**: 7 типов advertising (Apple, Samsung, Google, Flipper, BT Names, All, GATT Pair)
- **GATT Pair**: connectable advertising с Service UUID в scan response (Mi Band, HC-05, Keyboard, Heart Rate, Battery)

### RF модуль
TODO: Spectrum Analyzer, Play Freq, Record, Frequency Scanner.

## Управление

- **Вращение энкодера**: навигация по спискам
- **Клик (короткое нажатие)**: выбор / подтверждение
- **Long-press 300 мс**: назад / отмена / остановка

## Сборка и прошивка

```bash
cd /home/maxork/Arduino/MARADER
arduino-cli compile --fqbn esp32:esp32:esp32 --config-file ~/.arduino15/arduino-cli.yaml --build-property "build.extra_flags=-Wl,--allow-multiple-definition" --output-dir build .
arduino-cli upload --fqbn esp32:esp32:esp32 --config-file ~/.arduino15/arduino-cli.yaml --port /dev/ttyUSB0 --input-dir build
```

## Зависимости

- ESP32 core 2.0.17
- TFT_eSPI 2.5.44
- NimBLE-Arduino 2.6.0
- ESP32Encoder 6.0.0
- SmartRC-CC1101-Driver-Lib (для RF)

## Структура проекта

```
MARADER/
├── MARADER.ino      # основной скетч
├── CHANGELOG.md     # история версий
├── .gitignore       # build/ исключения
└── build/           # артефакты компиляции (не в git)
```

## Версия

**v1.9.9** (2026-12-14)

Критические исправления:
- WiFi scan OOB fix (apCount clamp)
- millis() overflow safe (uint32_t разности)
- strlcpy вместо strncpy
- Единая UI геометрия (LIST_TOP/STEP/VISIBLE)
- Deauth broadcast: все станции за тик
- Button: long-press 300 мс, debounce 30 мс
- Encoder: int64_t + detent delta

## Автор

OrkusMaximus