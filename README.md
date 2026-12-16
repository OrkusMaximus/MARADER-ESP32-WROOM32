# MARADER-ESP32-WROOM32 (АРХИВ НАРАБОТОК)

Прошивка для ESP32 WROOM-32: радио-рекон и аудит Wi-Fi/BLE/Sub-GHz.
Управление энкодером, дисплей 160×80.

## Аппаратная платформа

- ESP32 WROOM-32 (flash 4 MB, без PSRAM)
- Дисплей: ST7735S 80×160 (IPS TFT 0.96")
- Энкодер: EC11 с кнопкой
- RF модуль: CC1101 433 МГц (TODO — железо ожидается)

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

## Структура меню

Главное меню — 4 раздела (карусель «иконка 48×48 + подпись»):

| Раздел | Содержимое |
|--------|-----------|
| **WiFi** | WiFi Scan, Beacon Spam, Deauth, Create AP, EAPOL Sniff, Probe Sniff, Pkt Monitor, Evil Portal (8 пунктов) |
| **Bluetooth** | BLE Scan, BLE Spam |
| **Antenna** | RF Spectrum, Play Freq, Record — TODO до подключения CC1101 |
| **Settings** | Scan retries (1..5), Reset defaults |

## Функционал

### WiFi Scan
Асинхронный скан всех каналов (300 мс/канал, скрытые SSID включены).
Список AP: SSID, RSSI, канал, шифрование. Выбор цели для деаута/EAPOL.

### Beacon Spam
Генерирует фейковые WiFi точки (5–40 SSID) в AP-режиме со скрытыми
beacon'ами. Настройка: количество, интервал (1–100 мс), TX power (0–84 /
3–20 dBm).

### Deauth
Sniffing станций на канале целевой AP → directed deauth (AP→client)
каждые 50 мс. Broadcast атакует все станции за тик. Long-press — остановка.

### EAPOL Sniff (активный, 2 фазы)
Порт `WIFI_SCAN_ACTIVE_EAPOL` (режим 23).
1. **Пассивная фаза** — STA + promiscuous: собирает станции цели,
   показывает список, считает EAPOL-кадры.
2. **Активная фаза** — AP на канале цели + deauth-бурст каждые 2 с
   (directed по выбранной станции или broadcast). Классификация 4-way
   handshake (msg1..4) прямо в `snifferCb`; при маске `0x0F` —
   «HANDSHAKE CAPTURED!».

Ключевой фикс: канал AP задаётся в `ap_config.ap.channel` **до**
`esp_wifi_start()` — `esp_wifi_set_channel()` в чистом AP-режиме не
применяется, из-за чего приёмник жил на канале 1 и счётчик EAPOL не рос.

### Probe Sniff
Порт `WIFI_SCAN_PROBE` (режим 1): пассивный снаф probe request'ов —
MAC устройства + сохранённые им сети. Дедуп по паре (MAC, SSID), LRU на
12 записей.

### Pkt Monitor
Порт `WIFI_PACKET_MONITOR` (режим 7): поток всех кадров с RSSI и
источником, счётчики MGMT / DATA / CTRL. Канал крутится энкодером, есть
режим HOP (автопереход по каналам).

### Evil Portal
Порт `WIFI_SCAN_EVIL_PORTAL` (режим 30), упрощённый: AP + DNS capture
(все запросы → IP точки) + HTTP сервер на 80. Страница явно помечена
`[TEST LAB]`, данные вводит сам пользователь; скрытой эксфильтрации нет.

### BLE
- **Scan**: поиск BLE устройств (до 32), активный скан
- **Spam**: 7 типов advertising (Apple, Samsung, Google, Flipper,
  BT Names, All, GATT Pair)
- **GATT Pair**: connectable advertising с Service UUID в scan response
  (Mi Band, HC-05, Keyboard, Heart Rate, Battery)

### Settings
Раздел с сохраняемыми настройками (NVS, namespace `marader` — значения
переживают перезагрузку):
- **Scan retries** — 1..5 попыток Wi-Fi скана при сбое.
- **Reset defaults** — возврат к 3.

Язык интерфейса — английский, штатным GLCD-шрифтом TFT_eSPI.

## Достоверность сканирования

`WiFi.scanComplete()` возвращает `WIFI_SCAN_FAILED` не только когда сетей
нет, но и по таймауту: он равен `max_ms_per_chan * 20` мс. При
120 мс/канал это 2400 мс, а активный круг по 13 каналам занимает
~2900 мс — скан не успевает завершиться и падает при полностью
исправном радио. Поэтому `max_ms_per_chan = 300` (таймаут 6000 мс).

BLE из пути скана **не трогается**: `NimBLEDevice::deinit()` выгружает
BT-контроллер и рвёт coexistence-конфиг общей радиочасти, после чего
`esp_wifi_scan_start()` возвращает ошибку и скан не стартует вовсе.

Все запуски идут через `kickWifiScan()`; при FAILED или таймауте —
повтор до значения `Scan retries`, с показом «Retry N» на экране.

## Управление

- **Вращение энкодера**: навигация по спискам
- **Клик**: выбор / подтверждение
- **Long-press 400 мс**: назад / отмена / остановка атаки
- **Debounce**: 30 мс

## Зависимости

- ESP32 core 2.0.17
- TFT_eSPI 2.5.44
- NimBLE-Arduino 2.6.0
- ESP32Encoder 6.0.0
- SmartRC-CC1101-Driver-Lib (для RF)
- WebServer / DNSServer / Preferences (входят в ESP32 core)

## Версия

**v2.0.6** (2026-12-15)

- ОТКАТ локализации: интерфейс только на английском, штатный GLCD-шрифт
  TFT_eSPI (кириллические растровые шрифты и языковой переключатель удалены)
- Иконки 48×48 (родной набор)
- Исправлен «сломался WiFi Scan, весь вообще» (регресс v2.0.4: выгрузка
  NimBLE из пути скана рвала радио)
- Исправлен «Scan FAILED при том, что сети есть» (таймаут скана был
  короче реального круга по каналам): 300 мс/канал
- Полный CHANGELOG — в `CHANGELOG.md`

## Автор

OrkusMaximus
