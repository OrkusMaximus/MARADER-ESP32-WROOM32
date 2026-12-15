# MARADER-ESP32-WROOM32 (В РАЗРАБОТКЕ)

Прошивка для ESP32 WROOM-32: радио-рекон и аудит Wi-Fi/BLE/Sub-GHz.
Функции портированы из ESP32Marauder (justcallmekoko) с адаптацией под
дисплей 160×80 и энкодерное управление.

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

Главное меню — 4 раздела (карusel «иконка 48×48 + подпись»):

| Раздел | Содержимое |
|--------|-----------|
| **WiFi** | WiFi Scan, Beacon Spam, Deauth, Create AP, EAPOL Sniff, Probe Sniff, Pkt Monitor, Evil Portal (8 пунктов) |
| **Bluetooth** | BLE Scan, BLE Spam |
| **Antenna** | RF Spectrum, Play Freq, Record — TODO до подключения CC1101 |
| **Settings** | Language (EN/RU), Scan retries (1..5), Reset defaults |

## Функционал

### WiFi Scan
Асинхронный скан всех каналов (120 мс/канал, скрытые SSID включены).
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

### Settings (v2.0.4)
Раздел с сохраняемыми настройками (NVS, namespace `marader` — значения
переживают перезагрузку):
- **Language** — EN / RU. Шрифт GLCD в TFT_eSPI не содержит кириллицы,
  поэтому русский — транслитом латиницей.
- **Scan retries** — 1..5 попыток Wi-Fi скана при сбое.
- **Reset defaults** — сброс к EN / 3.

## Достоверность сканирования (v2.0.4)

`WiFi.scanNetworks()` на ESP32 возвращает `WIFI_SCAN_FAILED` не только
когда сетей нет, но и когда прошлый async-скан не удалён (`scanDelete`)
или радио занято BLE-стеком (у WiFi и BT **один** радиомодуль —
coexistence). Все запуски скана идут через `kickWifiScan()`:

1. `WiFi.scanDelete()` — чистит висячий handle
2. `bleRelease()` — освобождает радио, если BLE инициализирован
3. запуск async-скана (hidden, active, 120 мс/канал)
4. при FAILED **или** таймауте — повтор, до `Scan retries` раз,
   с показом «Retry N» на экране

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

**v2.0.4** (2026-12-15)

- Раздел **Settings**: локализация EN/RU, ретраи скана, сброс (NVS)
- **4-й раздел** главного меню
- Исправлен «Scan FAILED при том, что сети есть»: очистка handle,
  освобождение BLE-радио, ретраи
- Полный CHANGELOG — в `CHANGELOG.md`

## Правовой контур

Устройство предназначено для аудита **собственных** сетей и лабораторных
стендов. Пассивный сбор идентификаторов и активные воздействия на чужие
сети без разрешения владельца преследуются по ст. 272/272.1 УК РФ.
Evil Portal работает только с лабораторной страницей, данные вводит сам
пользователь.

## Автор

OrkusMaximus
