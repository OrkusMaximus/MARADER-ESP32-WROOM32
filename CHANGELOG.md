# v1.9.9 (2026-12-14)

Добавлено
#FW_VERSION: единая версия в splash-скриншоте (было v1.3/v1.8 mismatch)
#LIST_TOP/LIST_STEP/LIST_VISIBLE/HINT_Y: единая геометрия списков для всех экранов
#AP_CAP: буферы WiFi-скана ограничены 20 сетями (было без clamp → OOB)
#BLE_MAX_DEVICES: 32 устройства в BLE-скане (было без ограничения)
#TX_POWER_MAX_QDBM: 80 quarter-dBm = 20 dBm (макс для ESP32)
#DEAUTH_PERIOD_MS: 50 мс для deauth-атаки (было 100)
#BEACON_MIN/BEACON_MAX: 5..40 SSID для beacon spam
#startBLE() возвращает bool: проверка инициализации NimBLE
#bleDirty: флаг перерисовки BLE-скана из loop() (колбэки не рисуют)
#bleConnectCount: счётчик подключений для GATT Pair (atomic)
#deauthStationScroll: прокрутка списка станций + "Broadcast All"
#enableScanResponse(true): scan response для GATT Pair (UUID в scan data)
#stopSniffing(): сброс promiscuous перед переходом в AP-режим
#resetEncoderState(): сброс lastStep при смене экрана (энкодер не "догоняет")
#BTN_LONG_PRESS_MS: long-press 300 мс (было 700 мс — слишком долго)

Изменено
#drawList(): сигнатура (title, items, count, hl, hint, scrollOffset)
#calcScroll(): новая сигнатура (hl, count, visible)
#drawSub(): использует LIST_TOP/LIST_STEP/LIST_VISIBLE вместо локальных TOP=14/STEP=10/VISIBLE=6
#drawStationList(): TOP=14/STEP=9/VISIBLE=6 → LIST_* константы
#drawWifiResults(): TOP=14/STEP=11/VISIBLE=5 → LIST_* константы
#handleWifiNav(): guard `if (apCount <= 0) return;`
#startDeauthScan(): сброс wifiSelected/wifiScrollOffset/deauthStationScroll
#startWifiScan(): удалён дубликат wifiSelected=0/wifiScrollOffset=0
#startBLESpam(): guard `if (bleSpamRunning) return;`
#stopBLESpam(): NimBLEDevice::deinit(true) + обнуление pBLEScan/pBLEServer/pBLEAdv
#tickBLESpam(): GATT Pair показывает "Conn: N" вместо "Sent: N"
#tickDeauth(): broadcast mode атакует все станции за тик (было по 1 за тик)
#sendDeauthPacket(): убран esp_wifi_set_channel + delay(1) на каждый пакет (канал уже в startDeauth*)
#snifferCb(): фильтры BSSID (addr3==deauthTargetBssid) + не от AP (addr2!=deauthTargetBssid) + только assoc/data
#editBeaconPower(): убран esp_wifi_set_max_tx_power() в меню (применяется в startBeaconSpam)
#startCreateAP(): apRunning=ok для onBack()
#stopDeauth(): сброс deauthTargetBssid/deauthTargetChannel/deauthBroadcastMode/deauthLastErr/deauthPacketCount
#setup(): setColorDepth(16) + проверка createSprite, esp_wifi_set_storage(WIFI_STORAGE_RAM), randomSeed(esp_random()) один раз, useInternalWeakPullResistors=puType::up, setFilter(1023), vTaskDelay(1) вместо delay(10)
#loop(): int64_t detent = encoder.getCount()/4, антидребезг кнопки 30 мс, long-press 300 мс

Исправлено
#apChannel: конфликт int vs int[AP_CAP] → удалён int, оставлен массив
#lastStationCount: forward-decl для openStationList (объявлен ниже в tickStationScreen)
#deauthStationScroll: объявлен в globals (был использован без объявления)
#calcScroll: вызовы исправлены на 3 аргумента (было 2)
#drawList/subItems/enterSub: сигнатура const char* const* (было const char**)
#startBeaconSpam(): WiFi.mode(WIFI_AP) + esp_wifi_set_config(WIFI_IF_AP) для hidden AP, esp_wifi_80211_tx(WIFI_IF_AP) вместо WIFI_IF_STA
#startDeauthOnStation(): esp_wifi_set_max_tx_power(80) вместо 82, delay(20) вместо 50
#openStationList(): сброс deauthStationScroll + lastStationCount=-1
#tickStationScreen(): lastStationCount=-1 для форс-первого рендера
#WiFi scan: apCount=min(n, AP_CAP) вместо apCount=n (OOB fix)
#BLE scan: memcmp по MAC вместо String, дедупликация в колбэке
#BLE scan: __atomic_fetch_add для bleConnectCount
#BLE scan: pBLEScan->setMaxResults(BLE_MAX_DEVICES)