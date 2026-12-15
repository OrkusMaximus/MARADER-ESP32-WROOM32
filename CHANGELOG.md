# v2.0.6 (2026-12-15)

Изменено
#ОТКАТ локализации: языковой переключатель (Language EN/RU) и все RU-строки удалены из кода. Интерфейс только на английском, штатным GLCD-шрифтом TFT_eSPI — он нативный для дисплея и читаемый
#Раздел Settings сокращён до двух пунктов: Scan retries (1..5) и Reset defaults
#Иконки возвращены к родным 48x48 (набор icons.h)

Исправлено
#WiFi Scan: из kickWifiScan() удалён bleRelease() / NimBLEDevice::deinit(true). Выгрузка BT-контроллера рвёт coexistence-конфиг общей радиочасти, esp_wifi_scan_start() возвращает ошибку и скан не стартует вообще. BLE из пути скана больше не вызывается
#Scan FAILED при том, что сети есть: scanComplete() таймаутит по max_ms_per_chan*20 мс. При 120 мс/канал это 2400 мс, а активный круг по 13 каналам занимает ~2900 мс — скан не успевает завершиться. max_ms_per_chan 120 -> 300 (таймаут 6000 мс)

# v2.0.5 (2026-12-15)

Добавлено
#Кириллица: собственный растровый шрифт, геометрия 1-в-1 как GLCD TFT_eSPI (кегли 6x8 и 8x16, набор ASCII 32..126 + А-Яа-яЁё). Весь текст экрана выводится через cyrText() — русские строки пишутся настоящими русскими буквами, не транслитом. Геометрия выбрана идентичной GLCD специально: смещение кеглей ломает раскладку UI (строки уходят за нижние подсказки)
#Уникальные иконки высокого разрешения: набор 56x56 (было 48x48), 21 глиф, отдельный рисунок на каждый пункт меню вместо переиспользования (EAPOL, Probe, Pkt Monitor, Evil Portal, BLE scan/spam, RF spectrum/play/record, GATT Pair)

Изменено
#Размер иконок 48x48 -> 56x56, пересчитана центровка в разделах и подменю
#Пункты подменю получили собственные иконки (раньше Probe Sniff = иконка WiFi Scan, Pkt Monitor = иконка RF, Evil Portal = иконка Create AP)

Исправлено
#КРИТИЧНО «сломался WiFi Scan, весь вообще» (регресс v2.0.4): в kickWifiScan() вызывался bleRelease() -> NimBLEDevice::deinit(true). Выгрузка BT-контроллера рвёт coexistence-конфиг общей радиочасти, esp_wifi_scan_start() возвращает ошибку — скан не стартовал НИКОГДА. Вызов удалён, BLE из скан-пути больше не трогаем
#КРИТИЧНО «Scan FAILED при том, что сети есть» (истинный корень, по исходникам core 2.0.17 WiFiScan.cpp): scanComplete() возвращает WIFI_SCAN_FAILED по таймауту max_ms_per_chan * 20 мс. При 120 мс/канал таймаут 2400 мс, а активный круг по 13 каналам занимает ~2900 мс — скан не успевает завершиться. max_ms_per_chan 120 -> 300 (таймаут 6000 мс)

# v2.0.4 (2026-12-15)

Добавлено
#Раздел «Settings» в главном меню (4-й раздел, иконка icon_settings): переключатель локализации Language EN/RU, количество ретраев скана Scan retries (1..5), Reset defaults. Значения сохраняются в NVS (namespace "marader"), выживают перезагрузку
#Локализация EN/RU: перевод подписей разделов, пунктов подменю, заголовков и подсказок экранов (шрифт GLCD без кириллицы — русский транслитом латиницей)
#Единый kickWifiScan(): чистка WiFi.scanDelete() + освобождение BLE-радио (bleRelease) перед каждым async-сканом

Изменено
#README.md обновлён под v2.0.4 (4 раздела меню, Settings, локализация, механизм ретраев скана) — правило: README обновляется на каждое релизное изменение

Исправлено
#КРИТИЧНО «Scan FAILED при том, что сети есть» (рецидив, не только в EAPOL-меню): корень — прошлый async-скан не удалялся (scanDelete) и радио WiFi было занято BLE-стеком (ESP32: один радиомодуль на WiFi+BT, coexistence). Добавлены ретраи скана (1..5 из Settings) на FAILED и на таймаут + очистка handle и BLE перед стартом; на экране показывается «Retry N»

# v2.0.3 (2026-12-15)

Добавлено
#EAPOL Sniff (активная фаза): список станций цели (sniff) → directed/broadcast deauth-бурст каждые 2 с, классификация msg1..4 в snifferCb; SCR_EAPOL_STATIONS
#Probe Sniff: порт WIFI_SCAN_PROBE (реж. 1) — пассивный снаф probe request'ов (MAC + сохранённые сети устройств, дедуп по (MAC,SSID), LRU на 12 записей)
#Packet Monitor: порт WIFI_PACKET_MONITOR (реж. 7) — поток всех кадров, счётчики MGMT/DATA/CTRL, RSSI, последний SA, канал крутится энкодером, режим HOP
#Evil Portal: порт WIFI_SCAN_EVIL_PORTAL (реж. 30), упрощённый — AP + DNS capture + HTTP-страница; страница помечена [TEST LAB], данные вводит сам пользователь
#Схема партиций huge_app (3MB app / без OTA): flash чипа 4MB подтверждён esptool flash_id; прошивка с --fqbn esp32:esp32:esp32:PartitionScheme=huge_app

Изменено
#EAPOL: двухфазный флоу (пассивный сбор станций в STA-промилиокуме → активная фаза в AP-режиме с TX на канале цели)
#Главное меню WiFi: 5 → 8 пунктов (Probe Sniff, Pkt Monitor, Evil Portal)
#tickEapol: период deauth-бурста 5 с → 2 с, broadcast теперь бьёт по всем сняфенным станциям, directed — по выбранной
#FW_VERSION "2.0.3"

Исправлено
#КРИТИЧНО: EAPOL frames всегда = 0 — esp_wifi_set_channel() в чистом AP-режиме не применяется (документировано в esp_wifi.h), приём жил на канале 1, а DA-счётчик рос, т.к. TX пакетов считался всегда. Канал цели задаётся в ap_config.ap.channel до esp_wifi_start()
#EAPOL: классификация handshake перенесена в snifferCb (фильтры станционного списка отбрасывали msg1/msg3 как кадры от AP)

# v2.0.1 (2026-12-15)

Добавлено
#EAPOL Sniffer: порт eapolSnifferCallback из ESP32Marauder (ethertype 0x888e, Key Info биты → msg1..4, детект полного handshake, счётчик Beacons, promiscuous на канале цели)
#SubItem/SubMenu: модель подменю «пункт + иконка 48x48», карусель в каждом разделе
#Подменю WiFi: WiFi Scan, Beacon Spam, Deauth, Create AP, EAPOL Sniff (иконки 48x48)
#Подменю Bluetooth: BLE Scan, BLE Spam; Подменю Antenna: RF Spectrum/Play/Record (TODO под железо 17.12)
#logErr(): кольцевой журнал ошибок 8 записей + LOG-макрос (DBG=0/1)
#applyWifiStorageOnce(): esp_wifi_set_storage(RAM) после подъёма драйвера, с проверкой возврата
#bleMux + bleSnap: мьютекс и снапшот таблицы BLE-устройств; bleHousekeeping: уплотнение ушедших (>30 с)
#clampIdx() для длинных списков; fitText() обрезка по пикселям с ".."; метка <hidden>
#showScanTimeout(): отдельный экран таймаута скана; OK=retry на Timeout/Failed/Empty
#SCR_GENPASS: пароль-кандидат с честным OK=save/BACK=cancel; SCR_APINFO: IP/клиенты без delay
#SCR_TODO: собственный экран-заглушка (раньше подставлял чужое подменю)
#stopAP(): единая остановка AP; bleRelease(): полное освобождение BLE-стека (~30-50 КБ)
#genPassword(): esp_random (аппаратный RNG) без modulo bias, WPA2 8..63, charset без 0/O/1/l/I

Изменено
#Главное меню: 3 раздела (WiFi / Bluetooth / Antenna) вместо 8 плоских пунктов
#Энкодер: дельта аргументом из loop(); удалены encStep, encRaw, encLastMs, 7 баз lastXStep, resetEncoderState()
#BLE-навигация: bleTick() со снапшот-отрисовкой; clamp вместо wrap в BLE/WiFi-списках
#WiFi scan: max_ms_per_chan=120 (круг ×2.5 быстрее); scanEmpty разделяет пусто/таймаут/ошибку
#drawSub()/showApIP()/startCreateAP(): snprintf вместо String-аллокаций в кадре
#AP: валидация SSID (1..32, без управляющих), пароль 1..7 отбивается, открытая сеть помечается OPEN NETWORK!, max_connection=3, apRunning до отрисовки
#onBack(): stopAP/bleRelease/stopEapolSniff по веткам; long-press 300 мс (решение владельца), комментарии приведены к одному числу
#Список станций: единая сетка LIST_TOP/LIST_STEP/LIST_VISIBLE + calcScroll
#FW_VERSION "2.0.1"

Исправлено
#esp_wifi_set_storage(WIFI_STORAGE_RAM) в setup() возвращал ESP_ERR_WIFI_NOT_INIT (до инициализации драйвера) — фикс износа NVS не работал
#BLE: гонка колбэк/loop (мьютекс+снапшот), замерзание списка на 32 (LRU), нечитаемый bleDirty (потребитель в bleTick)
#payloadSize: явный каст size_t→uint8_t, memcpy с guard n>0
#subCount>8: кламп SUB_CAP=8 в enterSub (OOB в static out[8])
#constrain(sel,d,0,count-1) при count==0 (high<low) — guard count<=0 во всех обработчиках
#showApIP(): фантомный RUNNING после смены радио (apRunning не сбрасывался) — stopAP() на всех переходах
#HINT_Y=71 вместо хардкода 72 во всех подсказках
#drawMenu(): подпись шрифта 2 длиннее 156px уходила влево за границу — фолбэк на шрифт 1
#GenPass: apPass перезаписывался до показа (подсказка "OK=save BACK" была обманом UI)

# v2.0 (2026-12-14)

Добавлено
#Carousel navigation: wrap-around encoder для всех меню (главное, подменю, BLE, WiFi scan, stations)
#Icons 48x48: главное меню — 1 иконка + подпись снизу (wifi, beacon, deauth, ap, bluetooth, rf)
#icons.h: C-массивы 14 иконок 48x48 1-bit (MSB-first, row-major, PROGMEM)
#FW_VERSION "2.0": splash screen показывает версию
#MENU_ICONS[]: массив указателей на иконки для главного меню

Изменено
#drawMenu(): иконка по центру (x=56, y=8), подпись снизу (y=62, шрифт 2), индикатор N/total
#handleMenuNav/handleBLEMenuNav/handleBLESpamMenuNav/handleSubNav/handleBLEScanNav/handleStationNav/handleWifiNav: карусель через carouselIdx()
#carouselIdx(idx, count, delta): хелпер зацикленной навигации (wrap-around)

Исправлено
#calcScroll(): сигнатура (hl, count, visible) — 3 аргумента
#drawList/subItems/enterSub: сигнатура const char* const*