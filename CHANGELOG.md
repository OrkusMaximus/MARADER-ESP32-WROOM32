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