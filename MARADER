/*
 * MARADER v1.2 — Radio reconnaissance tool
 * 
 * Hardware: ESP32 WROOM32 + ST7735S 80x160 + EC11 encoder + CC1101 433MHz
 * 
 * v1.2: Fixed menu geometry, implemented WiFi scan
 * 
 * Encoder: quadrature (4 edges/detent) -> attachFullQuad + /4
 * Display: TFT_eSPI + TFT_eSprite (NO U8g2)
 */

#include <TFT_eSPI.h>
#include <SPI.h>
#include <ESP32Encoder.h>
#include <WiFi.h>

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

// === Menu ===
const char* MENU[] = {
  "WiFi Scan",
  "Beacon Spam", 
  "Create AP",
  "RF Spectrum",
  "RF Play Freq",
  "RF Record"
};
const int MENU_COUNT = 6;
int menuIdx = 0;

// === Screen state ===
enum Screen { SCR_MENU, SCR_WIFI_SCAN, SCR_BEACON, SCR_AP, 
              SCR_RF_SCAN, SCR_RF_PLAY, SCR_RF_RECORD };
Screen curScreen = SCR_MENU;

// === WiFi scan state ===
char apSSID[20][33];  // отдельно от wifi_ap_record_t
int apRSSI[20];
int apCount = 0;
bool scanInProgress = false;
unsigned long scanStart = 0;

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n=== MARADER v1.2 ===");
  
  // Display init
  tft.init();
  tft.setRotation(3);  // 160x80 landscape
  tft.fillScreen(TFT_BLACK);
  
  spr.createSprite(160, 80);
  
  // Boot screen
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("MARADER", 40, 25, 2);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("v1.2", 60, 45, 2);
  spr.pushSprite(0, 0);
  delay(800);
  
  // Encoder
  pinMode(ENC_SW, INPUT_PULLUP);
  encoder.attachFullQuad(ENC_CLK, ENC_DT);
  encoder.setCount(0);
  Serial.printf("Encoder: CLK=%d DT=%d SW=%d\n", ENC_CLK, ENC_DT, ENC_SW);
  
  WiFi.mode(WIFI_OFF);
  
  // Draw menu
  drawMenu();
  Serial.println("Ready");
}

void loop() {
  // Encoder
  long newRaw = encoder.getCount();
  if (newRaw != encRaw) {
    encRaw = newRaw;
    encStep = encRaw / 4;
  }
  
  // Button (ПРАВИЛЬНАЯ логика long press)
  bool btnNow = digitalRead(ENC_SW);
  unsigned long now = millis();
  
  if (btnNow == LOW) {
    // Кнопка нажата
    if (btnPrev == HIGH) {
      // Только что нажали
      btnDownAt = now;
      btnLongFired = false;
    } else {
      // Кнопка уже была нажата — проверяем long press
      if (!btnLongFired && now - btnDownAt > 700) {
        btnLongFired = true;
        onBack();
      }
    }
  } else {
    // Кнопка отпущена
    if (btnPrev == LOW && !btnLongFired) {
      // Короткое нажатие
      onSelect();
    }
  }
  btnPrev = btnNow;
  
  // Screen logic
  if (curScreen == SCR_MENU) {
    handleMenuNav();
  } else if (curScreen == SCR_WIFI_SCAN) {
    handleWifiScan();
  }
  
  delay(10);
}

// === Draw menu (с прокруткой) ===
int menuScrollOffset = 0;  // для прокрутки если пунктов много

void drawMenu() {
  spr.fillSprite(TFT_BLACK);
  
  // Title
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("MARADER", 2, 2, 1);
  
  // Прокрутка: если menuIdx perto к концу, сдвигаем offset
  const int VISIBLE_ITEMS = 6;  // сколько пунктов влезает (y=14..68, шаг=10)
  if (menuIdx >= VISIBLE_ITEMS) {
    menuScrollOffset = menuIdx - VISIBLE_ITEMS + 1;
  } else {
    menuScrollOffset = 0;
  }
  
  // Рисуем видимые пункты
  for (int i = 0; i < VISIBLE_ITEMS; i++) {
    int itemIdx = menuScrollOffset + i;
    if (itemIdx >= MENU_COUNT) break;
    
    int itemY = 14 + i * 10;
    
    if (itemIdx == menuIdx) {
      spr.fillRect(0, itemY - 1, 160, 10, TFT_WHITE);
      spr.setTextColor(TFT_BLACK, TFT_WHITE);
    } else {
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
    }
    
    spr.drawString(MENU[itemIdx], 4, itemY, 1);
  }
  
  // Индикатор прокрутки (если не все пункты видны)
  if (MENU_COUNT > VISIBLE_ITEMS) {
    spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
    char scrollInfo[16];
    sprintf(scrollInfo, "%d/%d", menuIdx + 1, MENU_COUNT);
    spr.drawString(scrollInfo, 130, 2, 1);
  }
  
  // Hint внизу
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("OK=sel  BACK", 4, 72, 1);
  
  spr.pushSprite(0, 0);
}

// === Menu navigation ===
void handleMenuNav() {
  static int lastStep = 0;
  if (encStep != lastStep) {
    int delta = encStep - lastStep;
    lastStep = encStep;
    menuIdx = constrain(menuIdx + delta, 0, MENU_COUNT - 1);
    drawMenu();
  }
}

// === Button handlers ===
void onSelect() {
  Serial.printf("Select: %s\n", MENU[menuIdx]);
  
  switch (menuIdx) {
    case 0: startWifiScan(); break;
    case 1: startBeaconSpam(); break;
    case 2: startCreateAP(); break;
    case 3: Serial.println("RF Spectrum - TODO"); break;
    case 4: Serial.println("RF Play - TODO"); break;
    case 5: Serial.println("RF Record - TODO"); break;
  }
}

// === Beacon Spam (заглушка которая работает) ===
void startBeaconSpam() {
  Serial.println("Beacon Spam - entering");
  curScreen = SCR_BEACON;
  
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Beacon Spam", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("TODO: implement", 10, 35, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, 72, 1);
  spr.pushSprite(0, 0);
}

// === Create AP (заглушка которая работает) ===
void startCreateAP() {
  Serial.println("Create AP - entering");
  curScreen = SCR_AP;
  
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("Create AP", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("TODO: implement", 10, 35, 1);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, 72, 1);
  spr.pushSprite(0, 0);
}

void onBack() {
  Serial.println("Back");
  // Останавливаем текущий процесс
  if (curScreen == SCR_WIFI_SCAN) {
    WiFi.scanDelete();
  }
  curScreen = SCR_MENU;
  drawMenu();
}

// === WiFi Scan (РАБОЧАЯ ФУНКЦИЯ) ===
void startWifiScan() {
  Serial.println("Starting WiFi scan...");
  curScreen = SCR_WIFI_SCAN;
  scanInProgress = true;
  scanStart = millis();
  apCount = 0;
  
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  
  // Асинхронный скан
  int n = WiFi.scanNetworks(true, true);  // async, hidden
  Serial.printf("Scan started, %d networks\n", n);
  
  drawWifiScanInit();
}

void drawWifiScanInit() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("WiFi Scan", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("Scanning...", 20, 35, 2);
  spr.pushSprite(0, 0);
}

void handleWifiScan() {
  if (!scanInProgress) return;
  
  // Проверяем завершён ли скан
  int n = WiFi.scanComplete();
  
  if (n == WIFI_SCAN_RUNNING) {
    // Ещё сканирует — обновляем таймер
    if (millis() - scanStart > 15000) {
      // Таймаут 15 сек
      WiFi.scanDelete();
      scanInProgress = false;
      drawNoNetworks();
    }
    return;
  }
  
  if (n == WIFI_SCAN_FAILED) {
    Serial.println("Scan failed");
    scanInProgress = false;
    drawScanFailed();
    return;
  }
  
  // Скан завершён, n = количество сетей
  apCount = n;
  Serial.printf("Scan complete: %d networks\n", n);
  
  // Сохраняем результаты
  for (int i = 0; i < n && i < 20; i++) {
    String ssid = WiFi.SSID(i);
    ssid.toCharArray(apSSID[i], 33);
    apRSSI[i] = WiFi.RSSI(i);
  }
  
  WiFi.scanDelete();
  scanInProgress = false;
  
  drawWifiResults();
}

void drawWifiResults() {
  spr.fillSprite(TFT_BLACK);
  
  // Title
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("WiFi Networks", 2, 2, 1);
  
  if (apCount == 0) {
    spr.setTextColor(TFT_WHITE, TFT_BLACK);
    spr.drawString("No networks found", 10, 35, 1);
  } else {
    // Показываем до 6 сетей (максимум влезает)
    int show = min(apCount, 6);
    for (int i = 0; i < show; i++) {
      int y = 14 + i * 9;
      
      // RSSI в dBm
      char rssiStr[8];
      sprintf(rssiStr, "%d", apRSSI[i]);
      
      // SSID (обрезаем до 12 символов)
      char ssid[13];
      strncpy(ssid, apSSID[i], 12);
      ssid[12] = 0;
      
      spr.setTextColor(TFT_WHITE, TFT_BLACK);
      spr.drawString(ssid, 4, y, 1);
      
      // RSSI справа
      spr.setTextColor(TFT_YELLOW, TFT_BLACK);
      int rssiX = 158 - spr.textWidth(rssiStr, 1);
      spr.drawString(rssiStr, rssiX, y, 1);
    }
    
    // Если больше 6 — показываем счётчик
    if (apCount > 6) {
      spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
      char more[16];
      sprintf(more, "+%d more", apCount - 6);
      spr.drawString(more, 4, 70, 1);
    }
  }
  
  // Hint
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK to menu", 4, 72, 1);
  
  spr.pushSprite(0, 0);
}

void drawNoNetworks() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_CYAN, TFT_BLACK);
  spr.drawString("WiFi Scan", 2, 2, 1);
  spr.setTextColor(TFT_WHITE, TFT_BLACK);
  spr.drawString("No networks", 30, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, 60, 1);
  spr.pushSprite(0, 0);
}

void drawScanFailed() {
  spr.fillSprite(TFT_BLACK);
  spr.setTextColor(TFT_RED, TFT_BLACK);
  spr.drawString("Scan FAILED", 20, 35, 2);
  spr.setTextColor(TFT_DARKGREY, TFT_BLACK);
  spr.drawString("BACK", 60, 60, 1);
  spr.pushSprite(0, 0);
}
