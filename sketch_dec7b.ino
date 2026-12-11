#include <TFT_eSPI.h>
#include <ESP32Encoder.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <NimBLEDevice.h>
#include <ELECHOUSE_CC1101_SRC_DRV.h>

// ================== НАСТРОЙКА ПИНОВ ==================
#define TFT_CS   5
#define TFT_DC   17
#define TFT_RST  16

#define CC1101_SCK  14
#define CC1101_MISO 27
#define CC1101_MOSI 13
#define CC1101_CSN  15
#define CC1101_GDO0 4
#define CC1101_GDO2 2

#define ENC_CLK 32
#define ENC_DT  33
#define ENC_SW  25

// ================== ГЛОБАЛЬНЫЕ ОБЪЕКТЫ ==================
TFT_eSPI tft = TFT_eSPI();
ESP32Encoder encoder;

// ================== СОСТОЯНИЕ МЕНЮ ==================
enum Screen { MAIN_MENU, RUNNING };
Screen currentScreen = MAIN_MENU;

int menuIndex = 0;
int runningIndex = -1;
bool processRunning = false;
long lastEncoderPos = 0;

const char* mainMenuItems[] = {
  "Wi-Fi Beacon Spam",
  "Wi-Fi Scan",
  "BLE Spam (iOS/Android)",
  "CC1101 Scan",
  "CC1101 Jammer"
};
const int MAIN_MENU_COUNT = sizeof(mainMenuItems) / sizeof(mainMenuItems[0]);

// ================== ПРОТОТИПЫ ==================
void drawMenu();
void drawRunning();
void handleEncoder();
void handleButton();
void stopCurrentProcess();

void startBeaconSpam();
void stopBeaconSpam();
void startWiFiScan();
void stopWiFiScan();
void startBLESpam();
void stopBLESpam();
void startCC1101Scan();
void stopCC1101Scan();
void startCC1101Jammer();
void stopCC1101Jammer();

// ================== НАСТРОЙКА ==================
void setup() {
  Serial.begin(115200);
  delay(1000);

  tft.init();
  // ИСПРАВЛЕНИЕ: поворот экрана. Если всё ещё перевёрнут, попробуйте 1 или 4.
  tft.setRotation(3); 
  tft.fillScreen(TFT_BLACK);

  // Настройка энкодера
  ESP32Encoder::useInternalWeakPullResistors = puType::up;
  encoder.attachHalfQuad(ENC_DT, ENC_CLK); // Полушаговый режим
  encoder.setFilter(1023); // Максимальный аппаратный антидребезг[reference:1]
  encoder.setCount(0);
  pinMode(ENC_SW, INPUT_PULLUP);

  // Инициализация CC1101
  ELECHOUSE_cc1101.Init();
  if (ELECHOUSE_cc1101.getCC1101()) {
    Serial.println("CC1101 OK");
  } else {
    Serial.println("CC1101 NOT FOUND");
  }

  drawMenu();
}

// ================== ОСНОВНОЙ ЦИКЛ ==================
void loop() {
  handleEncoder();
  handleButton();
}

// ================== ЭНКОДЕР (1 щелчок = 1 шаг) ==================
void handleEncoder() {
  // Делитель 2 компенсирует полушаги, чтобы 1 физический щелчок = 1 сдвиг меню
  long newPos = encoder.getCount() / 2;
  if (newPos != lastEncoderPos) {
    int delta = newPos - lastEncoderPos;
    lastEncoderPos = newPos;

    if (currentScreen == MAIN_MENU) {
      menuIndex = (menuIndex + delta + MAIN_MENU_COUNT) % MAIN_MENU_COUNT;
      drawMenu();
    }
  }
}

// ================== КНОПКА ==================
void handleButton() {
  static bool lastState = HIGH;
  bool state = digitalRead(ENC_SW);

  if (lastState == HIGH && state == LOW) { // Нажатие
    delay(50);
    if (digitalRead(ENC_SW) == LOW) {
      if (currentScreen == MAIN_MENU) {
        runningIndex = menuIndex;
        currentScreen = RUNNING;
        processRunning = true;

        switch (runningIndex) {
          case 0: startBeaconSpam(); break;
          case 1: startWiFiScan(); break;
          case 2: startBLESpam(); break;
          case 3: startCC1101Scan(); break;
          case 4: startCC1101Jammer(); break;
        }
        drawRunning();
      } else if (currentScreen == RUNNING) {
        stopCurrentProcess();
        processRunning = false;
        runningIndex = -1;
        currentScreen = MAIN_MENU;
        drawMenu();
      }
    }
    lastState = LOW;
  } else if (lastState == LOW && state == HIGH) {
    lastState = HIGH;
  }
}

// ================== ОСТАНОВКА ==================
void stopCurrentProcess() {
  if (runningIndex < 0) return;
  switch (runningIndex) {
    case 0: stopBeaconSpam(); break;
    case 1: stopWiFiScan(); break;
    case 2: stopBLESpam(); break;
    case 3: stopCC1101Scan(); break;
    case 4: stopCC1101Jammer(); break;
  }
}

// ================== ОТРИСОВКА ==================
void drawMenu() {
  tft.fillScreen(TFT_BLACK);
  tft.setTextSize(1);
  tft.setTextColor(TFT_WHITE, TFT_BLACK);

  const int visibleItems = 5;
  int startIdx = 0;
  if (menuIndex >= visibleItems) {
    startIdx = menuIndex - visibleItems + 1;
  }

  for (int i = 0; i < visibleItems && (startIdx + i) < MAIN_MENU_COUNT; i++) {
    int idx = startIdx + i;
    int y = i * 16;
    if (idx == menuIndex) {
      tft.fillRect(0, y, 160, 16, TFT_BLUE);
      tft.setTextColor(TFT_WHITE, TFT_BLUE);
    } else {
      tft.setTextColor(TFT_WHITE, TFT_BLACK);
    }
    tft.setCursor(4, y + 2);
    tft.println(mainMenuItems[idx]);
  }
}

void drawRunning() {
  tft.fillScreen(TFT_BLACK);
  tft.setTextColor(TFT_GREEN, TFT_BLACK);
  tft.setCursor(4, 4);
  tft.println("RUNNING:");
  tft.setCursor(4, 24);
  tft.println(mainMenuItems[runningIndex]);
  tft.setCursor(4, 48);
  tft.setTextColor(TFT_YELLOW, TFT_BLACK);
  tft.println("Press to STOP");
}

// ================== РЕАЛИЗАЦИЯ ФУНКЦИЙ ==================

// ---------- Wi-Fi Beacon Spam ----------
// Шаблон beacon-фрейма (109 байт). SSID рандомизируется.
uint8_t beaconPacket[109] = {
  0x80, 0x00, 0x00, 0x00, // Frame Control, Duration
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // Dest MAC (broadcast)
  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // Source MAC
  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // BSSID
  0x00, 0x00, // Sequence
  // Fixed parameters (12 bytes)
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  // SSID (tag 0), длина и данные будут подставлены
  0x00, 0x00,
  // Supported rates (tag 1)
  0x01, 0x04, 0x82, 0x84, 0x8B, 0x96,
  // DS Parameter set (tag 3)
  0x03, 0x01, 0x06
};

void startBeaconSpam() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE); // Фиксируем канал
  Serial.println("Beacon Spam Started");
}

void stopBeaconSpam() {
  // Всё останавливается при переключении режима Wi-Fi
  WiFi.disconnect(true);
  WiFi.mode(WIFI_OFF);
  Serial.println("Beacon Spam Stopped");
}

// Генерация и отправка пачки beacon-фреймов (вызывается в цикле, если нужно)
void sendBeaconBurst() {
  for (int i = 0; i < 50; i++) {
    // Рандомизируем SSID (длина 5-10 символов)
    uint8_t ssidLen = random(5, 11);
    beaconPacket[37] = ssidLen; // Tag length
    for (int j = 0; j < ssidLen; j++) {
      beaconPacket[38 + j] = random(0x20, 0x7F); // Печатные ASCII
    }
    // Отправляем
    esp_wifi_80211_tx(WIFI_IF_STA, beaconPacket, 38 + ssidLen, false);
    delay(1); // Небольшая пауза, чтобы не перегружать Wi-Fi стек
  }
}

// ---------- Wi-Fi Scan ----------
void startWiFiScan() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  Serial.println("Scanning...");
  int n = WiFi.scanNetworks();
  Serial.printf("Found %d networks\n", n);
  for (int i = 0; i < n; i++) {
    Serial.printf("%d: %s (%d dBm)\n", i + 1, WiFi.SSID(i).c_str(), WiFi.RSSI(i));
  }
  WiFi.scanDelete();
}

void stopWiFiScan() {
  WiFi.scanDelete();
  WiFi.mode(WIFI_OFF);
}

// ---------- BLE Spam ----------
NimBLEServer* pServer = nullptr;
NimBLEAdvertising* pAdvertising = nullptr;
bool bleActive = false;

// Полезная нагрузка для имитации Apple-устройств (упрощённо)
uint8_t applePayload[] = {
  0x1e, 0xff, 0x4c, 0x00, 0x07, 0x19, 0x07, 0x0e, 0x20, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
// Полезная нагрузка для Android (Fast Pair)
uint8_t androidPayload[] = {
  0x03, 0x03, 0x2d, 0xfe, // UUID Fast Pair
  0x00, 0x00 // Дополнительные данные могут быть добавлены
};

void startBLESpam() {
  NimBLEDevice::init("ESP_SPAM");
  pServer = NimBLEDevice::createServer();
  pAdvertising = NimBLEDevice::getAdvertising();

  // Настраиваем параметры рекламы для максимальной заметности
  pAdvertising->setMinInterval(0x20); // 32 * 0.625ms = 20ms
  pAdvertising->setMaxInterval(0x20);

  bleActive = true;
  Serial.println("BLE Spam Started");
}

void stopBLESpam() {
  bleActive = false;
  if (pAdvertising) {
    pAdvertising->stop();
    pAdvertising = nullptr;
  }
  if (pServer) {
    NimBLEDevice::deinit(true);
    pServer = nullptr;
  }
  Serial.println("BLE Spam Stopped");
}

// Отправка рекламных пакетов (вызывается в цикле, если нужно)
void sendBLEPacket() {
  if (!bleActive || !pAdvertising) return;

  static bool useApple = true;
  NimBLEAdvertisementData advData;

  if (useApple) {
    // Исправление: используем addData вместо setPayload
    advData.addData(applePayload, sizeof(applePayload));
  } else {
    // Для Android также можно использовать сырые данные
    advData.addData(androidPayload, sizeof(androidPayload));
    // Если хотите, чтобы отображалось имя, можно добавить его отдельно,
    // но для спама лучше просто сырые байты.
    // advData.setName("Android Device"); 
  }
  useApple = !useApple;

  pAdvertising->setAdvertisementData(advData);
  pAdvertising->start();
  delay(50); // Пауза между пакетами
  pAdvertising->stop();
}

// ---------- CC1101 Scan ----------
void startCC1101Scan() {
  ELECHOUSE_cc1101.setMHZ(433.92);
  ELECHOUSE_cc1101.SetRx();
  Serial.println("CC1101 Scan Started");
}

void stopCC1101Scan() {
  ELECHOUSE_cc1101.setSidle();
}

// ---------- CC1101 Jammer ----------
void startCC1101Jammer() {
  ELECHOUSE_cc1101.setMHZ(433.92);
  ELECHOUSE_cc1101.SetTx();
  Serial.println("Jammer Started");
}

void stopCC1101Jammer() {
  ELECHOUSE_cc1101.setSidle();
}
