/**********************************************************************
 *  MARADER v3 :: Wi-Fi scanner -> ST7735S 0.96" 160x80, ESP32
 *  English only, ASCII fonts (no cyrillic)
 **********************************************************************/
#include <WiFi.h>
#include <TFT_eSPI.h>
#include <U8g2_for_TFT_eSPI.h>

#define TITLE           "MARADER"
#define FONT_LEVEL      1        // 0 = 6x12, 1 = 7x13, 2 = 9x15
#define BTN_A           0        // BOOT
#define BTN_B           32
#define LONG_MS         700
#define SCAN_PERIOD_MS  30000
#define PASSIVE_SCAN    0        // 1 = passive only
#define MERGE_SAME_SSID 1
#define AUTO_SCROLL_MS  3000     // 0 = disable
#define MAX_NETS        64

#if FONT_LEVEL == 0
  #define F_BIG u8g2_font_6x12_tf
#elif FONT_LEVEL == 1
  #define F_BIG u8g2_font_7x13_tf
#else
  #define F_BIG u8g2_font_9x15_tf
#endif
#define F_SMALL u8g2_font_6x12_tf
#define F_TINY  u8g2_font_4x6_tf

// ---- all custom types declared before first function ----
struct Net { String ssid, bssid; int8_t rssi; uint8_t ch; wifi_auth_mode_t auth; };
struct Btn { uint8_t pin; bool prev; uint32_t tDown; bool longFired; };
enum View { V_LIST, V_DETAIL, V_CH };
enum Ev   { EV_NONE, EV_SHORT, EV_LONG };

TFT_eSPI tft;
TFT_eSprite spr(&tft);
U8g2_for_TFT_eSPI u8f;

Net nets[MAX_NETS];
uint8_t netCount = 0, cursor = 0, pages = 1;
bool scanning = false, needDraw = true;
uint32_t tScan = 0, tDraw = 0, tAuto = 0, tUser = 0;
int ascBig, lineH, headH, listTop, rowsPerPage;
View view = V_LIST;
Btn bA{BTN_A, HIGH, 0, false}, bB{BTN_B, HIGH, 0, false};

// --------- helper: apply font + transparent mode + colors ------------
static inline void applyFont(const uint8_t *font) {
  u8f.setFont(font);
  u8f.setFontMode(1);              // transparent mode — fixes white squares
  u8f.setForegroundColor(TFT_WHITE);
  u8f.setBackgroundColor(TFT_BLACK);
}

// ---------------- helpers ----------------
const char* authName(wifi_auth_mode_t a) {
  switch (a) {
    case WIFI_AUTH_OPEN:            return "Open";
    case WIFI_AUTH_WEP:             return "WEP";
    case WIFI_AUTH_WPA_PSK:         return "WPA-PSK";
    case WIFI_AUTH_WPA2_PSK:        return "WPA2-PSK";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENT";
    case WIFI_AUTH_WPA3_PSK:        return "WPA3-PSK";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "WPA2/WPA3";
    default:                        return "Secured";
  }
}

int rssiLevel(int8_t r) {
  if (r >= -55) return 4;
  if (r >= -65) return 3;
  if (r >= -75) return 2;
  if (r >= -85) return 1;
  return 0;
}

void drawClipped(int x, int y, const char* s, int maxW) {
  char buf[80];
  size_t n = strlen(s);
  if (n > sizeof(buf) - 1) n = sizeof(buf) - 1;
  memcpy(buf, s, n); buf[n] = 0;
  // strip non-printable ASCII (keeps names readable)
  for (size_t i = 0; i < n; i++) {
    uint8_t c = (uint8_t)buf[i];
    if (c < 0x20 || c > 0x7E) buf[i] = '?';
  }
  while (buf[0] && u8f.getUTF8Width(buf) > maxW) buf[strlen(buf) - 1] = 0;
  u8f.drawUTF8(x, y, buf);
}

void drawLock(int x, int y, bool open, uint16_t col) {
  spr.fillRect(x, y + 3, 5, 3, col);
  if (open) { spr.drawPixel(x + 4, y + 1, col); spr.drawPixel(x + 4, y + 2, col); }
  else      { spr.drawRect(x + 1, y, 3, 4, col); }
}

void drawBars(int x, int baseY, int8_t r, uint16_t col) {
  int lv = rssiLevel(r);
  for (int i = 0; i < 4; i++) {
    int h = 2 + i * 2, bx = x + i * 3;
    if (i < lv) spr.fillRect(bx, baseY - h, 2, h, col);
    else        spr.drawPixel(bx, baseY - 1, col);
  }
}

void drawHeader(const char* title, const char* right) {
  applyFont(F_BIG);
  int base = ascBig + 1;
  u8f.drawUTF8(2, base, title);
  u8f.drawUTF8(158 - u8f.getUTF8Width(right), base, right);
  for (int x = 0; x < 160; x += 2) spr.drawPixel(x, headH - 1, TFT_WHITE);
}

// ---------------- views ----------------
void viewList() {
  char right[16];
  if (scanning) snprintf(right, sizeof right, "%s", (millis() / 500) % 2 ? "SCAN" : "");
  else          snprintf(right, sizeof right, "%d", netCount);
  drawHeader(TITLE, right);

  uint8_t page = cursor / rowsPerPage;
  if (pages > 1) { int seg = 160 / pages; spr.fillRect(page * seg, headH - 1, seg, 1, TFT_WHITE); }

  applyFont(F_BIG);
  if (netCount == 0) {
    const char* m = scanning ? "Scanning..." : "No networks";
    u8f.drawUTF8((160 - u8f.getUTF8Width(m)) / 2, 50, m);
    return;
  }
  for (int i = 0; i < rowsPerPage; i++) {
    int idx = page * rowsPerPage + i;
    if (idx >= netCount) break;
    int top = listTop + i * lineH;
    bool sel = (idx == cursor);
    uint16_t fg = TFT_WHITE;
    if (sel) spr.fillRect(0, top - 1, 160, lineH, TFT_WHITE), fg = TFT_BLACK;
    u8f.setForegroundColor(fg);

    drawLock(2, top + (lineH - 6) / 2, nets[idx].auth == WIFI_AUTH_OPEN, fg);
    const char* nm = nets[idx].ssid.length() ? nets[idx].ssid.c_str() : "<hidden>";
    drawClipped(10, top + ascBig, nm, 134);
    drawBars(147, top + lineH - 2, nets[idx].rssi, fg);
  }
}

void viewDetail() {
  if (!netCount) { viewList(); return; }
  Net &n = nets[cursor];
  char right[16];
  snprintf(right, sizeof right, "%d/%d", cursor + 1, netCount);
  drawHeader("NETWORK", right);

  applyFont(F_BIG);
  const char* nm = n.ssid.length() ? n.ssid.c_str() : "<hidden>";
  int w = u8f.getUTF8Width(nm), y = listTop + ascBig;
  if (w <= 156) u8f.drawUTF8(2, y, nm);
  else {
    int off = (millis() / 60) % (w + 30);
    u8f.drawUTF8(2 - off, y, nm);
    u8f.drawUTF8(2 - off + w + 30, y, nm);
  }

  applyFont(F_SMALL);
  int ascS = u8f.getFontAscent(), lineS = ascS - u8f.getFontDescent() + 1;
  int y2 = listTop + lineH + ascS + 1;
  char buf[40];
  snprintf(buf, sizeof buf, "CH %d    %d dBm", n.ch, n.rssi);
  u8f.drawUTF8(2, y2, buf);
  u8f.drawUTF8(2, y2 + lineS, authName(n.auth));
  u8f.drawUTF8(2, y2 + 2 * lineS, n.bssid.c_str());

  int lv = constrain(map(n.rssi, -95, -40, 0, 158), 0, 158);
  spr.drawRect(0, 75, 160, 5, TFT_WHITE);
  spr.fillRect(1, 76, lv, 3, TFT_WHITE);
}

void viewChannels() {
  char right[16]; snprintf(right, sizeof right, "%d", netCount);
  drawHeader("CHANNELS", right);

  int cnt[15] = {0}, mx = 1;
  for (int i = 0; i < netCount; i++) {
    uint8_t c = nets[i].ch;
    if (c >= 1 && c <= 14) { cnt[c]++; if (cnt[c] > mx) mx = cnt[c]; }
  }
  const int bottom = 68, bw = 160 / 14;
  for (int c = 1; c <= 14; c++) {
    int x = (c - 1) * bw + 1;
    int h = cnt[c] * (bottom - listTop) / mx;
    if (h) spr.fillRect(x, bottom - h, bw - 2, h, TFT_WHITE);
    else   spr.drawPixel(x, bottom, TFT_WHITE);
    applyFont(F_TINY);
    char b[4]; snprintf(b, sizeof b, "%d", c);
    u8f.drawUTF8(x + (bw - 2 - u8f.getUTF8Width(b)) / 2, 78, b);
  }
  spr.drawFastHLine(0, bottom + 1, 160, TFT_WHITE);
}

void render() {
  spr.fillSprite(TFT_BLACK);
  if      (view == V_DETAIL) viewDetail();
  else if (view == V_CH)     viewChannels();
  else                       viewList();
  spr.pushSprite(0, 0);
}

// ---------------- scanning ----------------
void startScan() {
  WiFi.scanDelete();
  scanning = (WiFi.scanNetworks(true, true, PASSIVE_SCAN, 250) == WIFI_SCAN_RUNNING);
  tScan = millis(); needDraw = true;
}

void collect(int n) {
  netCount = 0;
  for (int i = 0; i < n; i++) {
    String s = WiFi.SSID(i);
    int8_t r = (int8_t)WiFi.RSSI(i);
    int dup = -1;
#if MERGE_SAME_SSID
    if (s.length()) for (int j = 0; j < netCount; j++) if (nets[j].ssid == s) { dup = j; break; }
#endif
    if (dup >= 0) {
      if (r > nets[dup].rssi) {
        nets[dup].rssi = r; nets[dup].ch = WiFi.channel(i);
        nets[dup].bssid = WiFi.BSSIDstr(i); nets[dup].auth = WiFi.encryptionType(i);
      }
      continue;
    }
    if (netCount >= MAX_NETS) break;
    nets[netCount].ssid = s;
    nets[netCount].bssid = WiFi.BSSIDstr(i);
    nets[netCount].rssi = r;
    nets[netCount].ch = WiFi.channel(i);
    nets[netCount].auth = WiFi.encryptionType(i);
    netCount++;
  }
  for (int i = 1; i < netCount; i++) {
    Net key = nets[i]; int j = i - 1;
    while (j >= 0 && nets[j].rssi < key.rssi) { nets[j + 1] = nets[j]; j--; }
    nets[j + 1] = key;
  }
  pages = (netCount + rowsPerPage - 1) / rowsPerPage; if (!pages) pages = 1;
  if (cursor >= netCount) cursor = 0;
  WiFi.scanDelete();
  needDraw = true;
  Serial.printf("Found %d networks\n", netCount);
}

// ---------------- buttons ----------------
Ev pollBtn(Btn &b) {
  bool now = digitalRead(b.pin);
  Ev e = EV_NONE;
  if (b.prev == HIGH && now == LOW) { b.tDown = millis(); b.longFired = false; delay(5); }
  if (now == LOW && !b.longFired && millis() - b.tDown > LONG_MS) { b.longFired = true; e = EV_LONG; }
  if (b.prev == LOW && now == HIGH && !b.longFired && millis() - b.tDown > 30) e = EV_SHORT;
  b.prev = now;
  return e;
}

void handleUI(Ev ea, Ev eb) {
  if (ea || eb) { tUser = millis(); needDraw = true; }
  if (eb == EV_LONG) { startScan(); return; }
  uint8_t n = netCount ? netCount : 1;
  switch (view) {
    case V_LIST:
      if (ea == EV_SHORT) cursor = (cursor + 1) % n;
      if (ea == EV_LONG && netCount) view = V_DETAIL;
      if (eb == EV_SHORT) view = V_CH;
      break;
    case V_DETAIL:
      if (ea == EV_SHORT) cursor = (cursor + 1) % n;
      if (ea == EV_LONG || eb == EV_SHORT) view = V_LIST;
      break;
    case V_CH:
      if (ea != EV_NONE || eb == EV_SHORT) view = V_LIST;
      break;
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(BTN_A, INPUT_PULLUP);
  pinMode(BTN_B, INPUT_PULLUP);

  tft.init();
  tft.setRotation(3);
  tft.fillScreen(TFT_BLACK);
  spr.createSprite(160, 80);
  u8f.begin(spr);

  applyFont(F_BIG);                 // set font + transparent mode + colors
  ascBig = u8f.getFontAscent();
  lineH  = ascBig - u8f.getFontDescent() + 1;
  headH  = ascBig - u8f.getFontDescent() + 3;
  listTop = headH + 1;
  rowsPerPage = (80 - listTop) / lineH;
  if (rowsPerPage < 1) rowsPerPage = 1;
  Serial.printf("Font line: %d px, rows on screen: %d\n", lineH, rowsPerPage);

  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  delay(100);

  render();
  startScan();
}

void loop() {
  handleUI(pollBtn(bA), pollBtn(bB));

  if (scanning) {
    int n = WiFi.scanComplete();
    if (n >= 0) { collect(n); scanning = false; }
    else if (n == WIFI_SCAN_FAILED) { scanning = false; tScan = millis(); needDraw = true; }
  }
  if (!scanning && millis() - tScan > SCAN_PERIOD_MS) startScan();

  if (AUTO_SCROLL_MS && view == V_LIST && netCount > rowsPerPage &&
      millis() - tUser > 8000 && millis() - tAuto > AUTO_SCROLL_MS) {
    cursor = (cursor + 1) % netCount; tAuto = millis(); needDraw = true;
  }

  bool tick = (scanning && millis() - tDraw > 400) || (view == V_DETAIL && millis() - tDraw > 60);
  if (needDraw || tick) { render(); needDraw = false; tDraw = millis(); }
}