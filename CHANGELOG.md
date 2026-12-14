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