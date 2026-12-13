# v1.9.1 (2026-12-13)

Добавлено
#BLE Spam: новый тип "BT Names" — имитация реальных устройств Xiaomi/Redmi с полным набором AD структур (Flags + Complete Local Name + TX Power)
#BLE Spam: тип "All" теперь корректно выбирает случайный тип (0-4) вместо пустого advertising
#BLE Spam: рандомизация MAC-адреса перед каждым запуском (как в Marauder) — обход кэширования на телефонах
#BLE Scan: исправлена длительность — NimBLE 2.x требует миллисекунды, а не секунды
#BLE Scan: увеличена длительность по умолчанию с 5 до 10 секунд

Изменено
#BLE Spam menu: добавлен пункт "BT Names" (позиция 4), "All" перемещён в позицию 5
#BLE Spam: Flipper payload теперь точная копия эталона Marauder (31 байт с рандомным именем)
#BLE Spam: Google Fast Pair payload проверен на соответствие эталону — совпадает
#BLE Spam: Samsung payload проверен — совпадает с Marauder
#BLE Scan: логирование результата инициализации NimBLEDevice::init()
#BLE: добавлен WiFi.mode(WIFI_OFF) перед инициализацией BT (конфликт радио)

Исправлено
#BLE Scan: скан теперь находит устройства (было 0 из-за неверной единицы измерения времени)
#BLE Spam: "All" больше не отправляет пустой advertising
#BLE Spam: MAC-адрес больше не фиксированный — каждый запуск новый случайный

## Технические детали
- NimBLE-Arduino 2.6.0: start() принимает мс, не секунды
- BLE_OWN_ADDR_RANDOM + setOwnAddr() для рандомизации MAC
- BT Names payload: Flags (0x06) + Complete Local Name (0x09) + TX Power (0x0A)
- 12 имён устройств: Mi True Wireless, Redmi Buds 4, Mi Band 7, Xiaomi Smart Band, POCO Phone, Redmi Note 12, Mi Tablet 11, Xiaomi Router, Mi Smart Watch, Redmi Pad SE, Mi Speaker, Xiaxi Vacuum
- Компиляция: 1068953 байт (81% flash)
- Прошивка: успешна на /dev/ttyUSB0

## Ограничения
- "BT Names" виден в системном списке Bluetooth на Android (настройки → Bluetooth → Доступные устройства)
- Apple-паттерны (Find My, неизвестное аксессуаро) работают только на iOS — на Android баннеров не будет
- Google Fast Pair требует полного протокола с account key — пассивный advertiser не вызывает попап настройки
- Samsung payload для Galaxy Watch, на Redmi не сработает

## Файлы
- Скетч: `MARADER.ino`
- На диске F: `ShareF/MARADER/MARADER.ino`

## Как компилировать/прошивать
```bash
arduino-cli compile --fqbn esp32:esp32:esp32 --config-file /home/maxork/.arduinoIDE/arduino-cli.yaml --build-property "build.extra_flags=-Wl,--allow-multiple-definition" /home/maxork/Arduino/MARADER
arduino-cli upload --fqbn esp32:esp32:esp32 --config-file /home/maxork/.arduinoIDE/arduino-cli.yaml --port /dev/ttyUSB0 /home/maxork/Arduino/MARADER
```
