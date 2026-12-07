//Данный файл User_Setup.h для IPS TFT дисплей 0,96 80160 ST7735S, SPI-модуль для Arduino

#define ST7735_DRIVER      // Определяем драйвер ST7735

#define TFT_WIDTH  80      // Ширина вашего дисплея
#define TFT_HEIGHT 160    // Высота вашего дисплея

// Для дисплеев 0.96" 80x160 обычно используется этот тип "таблицы"
//#define ST7735_GREENTAB160x80
#define ST7735_REDTAB160x80

// Если экран будет отображать инвертированные цвета, раскомментируйте строку ниже:
#define TFT_INVERSION_ON

// Библиотеки


// Пины MOSI и SCK для ESP32 обычно определяются автоматически,
// но можно указать их явно:
#define TFT_CS   5
#define TFT_DC   17
#define TFT_RST  16
#define TFT_MOSI 23
#define TFT_SCLK 18
#define SPI_FREQUENCY  20000000
#define SPI_READ_FREQUENCY  20000000

#define LOAD_GLCD
#define LOAD_FONT2
#define LOAD_FONT4
#define LOAD_GFXFF
#define SMOOTH_FONT
