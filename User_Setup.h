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
// Пины под экран TFT 
#define TFT_CS   5
#define TFT_DC   17
#define TFT_RST  16
#define TFT_MOSI 23
#define TFT_SCLK 18
#define TFT_MISO -1 
#define SPI_FREQUENCY  20000000
#define SPI_READ_FREQUENCY  20000000

#define LOAD_GLCD
#define LOAD_FONT2
#define LOAD_FONT4
#define LOAD_GFXFF
#define SMOOTH_FONT

//Пины под CC1101 радиомодуль
#define CC1101_SCK  14
#define CC1101_MISO 27
#define CC1101_MOSI 13
#define CC1101_CSN  15
#define CC1101_GDO0 4
#define CC1101_GDO2 2

//Пины под EC11 энкодер 
#define ENC_CLK 32
#define ENC_DT  33
#define ENC_SW  25
