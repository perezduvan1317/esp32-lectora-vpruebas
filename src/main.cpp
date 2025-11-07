#include <SPI.h>
#include <Adafruit_PN532.h>

// Pines SPI ESP32 (ajusta si usas otros)
#define PN532_SCK 18
#define PN532_MISO 19
#define PN532_MOSI 23
#define PN532_SS 5

Adafruit_PN532 nfc(PN532_SS);

void printHex(uint8_t *data, uint8_t len)
{
  for (uint8_t i = 0; i < len; i++)
  {
    if (data[i] < 0x10)
      Serial.print("0");
    Serial.print(data[i], HEX);
    if (i < len - 1)
      Serial.print(":");
  }
  Serial.println();
}

// Intento simple de parseo NDEF (solo para tipos comunes: Text (T) y URI (U))
// Busca TLV 0x03 (NDEF message), obtiene longitud, luego interpreta primer record.
void tryParseNDEF(uint8_t *page4toN, uint8_t pages)
{
  // Concatenar páginas leídas en buffer continuo
  uint8_t buf[pages * 4];
  for (uint8_t p = 0; p < pages; p++)
  {
    memcpy(buf + p * 4, page4toN + p * 4, 4);
  }

  // Buscar TLV 0x03
  int idx = -1;
  for (int i = 0; i < (int)sizeof(buf); i++)
  {
    if (buf[i] == 0x03)
    {
      idx = i;
      break;
    }
  }
  if (idx < 0)
  {
    Serial.println("No se encontró TLV NDEF (0x03) en las páginas leídas.");
    return;
  }
  if (idx + 1 >= (int)sizeof(buf))
  {
    Serial.println("TLV incompleto.");
    return;
  }
  uint8_t len = buf[idx + 1];
  if (len == 0)
  {
    Serial.println("NDEF con longitud 0.");
    return;
  }
  if (idx + 2 + len > (int)sizeof(buf))
  {
    Serial.println("NDEF truncado (no hay suficientes páginas leídas).");
    return;
  }

  uint8_t *ndef = buf + idx + 2;

  // Primer byte de record: flags
  uint8_t flags = ndef[0];
  uint8_t tnf = flags & 0x07;
  bool sr = flags & 0x10; // short record
  uint8_t typeLen = ndef[1];
  uint32_t payloadLen = 0;
  uint8_t offset = 2;
  if (sr)
  {
    payloadLen = ndef[offset];
    offset += 1;
  }
  else
  {
    // 4 bytes payload length (no support completo aquí)
    payloadLen = ((uint32_t)ndef[offset] << 24) | ((uint32_t)ndef[offset + 1] << 16) | ((uint32_t)ndef[offset + 2] << 8) | ((uint32_t)ndef[offset + 3]);
    offset += 4;
  }
  uint8_t idLen = 0;
  if (flags & 0x08)
  { // IL
    idLen = ndef[offset];
    offset += 1;
  }
  uint8_t *typeField = ndef + offset;
  offset += typeLen;
  uint8_t *idField = nullptr;
  if (idLen)
  {
    idField = ndef + offset;
    offset += idLen;
  }
  uint8_t *payload = ndef + offset;

  Serial.print("NDEF TNF: ");
  Serial.println(tnf);
  Serial.print("Type: ");
  for (uint8_t i = 0; i < typeLen; i++)
  {
    Serial.write(typeField[i]);
  }
  Serial.println();

  // Caso well-known text (T) = 'T' (0x54)
  if (typeLen == 1 && typeField[0] == 'T')
  {
    // payload first byte: status byte (lang length + encoding)
    uint8_t status = payload[0];
    uint8_t langlen = status & 0x3F;
    const char *text = (const char *)(payload + 1 + langlen);
    Serial.print("NDEF Text: ");
    for (uint32_t i = 1 + langlen; i < payloadLen; i++)
      Serial.write(payload[i]);
    Serial.println();
    return;
  }
  // Caso URI record (U) = 'U' (0x55)
  if (typeLen == 1 && typeField[0] == 'U')
  {
    uint8_t idCode = payload[0];
    const char *prefix = ""; // usar código para prefijos (simplificamos)
    // tabla corta de prefijos según NDEF URI identifier code
    switch (idCode)
    {
    case 0x00:
      prefix = "";
      break;
    case 0x01:
      prefix = "http://www.";
      break;
    case 0x02:
      prefix = "https://www.";
      break;
    case 0x03:
      prefix = "http://";
      break;
    case 0x04:
      prefix = "https://";
      break;
    // ... otros códigos podrían añadirse
    default:
      prefix = "";
      break;
    }
    Serial.print("NDEF URI: ");
    Serial.print(prefix);
    for (uint32_t i = 1; i < payloadLen; i++)
      Serial.write(payload[i]);
    Serial.println();
    return;
  }

  Serial.println("NDEF encontrado pero tipo no manejado por este parser simple.");
}

void setup()
{
  Serial.begin(115200);
  while (!Serial)
    delay(10);
  Serial.println("Iniciando Lector BlueBuilding");

  SPI.begin(PN532_SCK, PN532_MISO, PN532_MOSI, PN532_SS);
  nfc.begin();

  uint32_t versiondata = nfc.getFirmwareVersion();
  if (!versiondata)
  {
    Serial.print("No se encontró el PN532. Verifica las conexiones.");
    while (1)
      ;
  }
  Serial.print("Chip PN532 encontrado");
  Serial.println((versiondata >> 24) & 0xFF, HEX);
  Serial.print("Firmware ver. ");
  Serial.print((versiondata >> 16) & 0xFF, DEC);
  Serial.print('.');
  Serial.println((versiondata >> 8) & 0xFF, DEC);

  nfc.SAMConfig();
  Serial.println("PN532 listo. Esperando tags...");
}

void loop()
{
  boolean success;
  uint8_t uid[7];
  uint8_t uidLength;

  // Espera 1 segundo por un target ISO14443A
  success = nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLength, 1000);

  if (!success)
  {
    delay(200);
    return;
  }
  
  Serial.println("----- TAG DETECTADO -----");
  Serial.print("UID: ");
  printHex(uid, uidLength);

  // 1) Intentar NTAG2xx (leer páginas desde la página 4 - contenedor NDEF empieza normalmente en 4)
  uint8_t pageBuf[4];
  bool ntagDetected = false;
  if (nfc.ntag2xx_ReadPage(4, pageBuf))
  {
    // Ver si en la página 4 aparece TLV 0x03 cerca (simplificación)
    for (int i = 0; i < 4; i++)
    {
      if (pageBuf[i] == 0x00)
        continue;
      if (pageBuf[i] == 0x03)
      {
        ntagDetected = true;
        break;
      }
      if (pageBuf[i] == 0xE1)
      {                      // CC (Capability Container) típicamente 0xE1 0x10 ...
        ntagDetected = true; // heurística
        break;
      }
    }
  }

  if (ntagDetected)
  {
    Serial.println("Posible NTAG/NTAG2xx detectado. Leyendo páginas 4..11 (para NDEF)...");
    const uint8_t pagesToRead = 8; // páginas 4..11 -> 8 páginas -> 32 bytes
    uint8_t allPages[pagesToRead * 4];
    for (uint8_t p = 0; p < pagesToRead; p++)
    {
      if (!nfc.ntag2xx_ReadPage(4 + p, allPages + p * 4))
      {
        Serial.print("Fallo al leer página ");
        Serial.println(4 + p);
        break;
      }
    }
    // Intentamos parsear NDEF con el bloque de páginas leídas
    tryParseNDEF(allPages, pagesToRead);
    Serial.println("Fin intento NTAG.");
    delay(300);
    return;
  }

  // 2) Intentar MIFARE Classic (autenticación con llave por defecto 6 bytes 0xFF)
  Serial.println("Intentando tratar como MIFARE Classic...");
  uint8_t blockBuffer[16];
  uint8_t keyA[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  bool anyRead = false;

  // La librería Adafruit requiere uid y longitud para autenticar
  for (uint8_t block = 0; block < 4; block++)
  { // intentamos leer los primeros 4 bloques (sector 0)
    if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, block, 0, keyA))
    {
      if (nfc.mifareclassic_ReadDataBlock(block, blockBuffer))
      {
        Serial.print("Bloque ");
        Serial.print(block);
        Serial.print(": ");
        for (uint8_t i = 0; i < 16; i++)
        {
          if (blockBuffer[i] < 0x10)
            Serial.print("0");
          Serial.print(blockBuffer[i], HEX);
          if (i < 15)
            Serial.print(" ");
        }
        Serial.println();
        anyRead = true;
      }
    }
    else
    {
      Serial.print("No autenticado en bloque ");
      Serial.println(block);
    }
  }

  if (!anyRead)
  {
    Serial.println("No se pudieron leer bloques MIFARE Classic con llave por defecto. El tag puede ser otro tipo o protegido.");
  }
  else
  {
    Serial.println("Fin intento MIFARE Classic.");
  }

  // 3) Nota sobre teléfonos
  Serial.println("Nota: si el dispositivo era un celular, puede que aparezca como UID pero no entregue NDEF a menos que una app en el teléfono esté emulando un NDEF (HCE) o exponiendo datos).");
  Serial.println("-------------------------");
  delay(500);
}
