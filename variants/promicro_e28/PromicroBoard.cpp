#include <Arduino.h>
#include <Wire.h>

#include "PromicroBoard.h"
#include "target.h"

extern RADIO_CLASS radio;  // defined in target.cpp

void PromicroBoard::begin() {
    #ifdef PROMICRO_USEDCDC
      NRF52BoardDCDC::begin();  // enables the nRF52 DC/DC regulator, board must have regulator fitted
    #else
      NRF52Board::begin();
    #endif

    btn_prev_state = HIGH;
  
    pinMode(PIN_VBAT_READ, INPUT);

    #ifdef BUTTON_PIN
      pinMode(BUTTON_PIN, INPUT_PULLUP);
    #endif

    #if defined(PIN_BOARD_SDA) && defined(PIN_BOARD_SCL)
      Wire.setPins(PIN_BOARD_SDA, PIN_BOARD_SCL);
    #endif
    
    Wire.begin();

    pinMode(EXT_VCC_EN, OUTPUT);
    digitalWrite(EXT_VCC_EN, HIGH);
    delay(10);   // give module some time to power up
}

bool PromicroBoard::setLoRaFemLnaEnabled(bool enable) {
  fem_lna_enabled = enable;
  if (enable) {
    // RadioLib drives RXEN high in RX and low in TX again
    radio.setRfSwitchPins(SX128X_RXEN, SX128X_TXEN);
    if (radio_driver.isInRecvMode()) digitalWrite(SX128X_RXEN, HIGH);  // apply now, not at next RX
  } else {
    // RadioLib stops touching RXEN, so it stays low through RX and TX
    radio.setRfSwitchPins(RADIOLIB_NC, SX128X_TXEN);
    digitalWrite(SX128X_RXEN, LOW);
  }
  return true;
}

void PromicroBoard::attachDynamicPrefs(KeyValueStore* prefs) {
  _prefs = prefs;

  char fem_rxgain[8] = { 0 };
  _prefs->getByKey("fem_rxgain", fem_rxgain, 7);
  setLoRaFemLnaEnabled(strcmp(fem_rxgain, "0") != 0);  // default on when unset
}

bool PromicroBoard::handleCommand(const char* command, uint32_t sender_timestamp, char* reply) {
  if (strcmp(command, "get radio.fem.rxgain") == 0) {
    sprintf(reply, "> %s", isLoRaFemLnaEnabled() ? "on" : "off");
    return true;
  }
  if (memcmp(command, "set radio.fem.rxgain ", 21) == 0) {
    bool on;
    if (strcmp(&command[21], "on") == 0) {
      on = true;
    } else if (strcmp(&command[21], "off") == 0) {
      on = false;
    } else {
      strcpy(reply, "Error: state must be on or off");
      return true;
    }
    setLoRaFemLnaEnabled(on);
    if (_prefs) _prefs->setByKey("fem_rxgain", on ? "1" : "0");
    strcpy(reply, on ? "OK - LoRa FEM RX gain on" : "OK - LoRa FEM RX gain off");
    return true;
  }
  return false;  // not handled
}