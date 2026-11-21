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

#define LPAN_TX_CAP          (-5)          // dBm cap while lpan is active
#define LPAN_CHECK_MILLIS    30000UL       // how often the time window is checked
#define LPAN_MIN_VALID_TIME  1735689600UL  // 2025-01-01: clock not set before this, lpan stays idle

// RXEN is driven by RadioLib unless the LNA is configured off or lpan is active
void PromicroBoard::applyLna() {
  if (fem_lna_enabled && !lpan_active) {
    radio.setRfSwitchPins(SX128X_RXEN, SX128X_TXEN);
    if (radio_driver.isInRecvMode()) digitalWrite(SX128X_RXEN, HIGH);  // apply now, not at next RX
  } else {
    // RadioLib stops touching RXEN, so it stays low through RX and TX
    radio.setRfSwitchPins(RADIOLIB_NC, SX128X_TXEN);
    digitalWrite(SX128X_RXEN, LOW);
  }
}

bool PromicroBoard::setLoRaFemLnaEnabled(bool enable) {
  fem_lna_enabled = enable;
  applyLna();
  return true;
}

// Applies the lpan overrides, or restores the configured (stored) values when inactive
void PromicroBoard::applyRadioOverrides() {
  char val[8];
  int tx = LORA_TX_POWER;
  bool boost = false;
  if (_prefs) {
    if (_prefs->getByKey("tx", val, sizeof(val) - 1)) tx = atoi(val);
    if (_prefs->getByKey("rxgain", val, sizeof(val) - 1)) boost = atoi(val) != 0;
  }
  if (lpan_active) {
    if (tx > LPAN_TX_CAP) tx = LPAN_TX_CAP;
    boost = false;
  }
  radio_driver.setRxBoostedGainMode(boost);  // puts the radio in standby, then restarts RX
  radio_driver.setTxPower(tx);
  applyLna();
}

bool PromicroBoard::lpanInWindow(uint32_t& hour_out) {
  uint32_t now = rtc_clock.getCurrentTime();
  if (now < LPAN_MIN_VALID_TIME) return false;  // clock not set
  int32_t local_hour = (int32_t)((now / 3600UL) % 24) + lpan_tz;
  hour_out = (uint32_t)((local_hour % 24 + 24) % 24);
  if (lpan_start == lpan_end) return false;  // empty window
  if (lpan_start < lpan_end) return hour_out >= lpan_start && hour_out < lpan_end;
  return hour_out >= lpan_start || hour_out < lpan_end;  // window wraps past midnight
}

void PromicroBoard::loop() {
  if ((int32_t)(millis() - lpan_next_check) < 0) return;
  lpan_next_check = millis() + LPAN_CHECK_MILLIS;

  uint32_t hour;
  bool want = lpan_enabled && lpanInWindow(hour);
  if (want == lpan_active) return;

  // Changing the gain mode puts the radio in standby, which would abort a transmission
  if (!radio_driver.isInRecvMode()) {
    lpan_next_check = millis() + 1000;  // try again shortly
    return;
  }
  lpan_active = want;
  applyRadioOverrides();
}

void PromicroBoard::saveLpan() {
  if (!_prefs) return;
  char val[24];
  sprintf(val, "%d,%d,%d,%d", lpan_enabled ? 1 : 0, lpan_start, lpan_end, lpan_tz);
  _prefs->setByKey("lpan", val);
}

void PromicroBoard::formatLpan(char* reply) {
  uint32_t hour = 0;
  bool clock_ok = rtc_clock.getCurrentTime() >= LPAN_MIN_VALID_TIME;
  lpanInWindow(hour);
  sprintf(reply, "> %s, %d-%dh, UTC%+d, %s", lpan_enabled ? "on" : "off", lpan_start, lpan_end, lpan_tz,
          !clock_ok ? "clock not set" : (lpan_active ? "active" : "inactive"));
}

void PromicroBoard::attachDynamicPrefs(KeyValueStore* prefs) {
  _prefs = prefs;

  // E28-specific key: "fem_rxgain" is owned by the common radio prefs, which default to 0 (off)
  char val[24] = { 0 };
  _prefs->getByKey("e28_lna", val, sizeof(val) - 1);
  setLoRaFemLnaEnabled(strcmp(val, "0") != 0);  // default on when unset

  val[0] = 0;
  if (_prefs->getByKey("lpan", val, sizeof(val) - 1)) {
    int en = 0, s = 0, e = 6, tz = 0;
    if (sscanf(val, "%d,%d,%d,%d", &en, &s, &e, &tz) >= 3) {
      lpan_enabled = en != 0;
      lpan_start = constrain(s, 0, 23);
      lpan_end = constrain(e, 0, 23);
      lpan_tz = constrain(tz, -12, 14);
    }
  }
  lpan_next_check = millis();  // evaluate on the next loop pass
}

bool PromicroBoard::handleCommand(const char* command, uint32_t sender_timestamp, char* reply) {
  if (strcmp(command, "get radio.fem.rxgain") == 0) {
    sprintf(reply, "> %s%s", isLoRaFemLnaEnabled() ? "on" : "off", lpan_active ? " (off: lpan active)" : "");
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
    if (_prefs) _prefs->setByKey("e28_lna", on ? "1" : "0");
    strcpy(reply, on ? "OK - LoRa FEM RX gain on" : "OK - LoRa FEM RX gain off");
    return true;
  }

  // Low power at night: "set lpan on|off" or "set lpan <start>,<end>[,<utc offset>]"
  if (strcmp(command, "get lpan") == 0) {
    formatLpan(reply);
    return true;
  }
  if (memcmp(command, "set lpan ", 9) == 0) {
    const char* arg = &command[9];
    if (strcmp(arg, "on") == 0 || strcmp(arg, "off") == 0) {
      lpan_enabled = strcmp(arg, "on") == 0;
    } else {
      int s, e, tz = lpan_tz;
      int n = sscanf(arg, "%d,%d,%d", &s, &e, &tz);
      if (n < 2 || s < 0 || s > 23 || e < 0 || e > 23 || tz < -12 || tz > 14) {
        strcpy(reply, "Error: use on|off or <start>,<end>[,<utc offset>] (hours 0-23)");
        return true;
      }
      lpan_start = s;
      lpan_end = e;
      lpan_tz = tz;
    }
    saveLpan();
    lpan_next_check = millis();  // re-evaluate now
    loop();
    formatLpan(reply);
    return true;
  }
  return false;  // not handled
}
