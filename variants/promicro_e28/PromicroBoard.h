#pragma once

#include <MeshCore.h>
#include <Arduino.h>
#include <helpers/NRF52Board.h>

#define  PIN_VBAT_READ 17
#define  ADC_MULTIPLIER   (1.815f) // dependent on voltage divider resistors. TODO: more accurate battery tracking

class PromicroBoard : public NRF52BoardDCDC {
protected:
  uint8_t btn_prev_state;
  float adc_mult = ADC_MULTIPLIER;
  KeyValueStore* _prefs = NULL;
  bool fem_lna_enabled = true;

  // "Low power at night": between lpan_start and lpan_end (local hour = UTC + lpan_tz)
  // the LNA and RX boosted gain are forced off and TX power is capped at LPAN_TX_CAP.
  bool lpan_enabled = false;
  uint8_t lpan_start = 0, lpan_end = 6;
  int8_t lpan_tz = 0;
  bool lpan_active = false;
  uint32_t lpan_next_check = 0;

  void applyLna();
  void applyRadioOverrides();
  bool lpanInWindow(uint32_t& hour_out);
  void saveLpan();
  void formatLpan(char* reply);

public:
  PromicroBoard() : NRF52Board("ProMicro_OTA") {}
  void begin();
  void loop() override;

  // Experimental: switch the E28 front-end LNA (RXEN) off to save ~9.5 mA in RX,
  // at the cost of RX sensitivity. CLI: get/set radio.fem.rxgain on|off (persisted).
  bool setLoRaFemLnaEnabled(bool enable);
  bool isLoRaFemLnaEnabled() const { return fem_lna_enabled; }
  void attachDynamicPrefs(KeyValueStore* prefs);
  bool handleCommand(const char* command, uint32_t sender_timestamp, char* reply) override;

  #define BATTERY_SAMPLES 8

  uint16_t getBattMilliVolts() override {
    analogReadResolution(12);

    uint32_t raw = 0;
    for (int i = 0; i < BATTERY_SAMPLES; i++) {
      raw += analogRead(PIN_VBAT_READ);
    }
    raw = raw / BATTERY_SAMPLES;
    return (adc_mult * raw);
  }

  bool setAdcMultiplier(float multiplier) override {
    if (multiplier == 0.0f) {
      adc_mult = ADC_MULTIPLIER;}
    else {
      adc_mult = multiplier;
    }
    return true;
  }
  float getAdcMultiplier() const override {
    if (adc_mult == 0.0f) {
      return ADC_MULTIPLIER;
    } else {
      return adc_mult;
    }
  }

  const char* getManufacturerName() const override {
    return "ProMicro E28";
  }

  int buttonStateChanged() {
    #ifdef BUTTON_PIN
      uint8_t v = digitalRead(BUTTON_PIN);
      if (v != btn_prev_state) {
        btn_prev_state = v;
        return (v == LOW) ? 1 : -1;
      }
    #endif
      return 0;
  }
};
