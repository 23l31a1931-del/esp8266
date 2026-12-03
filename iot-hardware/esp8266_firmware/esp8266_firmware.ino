/*
 * Intelligent Industrial IoT Threat Detection & Condition Monitoring
 * ESP8266 NodeMCU firmware port of the supplied ESP32 project.
 *
 * Hardware pin map (NodeMCU labels):
 *   Flame sensor DO  -> D1 (GPIO5), active LOW by default
 *   SW-420 DO        -> D2 (GPIO4)
 *   Active buzzer    -> D5 (GPIO14)
 *   RGB LED R        -> D6 (GPIO12)
 *   RGB LED G        -> D7 (GPIO13)
 *   RGB LED B        -> D0 (GPIO16; digital only)
 *   ACS712 OUT       -> A0 (through a suitable voltage divider if required)
 *
 * Libraries: ESP8266 board package, ArduinoJson 6.x.
 * Select: NodeMCU 1.0 (ESP-12E Module).
 */

#include <ESP8266WiFi.h>
#include <WiFiClientSecureBearSSL.h>
#include <ESP8266WebServer.h>
#include <ESP8266HTTPClient.h>
#include <ArduinoJson.h>

#define ENABLE_MQTT false
#if ENABLE_MQTT
#include <PubSubClient.h>
#endif

// ---------------- Pin definitions ----------------
const uint8_t PIN_FLAME_DO        = D1;
const uint8_t PIN_VIBRATION_SW420 = D2;
const uint8_t PIN_BUZZER          = D5;
const uint8_t PIN_RGB_RED         = D6;
const uint8_t PIN_RGB_GREEN       = D7;
const uint8_t PIN_RGB_BLUE        = D0;
const uint8_t PIN_CURRENT_ANALOG  = A0;

const bool FLAME_ACTIVE_LOW   = true;
const bool BUZZER_ACTIVE_HIGH = true;
const bool RGB_COMMON_ANODE   = false;

// ---------------- Wi-Fi and backend ----------------
// Replace these with your Wi-Fi credentials. Use a 2.4 GHz network.
const char* WIFI_SSID     = "Nothing Phone (3a)_2505";
const char* WIFI_PASSWORD = "praveen DSP";
const char* TELEMETRY_URL = "https://esp8266-x3ba.onrender.com/api/telemetry";
const char* NODE_ID       = "NODE_ESP8266_01";

// ---------------- ACS712 calibration ----------------
// ACS712 sensitivity: 5A=0.185, 20A=0.100, 30A=0.066 volts/amp.
const float ACS712_SENSITIVITY_V_PER_A = 0.185f; // Change for your ACS712 model.
// Set to the actual A0 full-scale voltage for your particular NodeMCU board.
// Most NodeMCU development boards scale A0 for about 0-3.3V; bare ESP8266 ADC is 0-1.0V.
const float A0_FULL_SCALE_VOLTS = 3.30f;
// If a divider is fitted between ACS712 OUT and A0, set its inverse ratio here.
// Example: divider output is 2/3 of sensor output => scale = 1.5.
const float CURRENT_DIVIDER_SCALE = 1.5f;
float acsZeroVoltage = 1.65f;

// ---------------- Alarm thresholds ----------------
int vibWarnThreshold = 15;       // vibration pulses per second
int vibCritThreshold = 40;
float currentWarnThreshold = 2.5f;
float currentCritThreshold = 3.5f;

ESP8266WebServer localWebServer(80);
WiFiClient espClient;
#if ENABLE_MQTT
const char* MQTT_BROKER = "192.168.1.100";
const int MQTT_PORT = 1883;
const char* MQTT_CLIENT_ID = "ESP8266_Sensor_Node_01";
const char* TOPIC_TELEMETRY = "factory/iiot/node_01/telemetry";
const char* TOPIC_CONTROL = "factory/iiot/node_01/control";
PubSubClient mqttClient(espClient);
#endif

volatile unsigned long vibPulseCounter = 0;
volatile unsigned long lastVibIsrMicros = 0;

bool latestFlameDetected = false;
bool latestVibDetected = false;
unsigned long latestVibPulses = 0;
float latestCurrentAmps = 0.0f;

bool buzzerMuted = false;
bool buzzerManualForce = false;
bool buzzerTestActive = false;
unsigned long buzzerTestUntilMs = 0;
bool buzzerOutputState = false;
String alarmReason = "Standby";

unsigned long lastTelemetryMs = 0;
unsigned long lastWiFiRetryMs = 0;
unsigned long lastBuzzerTickMs = 0;
bool beepPhase = false;
unsigned long packetSequence = 0;
bool webServerStarted = false;

const unsigned long TELEMETRY_INTERVAL_MS = 1000;
const unsigned long WIFI_RETRY_INTERVAL_MS = 10000;

// ---------------- Embedded dashboard ----------------
const char LOCAL_HTML_PAGE[] PROGMEM = R"rawliteral(
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Industrial IoT Sensor Monitor</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,Arial,sans-serif}
body{background:#060b16;color:#e2e8f0;padding:18px;max-width:920px;margin:auto}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px;padding-bottom:14px;border-bottom:1px solid #1e293b;margin-bottom:18px}
h1{font-size:1.2rem;color:#fff}.sub{font-size:.78rem;color:#94a3b8;margin-top:3px}
.pill{padding:5px 11px;border-radius:999px;font-size:.75rem;background:#0f172a;border:1px solid #334155;color:#38bdf8;height:max-content}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:18px}
.card,.panel{background:#0f172a;border:1px solid #1e293b;border-radius:12px;padding:15px}
.label{font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;color:#94a3b8}
.val{font-size:1.7rem;font-weight:800;margin:8px 0 4px;font-family:monospace}
.status{font-size:.78rem;font-weight:600}.ok{color:#34d399}.warn{color:#fbbf24}.crit{color:#f87171}
.panel{margin-bottom:16px}.panel h2{font-size:.9rem;color:#cbd5e1;margin-bottom:12px}
.btns{display:flex;flex-wrap:wrap;gap:10px}button{border:1px solid #334155;background:#1e293b;color:#fff;padding:9px 14px;border-radius:8px;font-weight:600;cursor:pointer}
.btn-test{background:#0284c7}.btn-on{background:#dc2626}.btn-mute{background:#d97706}.btn-reset{background:#059669}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;font-size:.8rem;color:#94a3b8}.meta b{color:#e2e8f0;font-family:monospace}
</style></head><body>
<header><div><h1>Industrial IoT Sensor &amp; Alarm Monitor</h1><div class="sub">Flame + SW-420 Vibration + ACS712 Current + Buzzer</div></div><div class="pill" id="live-pill">Connecting...</div></header>
<div class="grid">
<div class="card"><div class="label">Flame Sensor</div><div class="val ok" id="f-val">CLEAR</div><div class="status ok" id="f-state">No Flame Detected</div></div>
<div class="card"><div class="label">Vibration</div><div class="val" id="v-val">0 pps</div><div class="status ok" id="v-state">IDLE</div></div>
<div class="card"><div class="label">Current (ACS712)</div><div class="val" id="c-val">0.00 A</div><div class="status ok" id="c-state">Normal</div></div>
<div class="card"><div class="label">Active Buzzer</div><div class="val ok" id="b-val">STANDBY</div><div class="status ok" id="b-reason">Standby</div></div>
</div>
<div class="panel"><h2>Buzzer &amp; Alarm Controls</h2><div class="btns">
<button class="btn-test" onclick="sendCmd('BUZZER_TEST')">Test Buzzer (1.5s)</button>
<button class="btn-on" onclick="sendCmd('BUZZER_ON')">Force Alarm ON</button>
<button class="btn-mute" onclick="sendCmd('BUZZER_MUTE')">Mute Buzzer</button>
<button class="btn-reset" onclick="sendCmd('RESET_ALARM')">Unmute / Reset</button>
</div></div>
<div class="panel"><h2>Node &amp; Wi-Fi Details</h2><div class="meta">
<div>Node ID: <b id="m-node">--</b></div><div>Local IP: <b id="m-ip">--</b></div>
<div>Wi-Fi RSSI: <b id="m-rssi">-- dBm</b></div><div>Uptime: <b id="m-up">0s</b></div><div>Packets: <b id="m-seq">0</b></div>
</div></div>
<script>
async function refreshStatus(){try{const r=await fetch('/api/status');const d=await r.json();document.getElementById('live-pill').textContent='ESP8266 Live (1Hz)';
const fv=document.getElementById('f-val'),fs=document.getElementById('f-state');if(d.flameDetected){fv.textContent='FIRE!';fv.className='val crit';fs.textContent='FLAME DETECTED!';fs.className='status crit'}else{fv.textContent='CLEAR';fv.className='val ok';fs.textContent='No Flame Detected';fs.className='status ok'}
document.getElementById('v-val').textContent=d.vibrationPulses+' pps';const vs=document.getElementById('v-state');vs.textContent=d.vibrationPulses>=40?'CRITICAL SHOCK':(d.vibrationDetected?'VIBRATING':'IDLE');vs.className='status '+(d.vibrationPulses>=40?'crit':(d.vibrationDetected?'warn':'ok'));
document.getElementById('c-val').textContent=Number(d.current).toFixed(2)+' A';const cs=document.getElementById('c-state');cs.textContent=d.current>=3.5?'OVERCURRENT!':(d.current>=2.5?'Elevated':'Normal');cs.className='status '+(d.current>=3.5?'crit':(d.current>=2.5?'warn':'ok'));
const bv=document.getElementById('b-val');bv.textContent=d.buzzerMuted?'MUTED':(d.buzzerActive?'SOUNDING':'STANDBY');bv.className='val '+(d.buzzerActive?'crit':(d.buzzerMuted?'warn':'ok'));document.getElementById('b-reason').textContent=d.alarmReason||'Standby';
document.getElementById('m-node').textContent=d.node_id;document.getElementById('m-ip').textContent=d.ip;document.getElementById('m-rssi').textContent=d.rssi+' dBm';document.getElementById('m-up').textContent=d.uptimeSec+'s';document.getElementById('m-seq').textContent=d.seq;
}catch(e){document.getElementById('live-pill').textContent='Reconnecting...'}}
async function sendCmd(c){try{await fetch('/api/cmd?c='+encodeURIComponent(c),{method:'POST'});refreshStatus()}catch(e){}}
setInterval(refreshStatus,1000);refreshStatus();
</script></body></html>
)rawliteral";

// ---------------- Interrupt and output helpers ----------------
void ICACHE_RAM_ATTR onVibrationPulse() {
  unsigned long nowMicros = micros();
  if (nowMicros - lastVibIsrMicros >= 2000) {
    vibPulseCounter++;
    lastVibIsrMicros = nowMicros;
  }
}

void setRgbColor(bool r, bool g, bool b) {
  digitalWrite(PIN_RGB_RED,   RGB_COMMON_ANODE ? (r ? LOW : HIGH) : (r ? HIGH : LOW));
  digitalWrite(PIN_RGB_GREEN, RGB_COMMON_ANODE ? (g ? LOW : HIGH) : (g ? HIGH : LOW));
  digitalWrite(PIN_RGB_BLUE,  RGB_COMMON_ANODE ? (b ? LOW : HIGH) : (b ? HIGH : LOW));
}

void updateRgbStatusLed(bool alertActive) {
  if (alertActive) setRgbColor(true, false, false);
  else if (WiFi.status() != WL_CONNECTED) setRgbColor(false, false, true);
  else setRgbColor(false, true, false);
}

void writeBuzzerPin(bool on) {
  buzzerOutputState = on;
  digitalWrite(PIN_BUZZER, BUZZER_ACTIVE_HIGH ? (on ? HIGH : LOW) : (on ? LOW : HIGH));
}

void updateBuzzerPattern(bool criticalAlarm, bool warningAlarm) {
  unsigned long now = millis();
  if (buzzerTestActive) {
    if (now < buzzerTestUntilMs) { writeBuzzerPin(true); alarmReason = "Manual Buzzer Test"; return; }
    buzzerTestActive = false;
  }
  if (buzzerMuted) { writeBuzzerPin(false); return; }
  if (buzzerManualForce) { writeBuzzerPin(true); alarmReason = "Manual Operator Override"; return; }
  if (criticalAlarm || warningAlarm) {
    unsigned long interval = criticalAlarm ? (beepPhase ? 150 : 100) : (beepPhase ? 200 : 1000);
    if (now - lastBuzzerTickMs >= interval) {
      lastBuzzerTickMs = now;
      beepPhase = !beepPhase;
      writeBuzzerPin(beepPhase);
    }
  } else {
    beepPhase = false;
    writeBuzzerPin(false);
    alarmReason = "Standby";
  }
}

void applyCommand(const char* cmd) {
  if (!cmd || !strlen(cmd)) return;
  if (!strcmp(cmd, "BUZZER_MUTE")) {
    buzzerMuted = true; buzzerManualForce = false; buzzerTestActive = false; writeBuzzerPin(false);
  } else if (!strcmp(cmd, "BUZZER_UNMUTE")) {
    buzzerMuted = false;
  } else if (!strcmp(cmd, "BUZZER_ON")) {
    buzzerMuted = false; buzzerManualForce = true; writeBuzzerPin(true);
  } else if (!strcmp(cmd, "BUZZER_OFF")) {
    buzzerManualForce = false; buzzerTestActive = false; writeBuzzerPin(false);
  } else if (!strcmp(cmd, "BUZZER_TEST")) {
    buzzerMuted = false; buzzerTestActive = true; buzzerTestUntilMs = millis() + 1500; writeBuzzerPin(true);
  } else if (!strcmp(cmd, "RESET_ALARM")) {
    buzzerMuted = false; buzzerManualForce = false; buzzerTestActive = false; writeBuzzerPin(false); alarmReason = "Standby";
  }
}

bool readFlameDetected() {
  int raw = digitalRead(PIN_FLAME_DO);
  return FLAME_ACTIVE_LOW ? (raw == LOW) : (raw == HIGH);
}

// Calibrate ACS712 zero-current output at startup. Keep the load switched OFF.
void calibrateCurrentSensor() {
  const int samples = 200;
  unsigned long total = 0;
  for (int i = 0; i < samples; i++) { total += analogRead(PIN_CURRENT_ANALOG); delay(2); }
  float averageAdc = (float)total / samples;
  acsZeroVoltage = (averageAdc / 1023.0f) * A0_FULL_SCALE_VOLTS * CURRENT_DIVIDER_SCALE;
  Serial.printf("[ACS712] Zero-current voltage: %.3f V\n", acsZeroVoltage);
}

// Estimate AC current using RMS deviation from the calibrated zero point.
// For DC current, use a suitable DC measurement/calibration method instead.
float readCurrentAmps() {
  const int samples = 250;
  double sumSquares = 0.0;
  for (int i = 0; i < samples; i++) {
    float adcVoltage = (analogRead(PIN_CURRENT_ANALOG) / 1023.0f) * A0_FULL_SCALE_VOLTS;
    float sensorVoltage = adcVoltage * CURRENT_DIVIDER_SCALE;
    float delta = sensorVoltage - acsZeroVoltage;
    sumSquares += (double)delta * delta;
    delayMicroseconds(500);
  }
  float rmsVoltage = sqrt(sumSquares / samples);
  float amps = rmsVoltage / ACS712_SENSITIVITY_V_PER_A;
  if (amps < 0.08f) amps = 0.0f;
  return amps;
}

String buildTelemetryJson() {
  StaticJsonDocument<512> doc;
  doc["node_id"] = NODE_ID;
  doc["seq"] = packetSequence;
  doc["uptimeSec"] = millis() / 1000;
  doc["flameDetected"] = latestFlameDetected;
  doc["vibrationDetected"] = latestVibDetected;
  doc["vibrationPulses"] = latestVibPulses;
  doc["current"] = roundf(latestCurrentAmps * 100.0f) / 100.0f;
  doc["buzzerActive"] = buzzerOutputState;
  doc["buzzerMuted"] = buzzerMuted;
  doc["alarmReason"] = alarmReason;
  doc["rssi"] = (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : -99;
  doc["ip"] = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : "0.0.0.0";
  String output;
  serializeJson(doc, output);
  return output;
}

void setupLocalWebServer() {
  if (webServerStarted) return;
  localWebServer.on("/", HTTP_GET, []() {
    localWebServer.send_P(200, "text/html", LOCAL_HTML_PAGE);
  });
  localWebServer.on("/api/status", HTTP_GET, []() {
    localWebServer.sendHeader("Access-Control-Allow-Origin", "*");
    localWebServer.send(200, "application/json", buildTelemetryJson());
  });
  localWebServer.on("/api/cmd", HTTP_POST, []() {
    String cmd = localWebServer.hasArg("c") ? localWebServer.arg("c") : "";
    applyCommand(cmd.c_str());
    localWebServer.sendHeader("Access-Control-Allow-Origin", "*");
    localWebServer.send(200, "application/json", "{\"status\":\"ok\"}");
  });
  localWebServer.begin();
  webServerStarted = true;
  Serial.print("[WEB] Dashboard: http://"); Serial.println(WiFi.localIP());
}

void connectWifi() {
  if (WiFi.status() == WL_CONNECTED) { setupLocalWebServer(); return; }
  Serial.printf("[WIFI] Connecting to %s\n", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {
    setRgbColor(false, false, (attempts % 2) == 0);
    delay(400); Serial.print("."); attempts++;
    yield();
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    setRgbColor(false, true, false);
    Serial.print("[WIFI] Connected. IP: "); Serial.println(WiFi.localIP());
    Serial.printf("[WIFI] RSSI: %d dBm\n", WiFi.RSSI());
    setupLocalWebServer();
  } else {
    setRgbColor(false, false, true);
    Serial.println("[WIFI] Connection failed. Check 2.4 GHz Wi-Fi name/password.");
  }
}

#if ENABLE_MQTT
void onMqttMessage(char* topic, byte* payload, unsigned int length) {
  StaticJsonDocument<384> doc;
  if (deserializeJson(doc, payload, length)) return;
  applyCommand(doc["command"] | "");
}
void connectMqtt() {
  if (mqttClient.connected()) return;
  if (mqttClient.connect(MQTT_CLIENT_ID)) {
    mqttClient.subscribe(TOPIC_CONTROL);
    Serial.println("[MQTT] Connected");
  }
}
#endif

void postTelemetryHttp(const String& jsonPayload) {
  if (WiFi.status() != WL_CONNECTED) return;
  BearSSL::WiFiClientSecure secureClient;
  secureClient.setInsecure(); // TLS encryption without certificate validation.
  HTTPClient http;
  http.setTimeout(10000);
  if (!http.begin(secureClient, TELEMETRY_URL)) {
    Serial.println("[HTTP] Could not start HTTPS request");
    return;
  }
  http.addHeader("Content-Type", "application/json");
  int httpCode = http.POST(jsonPayload);
  if (httpCode > 0) {
    if (httpCode == HTTP_CODE_OK || httpCode == HTTP_CODE_CREATED) {
      String response = http.getString();
      StaticJsonDocument<512> responseDoc;
      if (!deserializeJson(responseDoc, response)) {
        const char* pendingCommand = responseDoc["pending_command"] | "";
        applyCommand(pendingCommand);
        if (responseDoc.containsKey("thresholds")) {
          JsonObject thresholds = responseDoc["thresholds"];
          vibWarnThreshold = thresholds["vibWarn"] | vibWarnThreshold;
          vibCritThreshold = thresholds["vibCrit"] | vibCritThreshold;
          currentWarnThreshold = thresholds["currentWarn"] | currentWarnThreshold;
          currentCritThreshold = thresholds["currentCrit"] | currentCritThreshold;
        }
      }
    } else {
      Serial.printf("[HTTP] Backend status: %d\n", httpCode);
    }
  } else {
    Serial.printf("[HTTP] POST failed: %s\n", http.errorToString(httpCode).c_str());
  }
  http.end();
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n=== ESP8266 IIoT Sensor & Alarm Node ===");

  pinMode(PIN_FLAME_DO, INPUT_PULLUP);
  pinMode(PIN_VIBRATION_SW420, INPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  pinMode(PIN_RGB_RED, OUTPUT);
  pinMode(PIN_RGB_GREEN, OUTPUT);
  pinMode(PIN_RGB_BLUE, OUTPUT);
  writeBuzzerPin(false);
  setRgbColor(false, false, true);

  Serial.println("[ACS712] Keep current load OFF during zero calibration.");
  calibrateCurrentSensor();

  attachInterrupt(digitalPinToInterrupt(PIN_VIBRATION_SW420), onVibrationPulse, RISING);
  connectWifi();

#if ENABLE_MQTT
  mqttClient.setServer(MQTT_BROKER, MQTT_PORT);
  mqttClient.setCallback(onMqttMessage);
#endif
  Serial.println("=== Setup complete ===");
}

void loop() {
  unsigned long now = millis();
  if (WiFi.status() != WL_CONNECTED) {
    if (now - lastWiFiRetryMs >= WIFI_RETRY_INTERVAL_MS) {
      lastWiFiRetryMs = now;
      connectWifi();
    }
  } else {
    if (!webServerStarted) setupLocalWebServer();
    localWebServer.handleClient();
  }

#if ENABLE_MQTT
  if (WiFi.status() == WL_CONNECTED) {
    if (!mqttClient.connected()) connectMqtt();
    mqttClient.loop();
  }
#endif

  static bool lastCritical = false;
  static bool lastWarning = false;
  if (now - lastTelemetryMs >= TELEMETRY_INTERVAL_MS) {
    lastTelemetryMs = now;
    packetSequence++;

    latestFlameDetected = readFlameDetected();
    noInterrupts();
    unsigned long pulses = vibPulseCounter;
    vibPulseCounter = 0;
    interrupts();
    latestVibPulses = pulses;
    latestVibDetected = (digitalRead(PIN_VIBRATION_SW420) == HIGH) || (pulses > 0);
    latestCurrentAmps = readCurrentAmps();

    lastCritical = false;
    lastWarning = false;
    if (latestFlameDetected) {
      lastCritical = true; alarmReason = "CRITICAL: Flame Detected!";
    } else if ((int)latestVibPulses >= vibCritThreshold) {
      lastCritical = true; alarmReason = "Critical Vibration Shock";
    } else if (latestCurrentAmps >= currentCritThreshold) {
      lastCritical = true; alarmReason = "Critical Overcurrent Surge";
    } else if (latestVibDetected || (int)latestVibPulses >= vibWarnThreshold) {
      lastWarning = true; alarmReason = "Vibration Detected";
    } else if (latestCurrentAmps >= currentWarnThreshold) {
      lastWarning = true; alarmReason = "Elevated Current Load";
    } else {
      alarmReason = "Standby";
    }

    String payload = buildTelemetryJson();
    postTelemetryHttp(payload);
#if ENABLE_MQTT
    if (mqttClient.connected()) mqttClient.publish(TOPIC_TELEMETRY, payload.c_str());
#endif
    Serial.printf("[#%lu] Flame:%s Vib:%lu pps Current:%.2fA Buzzer:%s IP:%s\n",
      packetSequence, latestFlameDetected ? "FIRE" : "CLEAR", latestVibPulses,
      latestCurrentAmps, buzzerOutputState ? "ON" : "OFF",
      WiFi.status() == WL_CONNECTED ? WiFi.localIP().toString().c_str() : "0.0.0.0");
  }

  updateBuzzerPattern(lastCritical, lastWarning);
  updateRgbStatusLed(lastCritical || lastWarning || buzzerManualForce);
  yield();
}
