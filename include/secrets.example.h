#pragma once

// Copy this file to secrets.h and fill in your own values.
#include <stdint.h>

const char* WIFI_SSID = "your-wifi-name";
const char* WIFI_PASSWORD = "your-wifi-password";

// IPv4 address of the PC running Mosquitto
const char* MQTT_BROKER = "192.168.1.10";

// Must match the users created with mosquitto_passwd
#ifdef roomB
const char* MQTT_PASSWORD = "password-of-roomB";
#else
const char* MQTT_PASSWORD = "password-of-roomA";
#endif

// Pre-shared key: the same random 32 bytes on both boards
const uint8_t PSK[32] = {
    0  // replace with 32 random bytes
};

// Key for signed LED commands: random 32 bytes, different from the PSK.
// node-red/command_key.txt holds the same key as 64 hex characters.
const uint8_t COMMAND_KEY[32] = {
    0  // replace with 32 random bytes
};
