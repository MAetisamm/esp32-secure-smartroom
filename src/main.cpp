
#include <Arduino.h>
#include <DHT.h>
#include <WiFi.h>
#include <PubSubClient.h>
#include <Preferences.h>
#include "Security.h"

#define roomA


#ifdef roomB
#define ROOM_ID "B"
#define PEER_ID "A"
#else
#define ROOM_ID "A"
#define PEER_ID "B"
#endif

// Wi-Fi, MQTT passwords and keys. Included after the room is chosen.
#include "secrets.h"

// ESP32 A:
// #define ROOM_ID "A"
// #define PEER_ID "B"

#define DHT_PIN 26
#define DHT_TYPE DHT11
#define RED_LED 32
#define WHITE_LED 33
#define BUTTON_PIN 27

DHT dht(DHT_PIN, DHT_TYPE);


const int MQTT_PORT = 1883;

#ifdef roomB
const char* MQTT_USERNAME = "roomB";
#else
const char* MQTT_USERNAME = "roomA";
#endif


WiFiClient espClient;
PubSubClient mqttClient(espClient);

SecurityModule security;

char clientID[32];

char temperatureTopic[40];
char humidityTopic[40];
char commandTopic[40];
char alertTopic[40];
char peerAlertTopic[40];
char statusTopic[40];

char publicKeyTopic[48];
char peerPublicKeyTopic[48];

char finishedTopic[48];
char peerFinishedTopic[48];

char peerTemperatureTopic[48];
char peerHumidityTopic[48];

bool manualMode = false;

bool manualRed = false;
bool manualWhite = false;

volatile bool remoteAlert = false;

bool peerAuthenticationLogged = false;

// Last accepted user command, kept in flash across restarts.
Preferences commandStore;
uint64_t lastCommandCounter = 0;

TaskHandle_t sensorTaskHandle;
TaskHandle_t controlTaskHandle;
TaskHandle_t buttonTaskHandle;
TaskHandle_t wifiTaskHandle;

QueueHandle_t sensorQueue;
QueueHandle_t mqttQueue;
QueueHandle_t commandQueue;

struct SensorData
{
    float temperature;
    float humidity;
};

enum LEDCommand
{
    CMD_RED,
    CMD_WHITE,
    CMD_BOTH,
    CMD_OFF
};


bool publishEncrypted(
    const char* topic,
    SecurityModule::MessageType type,
    const char* message)
{
    if (!security.isSessionReady() || !mqttClient.connected())
        return false;

    uint8_t packet[SecurityModule::MAX_PACKET] = {0};
    size_t packetLength = 0;

    bool encrypted = security.encryptMessage(
        type,
        (const uint8_t*)message,
        strlen(message),
        packet,
        sizeof(packet),
        &packetLength
    );

    if (!encrypted)
        return false;

    bool published = mqttClient.publish(
        topic,
        packet,
        packetLength,
        false
    );

    memset(packet, 0, sizeof(packet));

    return published;
}


void processEncryptedMessage(
    const char* topic,
    const uint8_t* payload,
    unsigned int length)
{
    uint8_t plaintext[SecurityModule::MAX_PLAINTEXT + 1] = {0};

    size_t plaintextLength = 0;

    SecurityModule::MessageType type;

    if (!security.decryptMessage(
        payload,
        length,
        &type,
        plaintext,
        sizeof(plaintext),
        &plaintextLength))
    {
        return;
    }

    String message((char*)plaintext);

    memset(plaintext, 0, sizeof(plaintext));

    if (strcmp(topic, commandTopic) == 0)
    {
        if (type != SecurityModule::MSG_COMMAND)
            return;

        LEDCommand command;

        if (message == "RED")
            command = CMD_RED;
        else if (message == "WHITE")
            command = CMD_WHITE;
        else if (message == "BOTH")
            command = CMD_BOTH;
        else if (message == "OFF")
            command = CMD_OFF;
        else
            return;

        if (xQueueSend(commandQueue, &command, 0) != pdTRUE)
            Serial.println("Command queue full.");

        return;
    }

    if (strcmp(topic, peerAlertTopic) == 0)
    {
        if (type != SecurityModule::MSG_ALERT)
            return;

        if (message == "ALERT")
        {
            remoteAlert = true;
            Serial.println("Remote room alert.");
        }
        else if (message == "CLEAR")
        {
            remoteAlert = false;
            Serial.println("Remote room alert cleared.");
        }

        return;
    }

    if (strcmp(topic, peerTemperatureTopic) == 0 &&
        type == SecurityModule::MSG_TEMPERATURE)
    {
        Serial.printf("Peer temperature: %s C\n", message.c_str());
        return;
    }

    if (strcmp(topic, peerHumidityTopic) == 0 &&
        type == SecurityModule::MSG_HUMIDITY)
    {
        Serial.printf("Peer humidity: %s %%\n", message.c_str());
    }
}


// Handle a signed LED command from the Node-RED dashboard.
// It must have a valid signature and a new counter, and it is applied
// only in manual mode.
void processUserCommand(const uint8_t* payload, unsigned int length)
{
    uint64_t counter = 0;
    uint8_t code = 0;

    if (!security.verifyUserCommand(
        payload,
        length,
        COMMAND_KEY,
        sizeof(COMMAND_KEY),
        &counter,
        &code))
    {
        Serial.println("Command rejected: invalid signature.");
        return;
    }

    if (counter <= lastCommandCounter)
    {
        Serial.println("Command rejected: replayed command.");
        return;
    }

    // Save the counter first, so old commands stay blocked after a restart.
    if (commandStore.putULong64("counter", counter) != sizeof(counter))
    {
        Serial.println("Command rejected: counter could not be saved.");
        return;
    }

    lastCommandCounter = counter;

    LEDCommand command;
    const char* name;

    switch (code)
    {
        case 1: command = CMD_RED;   name = "RED";   break;
        case 2: command = CMD_WHITE; name = "WHITE"; break;
        case 3: command = CMD_BOTH;  name = "BOTH";  break;
        case 4: command = CMD_OFF;   name = "OFF";   break;

        default:
            Serial.println("Command rejected: unknown command.");
            return;
    }

    if (!manualMode)
    {
        Serial.println("Command ignored: System is in AUTO mode.");
        return;
    }

    Serial.printf("Signed command accepted: %s\r\n", name);

    if (xQueueSend(commandQueue, &command, 0) != pdTRUE)
        Serial.println("Command queue full.");
}


void mqttCallback(char* topic, byte* payload, unsigned int length)
{
    // Encrypted commands from the other board are longer than this
    // and are handled below. Anything shorter must be a signed command.
    if (strcmp(topic, commandTopic) == 0 &&
        length < SecurityModule::HEADER_LENGTH + SecurityModule::TAG_LENGTH)
    {
        processUserCommand(payload, length);
        return;
    }

    if (strcmp(topic, peerPublicKeyTopic) == 0)
    {
        if (security.handleHello(payload, length))
        {
            if (!peerAuthenticationLogged)
            {
                Serial.println("Peer authentication successful.");
                peerAuthenticationLogged = true;
            }
        }

        return;
    }

    if (strcmp(topic, peerFinishedTopic) == 0)
    {
        security.handleFinished(payload, length);
        return;
    }

    if (strcmp(topic, commandTopic) == 0 ||
        strcmp(topic, peerAlertTopic) == 0 ||
        strcmp(topic, peerTemperatureTopic) == 0 ||
        strcmp(topic, peerHumidityTopic) == 0)
    {
        processEncryptedMessage(topic, payload, length);
    }
}


void IRAM_ATTR buttonISR()
{
    BaseType_t higherPriorityTaskWoken = pdFALSE;

    vTaskNotifyGiveFromISR(
        buttonTaskHandle,
        &higherPriorityTaskWoken
    );

    if (higherPriorityTaskWoken == pdTRUE)
        portYIELD_FROM_ISR();
}


void WiFiTask(void *parameter)
{
    Serial.println("Connecting to Wi-Fi...");

    WiFi.mode(WIFI_STA);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

    unsigned long lastReconnectAttempt = millis();

    while (true)
    {
        wl_status_t wifiStatus = WiFi.status();

        if (wifiStatus == WL_CONNECTED)
        {
            vTaskDelay(pdMS_TO_TICKS(10000));
        }
        else
        {
            if (wifiStatus != WL_IDLE_STATUS &&
                millis() - lastReconnectAttempt >= 10000)
            {
                Serial.println("Wi-Fi disconnected. Reconnecting...");

                WiFi.reconnect();

                lastReconnectAttempt = millis();
            }

            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }
}


void SensorTask(void *parameter)
{
    SensorData data;

    while (true)
    {
        data.temperature = dht.readTemperature();
        data.humidity = dht.readHumidity();

        if (!isnan(data.temperature) && !isnan(data.humidity))
        {
            xQueueOverwrite(sensorQueue, &data);
            xQueueOverwrite(mqttQueue, &data);

            Serial.printf(
                "[ROOM %s] Temperature: %.1f C | Humidity: %.1f %%\n",
                ROOM_ID,
                data.temperature,
                data.humidity
            );
        }

        vTaskDelay(pdMS_TO_TICKS(2000));
    }
}


void ControlTask(void *parameter)
{
    SensorData latestReading;
    bool hasReading = false;

    unsigned long lastBlink = 0;
    bool blinkState = false;

    while (true)
    {
        LEDCommand command;

        if (xQueueReceive(commandQueue, &command, 0) == pdTRUE)
        {
            if (manualMode)
            {
                switch (command)
                {
                    case CMD_RED:
                        manualRed = true;
                        manualWhite = false;
                        break;

                    case CMD_WHITE:
                        manualRed = false;
                        manualWhite = true;
                        break;

                    case CMD_BOTH:
                        manualRed = true;
                        manualWhite = true;
                        break;

                    case CMD_OFF:
                        manualRed = false;
                        manualWhite = false;
                        break;
                }
            }
            else
            {
                Serial.println("Command ignored: System is in AUTO mode.");
            }
        }

        if (xQueueReceive(sensorQueue, &latestReading, 0) == pdTRUE)
        {
            hasReading = true;
        }

        if (remoteAlert)
        {
            if (millis() - lastBlink >= 300)
            {
                blinkState = !blinkState;
                lastBlink = millis();
            }

            digitalWrite(RED_LED, blinkState);
            digitalWrite(WHITE_LED, LOW);
        }
        else if (!manualMode)
        {
            if (hasReading)
            {
                if (latestReading.temperature >= 30 ||
                    latestReading.humidity >= 70)
                {
                    digitalWrite(RED_LED, HIGH);
                    digitalWrite(WHITE_LED, LOW);
                }
                else
                {
                    digitalWrite(RED_LED, LOW);
                    digitalWrite(WHITE_LED, HIGH);
                }
            }
        }
        else
        {
            digitalWrite(RED_LED, manualRed);
            digitalWrite(WHITE_LED, manualWhite);
        }

        vTaskDelay(pdMS_TO_TICKS(100));
    }
}


void ButtonTask(void *parameter)
{
    while (true)
    {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);

        vTaskDelay(pdMS_TO_TICKS(50));

        if (digitalRead(BUTTON_PIN) == LOW)
        {
            manualMode = !manualMode;

            Serial.println(manualMode ? "MANUAL MODE" : "AUTO MODE");

            while (digitalRead(BUTTON_PIN) == LOW)
            {
                vTaskDelay(pdMS_TO_TICKS(10));
            }
        }
    }
}


void MQTTTask(void *parameter)
{
    mqttClient.setServer(MQTT_BROKER, MQTT_PORT);
    mqttClient.setCallback(mqttCallback);

    if (!mqttClient.setBufferSize(384))
    {
        Serial.println("MQTT buffer allocation failed.");
    }

    SensorData mqttData;

    char tempString[16];
    char humidityString[16];

    bool previousAlert = false;
    bool legacyRetainedCleared = false;

    unsigned long lastHelloPublish = 0;
    unsigned long lastFinishedPublish = 0;

    while (true)
    {
        if (WiFi.status() != WL_CONNECTED)
        {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }

        if (!mqttClient.connected())
        {
            Serial.println("Connecting to MQTT...");

            if (mqttClient.connect(clientID, MQTT_USERNAME, MQTT_PASSWORD, statusTopic, 0, true, "OFFLINE"))
            {
                Serial.println("MQTT connected.");

                mqttClient.subscribe(commandTopic);
                mqttClient.subscribe(peerAlertTopic);

                mqttClient.subscribe(peerPublicKeyTopic);
                mqttClient.subscribe(peerFinishedTopic);

                mqttClient.subscribe(peerTemperatureTopic);
                mqttClient.subscribe(peerHumidityTopic);

                mqttClient.publish(statusTopic, "ONLINE", true);

                if (!legacyRetainedCleared)
                {
                    bool temperatureCleared =
                        mqttClient.publish(temperatureTopic, "", true);

                    bool humidityCleared =
                        mqttClient.publish(humidityTopic, "", true);

                    bool alertCleared =
                        mqttClient.publish(alertTopic, "", true);

                    if (temperatureCleared &&
                        humidityCleared &&
                        alertCleared)
                    {
                        legacyRetainedCleared = true;
                        Serial.println("Old retained plaintext data cleared.");
                    }
                }

                lastHelloPublish = 0;
                lastFinishedPublish = 0;
            }
            else
            {
                Serial.printf(
                    "MQTT connection failed: %d\n",
                    mqttClient.state()
                );

                vTaskDelay(pdMS_TO_TICKS(3000));
                continue;
            }
        }

        mqttClient.loop();

        // Publish authenticated HELLO periodically.
        if (millis() - lastHelloPublish >= 3000)
        {
            const uint8_t* hello = security.getHello();

            if (hello != nullptr)
            {
                bool published = mqttClient.publish(
                    publicKeyTopic,
                    hello,
                    security.getHelloLength(),
                    false
                );

                if (published)
                    lastHelloPublish = millis();
            }
        }

        // Publish Finished until both sides confirm the session.
        if (!security.isSessionReady() &&
            millis() - lastFinishedPublish >= 1500)
        {
            const uint8_t* finished = security.getFinished();

            if (finished != nullptr)
            {
                bool published = mqttClient.publish(
                    finishedTopic,
                    finished,
                    security.getFinishedLength(),
                    false
                );

                if (published)
                {
                    security.markFinishedPublished();
                    lastFinishedPublish = millis();
                }
            }
        }

        if (xQueueReceive(
            mqttQueue,
            &mqttData,
            pdMS_TO_TICKS(10)) == pdTRUE)
        {
            snprintf(
                tempString,
                sizeof(tempString),
                "%.1f",
                mqttData.temperature
            );

            snprintf(
                humidityString,
                sizeof(humidityString),
                "%.1f",
                mqttData.humidity
            );

            if (security.isSessionReady())
            {
                publishEncrypted(
                    temperatureTopic,
                    SecurityModule::MSG_TEMPERATURE,
                    tempString
                );

                publishEncrypted(
                    humidityTopic,
                    SecurityModule::MSG_HUMIDITY,
                    humidityString
                );

                bool currentAlert =
                    (mqttData.temperature >= 30 ||
                     mqttData.humidity >= 70);

                if (currentAlert != previousAlert)
                {
                    bool alertPublished = publishEncrypted(
                        alertTopic,
                        SecurityModule::MSG_ALERT,
                        currentAlert ? "ALERT" : "CLEAR"
                    );

                    if (alertPublished)
                        previousAlert = currentAlert;
                }
            }
        }

        vTaskDelay(pdMS_TO_TICKS(10));
    }
}


void setup()
{
    Serial.begin(115200);

    snprintf(
        clientID,
        sizeof(clientID),
        "ESP32-SmartRoom-%s",
        ROOM_ID
    );

    snprintf(temperatureTopic, sizeof(temperatureTopic),
             "room/%s/temperature", ROOM_ID);

    snprintf(humidityTopic, sizeof(humidityTopic),
             "room/%s/humidity", ROOM_ID);

    snprintf(commandTopic, sizeof(commandTopic),
             "room/%s/command", ROOM_ID);

    snprintf(alertTopic, sizeof(alertTopic),
             "room/%s/alert", ROOM_ID);

    snprintf(peerAlertTopic, sizeof(peerAlertTopic),
             "room/%s/alert", PEER_ID);

    snprintf(statusTopic, sizeof(statusTopic),
             "room/%s/status", ROOM_ID);

    snprintf(publicKeyTopic, sizeof(publicKeyTopic),
             "room/%s/public_key", ROOM_ID);

    snprintf(peerPublicKeyTopic, sizeof(peerPublicKeyTopic),
             "room/%s/public_key", PEER_ID);

    snprintf(finishedTopic, sizeof(finishedTopic),
             "room/%s/finished", ROOM_ID);

    snprintf(peerFinishedTopic, sizeof(peerFinishedTopic),
             "room/%s/finished", PEER_ID);

    snprintf(peerTemperatureTopic, sizeof(peerTemperatureTopic),
             "room/%s/temperature", PEER_ID);

    snprintf(peerHumidityTopic, sizeof(peerHumidityTopic),
             "room/%s/humidity", PEER_ID);

    sensorQueue = xQueueCreate(1, sizeof(SensorData));
    mqttQueue = xQueueCreate(1, sizeof(SensorData));
    commandQueue = xQueueCreate(5, sizeof(LEDCommand));

    if (sensorQueue == NULL ||
        mqttQueue == NULL ||
        commandQueue == NULL)
    {
        Serial.println("Queue creation failed.");
        return;
    }

    if (!commandStore.begin("commands", false))
    {
        Serial.println("Command storage failed.");
        return;
    }

    lastCommandCounter = commandStore.getULong64("counter", 0);

    if (!security.begin(
        ROOM_ID[0],
        PEER_ID[0],
        PSK,
        sizeof(PSK)))
    {
        Serial.println("Security initialization failed.");
        return;
    }

    pinMode(RED_LED, OUTPUT);
    pinMode(WHITE_LED, OUTPUT);
    pinMode(BUTTON_PIN, INPUT_PULLUP);

    dht.begin();

    xTaskCreate(SensorTask, "Sensor Task", 4096,
                NULL, 2, &sensorTaskHandle);

    xTaskCreate(ControlTask, "Control Task", 4096,
                NULL, 2, &controlTaskHandle);

    xTaskCreate(ButtonTask, "Button Task", 2048,
                NULL, 3, &buttonTaskHandle);

    xTaskCreate(WiFiTask, "WiFi Task", 4096,
                NULL, 1, &wifiTaskHandle);

    xTaskCreate(MQTTTask, "MQTT Task", 8192,
                NULL, 1, NULL);

    attachInterrupt(
        digitalPinToInterrupt(BUTTON_PIN),
        buttonISR,
        FALLING
    );
}


void loop()
{
    vTaskDelay(pdMS_TO_TICKS(1000));
}
