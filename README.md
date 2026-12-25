# ESP32 Secure Smart Room

Two ESP32 boards monitor two rooms and exchange temperature, humidity and alerts over MQTT. The boards encrypt this data end to end, so the MQTT broker cannot read it. A Node-RED dashboard controls the LEDs with signed commands.

![Node-RED dashboard showing both rooms online](docs/images/dashboard.png)

## Contents

- [Features](#features)
- [Hardware](#hardware)
- [Milestone 1: wiring and LED test](#milestone-1-wiring-and-led-test)
- [Milestone 2: FreeRTOS and MQTT](#milestone-2-freertos-and-mqtt)
- [Milestone 3: security](#milestone-3-security)
- [Additional security feature: signed LED commands](#additional-security-feature-signed-led-commands)
- [Test results](#test-results)
- [Setup](#setup)
- [How to test it](#how-to-test-it)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Project structure](#project-structure)

## Features

| Part | What it adds |
| --- | --- |
| Milestone 1 | Hardware wiring and LED control |
| Milestone 2 | FreeRTOS tasks, MQTT data exchange, room-to-room alerts, auto and manual mode |
| Milestone 3 | Authenticated key exchange, AES-128-GCM encryption, replay protection, broker access control |
| **Additional security feature** | Signed LED commands with replay protection, sent from a Node-RED dashboard |

## Hardware

For **each** room you need:

- 1 × ESP32-WROOM-32 development board
- 1 × DHT11 temperature and humidity sensor
- 1 × red LED and 1 × white LED
- 2 × resistors, 220–330 Ω
- 1 × push button
- Breadboard, jumper wires and a USB data cable

### Wiring

Both rooms are wired the same way. Unplug USB before changing any wires.

| Part | Connect | To |
| --- | --- | --- |
| DHT11 | `+` / VCC | 3V3 |
| DHT11 | Data / OUT | GPIO 26 |
| DHT11 | `-` / GND | GND |
| Red LED | Long leg, through a resistor | GPIO 32 |
| Red LED | Short leg | GND |
| White LED | Long leg, through a resistor | GPIO 33 |
| White LED | Short leg | GND |
| Push button | One side | GPIO 27 |
| Push button | Other side | GND |

```mermaid
flowchart LR
    V[ESP32 3V3] --- D[DHT11]
    G26[GPIO 26] --- |data| D
    D --- GND[ESP32 GND]
    G32[GPIO 32] --- R1[Resistor] --- L1[Red LED] --- GND
    G33[GPIO 33] --- R2[Resistor] --- L2[White LED] --- GND
    G27[GPIO 27] --- B[Push button] --- GND
```

- The button needs no resistor, because the code uses the internal pull-up (`INPUT_PULLUP`). Do not connect it to 3V3.
- DHT11 pin order differs between modules, so follow the labels on yours. A bare 4-pin DHT11 also needs a 10 kΩ resistor between data and 3V3. Most 3-pin modules already have one.

## Milestone 1: wiring and LED test

The parts were connected and a simple program switched an LED on and off. This confirmed the wiring and that the ESP32 could control an output.

## Milestone 2: FreeRTOS and MQTT

The work is split into five FreeRTOS tasks that pass data through queues.

| Task | Priority | Job |
| --- | --- | --- |
| Sensor | 2 | Reads the DHT11 every 2 seconds |
| Control | 2 | Sets the LEDs |
| Button | 3 | Switches between auto and manual mode |
| WiFi | 1 | Connects and reconnects to Wi-Fi |
| MQTT | 1 | Publishes and receives messages |

**LED behaviour, highest priority first**

1. **Remote alert:** the red LED blinks every 300 ms.
2. **Auto mode:** red at 30 °C or above, or at 70% humidity or above. Otherwise white.
3. **Manual mode:** the LEDs follow `RED`, `WHITE`, `BOTH` and `OFF`.

**MQTT topics** (`{id}` is `A` or `B`)

| Topic | Content | Protection |
| --- | --- | --- |
| `room/{id}/temperature` | Temperature | Encrypted |
| `room/{id}/humidity` | Humidity | Encrypted |
| `room/{id}/alert` | `ALERT` or `CLEAR` | Encrypted |
| `room/{id}/command` | LED command | Signed, not encrypted |
| `room/{id}/status` | `ONLINE` or `OFFLINE` | Plain text |
| `room/{id}/public_key` | HELLO message | HMAC |
| `room/{id}/finished` | Finished message | HMAC |

## Milestone 3: security

The boards prove their identity with a pre-shared key (PSK), because certificates were not allowed in this project.

```mermaid
sequenceDiagram
    participant A as Room A
    participant M as Mosquitto broker
    participant B as Room B
    A->>M: HELLO: session ID, ECDH public key, HMAC(PSK)
    M->>B: forwards HELLO
    B->>M: HELLO: session ID, ECDH public key, HMAC(PSK)
    M->>A: forwards HELLO
    Note over A,B: Both check the HMAC, compute the ECDH secret and derive keys with HKDF
    A->>M: Finished A
    M->>B: forwards Finished A
    B->>M: Finished B
    M->>A: forwards Finished B
    Note over A,B: SECURE SESSION READY
    A->>M: AES-128-GCM encrypted readings and alerts
    M->>B: forwards data it cannot read
```

| Building block | Purpose |
| --- | --- |
| PSK + HMAC-SHA256 | Proves that a HELLO comes from the other board |
| ECDH P-256 | Creates a shared secret with new keys at every start |
| HKDF-SHA256 | Derives a separate key for each direction |
| Finished messages | Confirm that both boards have the same keys |
| AES-128-GCM | Encrypts data and detects changes |
| Counter and session IDs | Reject old or repeated messages |
| Mosquitto users and ACL | Limit which topics each user can use |

### Both boards complete the handshake

Each board shows its own reading and the decrypted reading of the other room.

![Serial output of both boards showing SECURE SESSION READY](docs/images/secure-session.png)

### What the broker sees

Temperature and humidity are unreadable in MQTT Explorer. Only `status` is plain text.

![MQTT Explorer showing encrypted temperature and humidity](docs/images/mqtt-explorer.png)

## Additional security feature: signed LED commands

This is extra work beyond the three milestones. Milestone 3 protects the messages between the boards. This feature also protects the LED commands sent from the PC.

Node-RED signs each command with HMAC-SHA256 and a separate 32-byte command key.

| Field | Size | Purpose |
| --- | --- | --- |
| Version | 1 byte | Message format |
| Room | 1 byte | A command for Room A is not valid in Room B |
| Counter | 8 bytes | Stops old commands from being reused |
| Command | 1 byte | 1 = RED, 2 = WHITE, 3 = BOTH, 4 = OFF |
| HMAC-SHA256 | 32 bytes | Proves the sender and detects changes |

The ESP32 checks the signature, room and counter, and applies the command only in manual mode. It saves the last counter in flash, so old commands stay blocked after a restart.

### Node-RED flowchart

```mermaid
flowchart LR
    B1[Room A and Room B buttons] --> S[Sign command]
    K[(command_key.txt)] -.-> S
    S --> O[Send command]
    U[Send unsigned RED] --> O
    P[Replay last command] --> R[Replay] --> O
    O --> M{{Mosquitto broker}}
    M --> E[ESP32 checks signature, room, counter and mode]
    E -->|valid| L[LEDs change]
    E -->|not valid| X[Command rejected or ignored]
    M --> T1[Status] --> D1[Dashboard]
    M --> T2[Encrypted temperature] --> C[Show ciphertext] --> D1
```

This is the same flow in the Node-RED editor. You can import it from [`node-red/flows.json`](node-red/flows.json).

![Node-RED flow that signs and sends commands](docs/images/node-red-flow.png)

The dashboard shows only encrypted readings on purpose. The session keys never leave the two boards.

### Signed commands are accepted

![Serial output showing accepted RED, WHITE, BOTH and OFF commands](docs/images/signed-commands.png)

### A replayed command is rejected

![Serial output showing a rejected replayed command](docs/images/replay-rejected.png)

## Test results

| Test | Result |
| --- | --- |
| Handshake between both boards | Both print `SECURE SESSION READY` |
| Reading sent from one room to the other | Encrypted on the broker, correct value on the other board |
| Signed `RED`, `WHITE`, `BOTH` and `OFF` in manual mode | `Signed command accepted` |
| Last signed command sent again | `Command rejected: replayed command.` |

The dashboard also has a button that sends an unsigned command. The firmware is designed to reject it with `Command rejected: invalid signature.`

## Setup

These steps are for Windows. Do them in order.

| Software | Used for |
| --- | --- |
| [VS Code](https://code.visualstudio.com/) with the [PlatformIO](https://platformio.org/) extension | Building and uploading the firmware |
| [Mosquitto](https://mosquitto.org/download/) | MQTT broker |
| [Node.js](https://nodejs.org/) (LTS) | Running Node-RED |
| [Python 3](https://www.python.org/) | Creating random keys |
| [MQTT Explorer](https://mqtt-explorer.com/) (optional) | Viewing the encrypted traffic |

The PC and both boards must be on the same 2.4 GHz Wi-Fi network. Wire both boards first, as shown in [Wiring](#wiring).

### 1. Create the private settings

1. Copy `include/secrets.example.h` to `include/secrets.h`.
2. Enter your Wi-Fi details, the MQTT passwords you will use in step 2, and the PC's IPv4 address. Run `ipconfig` to find it.
3. Run this command **twice**, once for the PSK and once for the command key:

   ```
   python -c "import secrets; k=secrets.token_bytes(32); print(', '.join(f'0x{b:02X}' for b in k)); print(k.hex())"
   ```

4. Paste the first line of each result into `PSK` or `COMMAND_KEY` in `secrets.h`.
5. Save the second line of the **command key** result as `node-red/command_key.txt`.

Replace the `0` placeholders completely, and use the same `secrets.h` for both boards. `.gitignore` excludes both files. Never commit them.

### 2. Configure Mosquitto

Open **PowerShell as administrator** and go to the Mosquitto folder:

```powershell
cd "C:\Program Files\Mosquitto"
```

1. Create the four users. Each command asks for a password. Use `-c` only for the first one, because it creates a new file:

   ```powershell
   .\mosquitto_passwd.exe -c passwd roomA
   .\mosquitto_passwd.exe passwd roomB
   .\mosquitto_passwd.exe passwd explorer
   .\mosquitto_passwd.exe passwd controller
   ```

   | User | Used by |
   | --- | --- |
   | `roomA`, `roomB` | The two boards |
   | `controller` | Node-RED |
   | `explorer` | MQTT Explorer, read-only |

2. Copy `mosquitto/aclfile.acl` from this repo into the Mosquitto folder.
3. Add the lines from `mosquitto/mosquitto.conf.example` to the end of `mosquitto.conf`.
4. Allow the boards through the firewall and restart the broker:

   ```powershell
   New-NetFirewallRule -DisplayName "Mosquitto MQTT" -Direction Inbound -Protocol TCP -LocalPort 1883 -RemoteAddress LocalSubnet -Action Allow
   Restart-Service mosquitto
   ```

### 3. Upload the firmware

1. Open the project folder in VS Code. Connect only the first board, set `#define roomA` in `src/main.cpp` and click **Upload**.
2. Connect only the second board, change the line to `#define roomB` and click **Upload** again.
3. Restart both boards. Both should print `SECURE SESSION READY`.

Do not upload the same room to both boards. They would use the same MQTT client ID and keep disconnecting each other.

### 4. Set up Node-RED

1. Install Node-RED in a normal PowerShell window:

   ```powershell
   npm.cmd install -g node-red
   ```

2. Start it and keep the window open:

   ```powershell
   node-red.cmd
   ```

3. Open `http://127.0.0.1:1880` in a browser.
4. Go to **☰ → Manage palette → Install**, search for `@flowfuse/node-red-dashboard` and install it.
5. Go to **☰ → Import**, select `node-red/flows.json` from this repo and click **Import**.
6. Double-click **Sign command**. Set `KEY_FILE` to the full path of your `command_key.txt`, with forward slashes, and click **Done**.
7. Double-click **Send command**, click the pencil next to **Mosquitto**, open **Security** and enter the `controller` username and password. Click **Update**, then **Done**.
8. Click **Deploy**. The MQTT nodes should show a green `connected`.
9. Open the dashboard at `http://127.0.0.1:1880/dashboard/smartroom`.

**Keep it private:** by default, Node-RED can be reached from the local network without a login. In `%USERPROFILE%\.node-red\settings.js`, set `uiHost: "127.0.0.1",` and restart Node-RED, so that only your PC can open it.

## How to test it

Open the Serial Monitor at 115200 baud. Each monitor shows only its own board.

| # | Do this | Expected result |
| --- | --- | --- |
| 1 | Restart both boards | Both print `SECURE SESSION READY` |
| 2 | Wait a few seconds | Each board prints `Peer temperature` and `Peer humidity` |
| 3 | Open `room/A/temperature` in MQTT Explorer as `explorer` | Unreadable bytes |
| 4 | Breathe on Room A's sensor until it reaches 70% humidity | Room A's red LED turns on and Room B's red LED blinks |
| 5 | In auto mode, click Room A **RED** on the dashboard | `Command ignored: System is in AUTO mode.` |
| 6 | Press Room A's button | `MANUAL MODE` |
| 7 | Click Room A **RED**, **WHITE**, **BOTH** and **OFF** | `Signed command accepted` and the LEDs change |
| 8 | Click **Replay last command** | `Command rejected: replayed command.` |
| 9 | Click **Send unsigned RED to Room A** | `Command rejected: invalid signature.` |

The boards always start in auto mode. An active alert from the other room overrides manual mode until it clears.

## Troubleshooting

| Problem | What to do |
| --- | --- |
| `MQTT connected.` repeats all the time | Both boards have the same room. Upload `roomA` to one and `roomB` to the other |
| Only one board prints `SECURE SESSION READY` | Restart both boards |
| `New peer session detected` | One board restarted. Restart both |
| `Brownout detector was triggered` | Use a short, good USB cable, another USB port, and check the wiring |
| `MQTT connection failed` | Check the PC's IPv4 address, the MQTT password, the firewall rule and that Mosquitto is running |
| `mosquitto_passwd` cannot open the file | Use an administrator window and run `icacls "C:\Program Files\Mosquitto\passwd" /reset` before each command |
| `mbedtls/ecdh.h` not found | Keep `platform = espressif32@8.0.0` in `platformio.ini` |
| Dashboard buttons do nothing | Check that **Send command** shows `connected`, the ACL file is copied, and both boards have the latest firmware |
| Every dashboard command shows `invalid signature` | `command_key.txt` and `COMMAND_KEY` in `secrets.h` are different |

## Limitations

- LED commands are signed but not encrypted.
- There is no TLS, so MQTT passwords, topic names and status messages are readable on the network.
- If one board restarts, both must be restarted.
- The handshake can occasionally get stuck because of message timing. Restarting both boards fixes it.
- An old recorded HELLO can block a new session, so denial of service is not prevented.
- A signed command that was blocked before delivery could be delivered later, if no newer command was accepted.
- Keys are stored in the firmware and could be extracted by someone with physical access.

## Project structure

```
├── src/
│   ├── main.cpp                 Tasks, MQTT, LEDs and command handling
│   └── security.cpp             Handshake, encryption and signature checks
├── include/
│   ├── Security.h               Security module interface
│   └── secrets.example.h        Template for the private settings
├── node-red/
│   └── flows.json               Dashboard and command signing
├── mosquitto/
│   ├── aclfile.acl              Topic permissions
│   └── mosquitto.conf.example   Broker settings
├── docs/images/                 Screenshots
└── platformio.ini               Build settings
```

## License

[MIT](LICENSE)
