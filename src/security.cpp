
#include "Security.h"

#include <string.h>
#include <limits.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/hkdf.h>
#include <esp_random.h>

#define HELLO_UNSIGNED_LENGTH 85

SecurityModule::SecurityModule()
{
    roomID = 0;
    peerID = 0;

    memset(pskKey, 0, sizeof(pskKey));

    mbedtls_ecdh_init(&ecdhContext);

    memset(localPublicKey, 0, sizeof(localPublicKey));
    localPublicKeyLength = 0;

    memset(localSessionID, 0, sizeof(localSessionID));
    memset(peerSessionID, 0, sizeof(peerSessionID));

    memset(peerPublicKey, 0, sizeof(peerPublicKey));

    memset(localHello, 0, sizeof(localHello));
    memset(peerHello, 0, sizeof(peerHello));

    memset(finishedMessage, 0, sizeof(finishedMessage));

    memset(sharedSecret, 0, sizeof(sharedSecret));
    sharedSecretLength = 0;

    memset(transcriptHash, 0, sizeof(transcriptHash));

    memset(keyAB, 0, sizeof(keyAB));
    memset(keyBA, 0, sizeof(keyBA));

    memset(finishedKeyA, 0, sizeof(finishedKeyA));
    memset(finishedKeyB, 0, sizeof(finishedKeyB));

    memset(noncePrefixAB, 0, sizeof(noncePrefixAB));
    memset(noncePrefixBA, 0, sizeof(noncePrefixBA));

    transmitKey = nullptr;
    receiveKey = nullptr;

    transmitNoncePrefix = nullptr;
    receiveNoncePrefix = nullptr;

    localFinishedKey = nullptr;
    peerFinishedKey = nullptr;

    transmitCounter = 0;
    lastReceivedCounter = 0;

    initialized = false;
    localHelloReady = false;
    peerHelloReceived = false;
    sharedSecretReady = false;
    keysReady = false;
    localFinishedPublished = false;
    peerFinishedVerified = false;
    sessionReady = false;

    peerSessionMismatchLogged = false;
}


// ESP32 hardware random number generator.
int SecurityModule::randomCallback(
    void* context,
    unsigned char* output,
    size_t length)
{
    (void)context;

    esp_fill_random(output, length);

    return 0;
}


// Compare authentication values without early exit.
bool SecurityModule::constantTimeEqual(
    const uint8_t* a,
    const uint8_t* b,
    size_t length)
{
    if (a == nullptr || b == nullptr)
        return false;

    uint8_t difference = 0;

    for (size_t i = 0; i < length; i++)
    {
        difference |= a[i] ^ b[i];
    }

    return difference == 0;
}


// HMAC-SHA256 calculation.
bool SecurityModule::calculateHMAC(
    const uint8_t* key,
    size_t keyLength,
    const uint8_t* data,
    size_t dataLength,
    uint8_t output[32])
{
    if (key == nullptr || data == nullptr || output == nullptr)
        return false;

    const mbedtls_md_info_t* mdInfo =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (mdInfo == nullptr)
        return false;

    int ret = mbedtls_md_hmac(
        mdInfo,
        key,
        keyLength,
        data,
        dataLength,
        output
    );

    return ret == 0;
}


// Initialize ECDH and generate the local public/private key pair.
bool SecurityModule::begin(
    char localRoom,
    char peerRoom,
    const uint8_t* psk,
    size_t pskLength)
{
    if (initialized)
    {
        Serial.println("Security: Already initialized.");
        return false;
    }

    if (localRoom == peerRoom ||
        (localRoom != 'A' && localRoom != 'B') ||
        (peerRoom != 'A' && peerRoom != 'B'))
    {
        Serial.println("Security: Invalid room configuration.");
        return false;
    }

    if (psk == nullptr || pskLength != 32)
    {
        Serial.println("Security: Invalid PSK configuration.");
        return false;
    }

    roomID = localRoom;
    peerID = peerRoom;

    memcpy(pskKey, psk, sizeof(pskKey));

    uint8_t pskCheck = 0;

    for (size_t i = 0; i < sizeof(pskKey); i++)
        pskCheck |= pskKey[i];

    if (pskCheck == 0)
    {
        memset(pskKey, 0, sizeof(pskKey));
        Serial.println("Security: Zero PSK is not allowed.");
        return false;
    }

    int ret = mbedtls_ecdh_setup(
        &ecdhContext,
        MBEDTLS_ECP_DP_SECP256R1
    );

    if (ret != 0)
    {
        Serial.printf("Security: ECDH setup failed: -0x%04X\n", -ret);
        return false;
    }

    ret = mbedtls_ecdh_make_public(
        &ecdhContext,
        &localPublicKeyLength,
        localPublicKey,
        sizeof(localPublicKey),
        randomCallback,
        nullptr
    );

    if (ret != 0 || localPublicKeyLength != sizeof(localPublicKey))
    {
        Serial.println("Security: ECDH public-key generation failed.");
        return false;
    }

    esp_fill_random(localSessionID, sizeof(localSessionID));

    if (!buildLocalHello())
    {
        Serial.println("Security: HELLO generation failed.");
        return false;
    }

    localHelloReady = true;
    initialized = true;

    Serial.println("Security: ECDH P-256 initialized.");

    return true;
}


// Construct authenticated HELLO.
bool SecurityModule::buildLocalHello()
{
    memset(localHello, 0, sizeof(localHello));

    localHello[0] = 1;
    localHello[1] = roomID;
    localHello[2] = peerID;

    memcpy(
        localHello + 3,
        localSessionID,
        sizeof(localSessionID)
    );

    memcpy(
        localHello + 19,
        localPublicKey,
        sizeof(localPublicKey)
    );

    // Authenticate protocol version, identities, session ID and public key.
    return calculateHMAC(
        pskKey,
        sizeof(pskKey),
        localHello,
        HELLO_UNSIGNED_LENGTH,
        localHello + HELLO_UNSIGNED_LENGTH
    );
}


const uint8_t* SecurityModule::getHello() const
{
    if (!localHelloReady)
        return nullptr;

    return localHello;
}


size_t SecurityModule::getHelloLength() const
{
    if (!localHelloReady)
        return 0;

    return HELLO_LENGTH;
}


// Verify peer identity and PSK-based HELLO authentication.
bool SecurityModule::verifyPeerHello(
    const uint8_t* message,
    size_t length)
{
    if (message == nullptr || length != HELLO_LENGTH)
        return false;

    if (message[0] != 1 ||
        message[1] != peerID ||
        message[2] != roomID)
        return false;

    uint8_t expectedHMAC[32] = {0};

    bool calculated = calculateHMAC(
        pskKey,
        sizeof(pskKey),
        message,
        HELLO_UNSIGNED_LENGTH,
        expectedHMAC
    );

    if (!calculated)
        return false;

    bool valid = constantTimeEqual(
        expectedHMAC,
        message + HELLO_UNSIGNED_LENGTH,
        sizeof(expectedHMAC)
    );

    memset(expectedHMAC, 0, sizeof(expectedHMAC));

    return valid;
}


// Calculate the ECDH shared secret.
bool SecurityModule::calculateSharedSecret()
{
    sharedSecretReady = false;
    sharedSecretLength = 0;
    memset(sharedSecret, 0, sizeof(sharedSecret));

    int ret = mbedtls_ecdh_read_public(
        &ecdhContext,
        peerPublicKey,
        sizeof(peerPublicKey)
    );

    if (ret != 0)
    {
        Serial.println("Security: Peer public key rejected.");
        return false;
    }

    ret = mbedtls_ecdh_calc_secret(
        &ecdhContext,
        &sharedSecretLength,
        sharedSecret,
        sizeof(sharedSecret),
        randomCallback,
        nullptr
    );

    if (ret != 0 || sharedSecretLength != 32)
    {
        memset(sharedSecret, 0, sizeof(sharedSecret));
        sharedSecretLength = 0;

        Serial.println("Security: ECDH calculation failed.");
        return false;
    }

    sharedSecretReady = true;

    return true;
}


// Generate a canonical transcript hash.
// Both devices use Room A HELLO followed by Room B HELLO.
bool SecurityModule::buildTranscriptHash()
{
    uint8_t transcript[HELLO_LENGTH * 2];

    if (roomID == 'A')
    {
        memcpy(transcript, localHello, HELLO_LENGTH);

        memcpy(
            transcript + HELLO_LENGTH,
            peerHello,
            HELLO_LENGTH
        );
    }
    else
    {
        memcpy(transcript, peerHello, HELLO_LENGTH);

        memcpy(
            transcript + HELLO_LENGTH,
            localHello,
            HELLO_LENGTH
        );
    }

    const mbedtls_md_info_t* mdInfo =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (mdInfo == nullptr)
    {
        memset(transcript, 0, sizeof(transcript));
        return false;
    }

    int ret = mbedtls_md(
        mdInfo,
        transcript,
        sizeof(transcript),
        transcriptHash
    );

    memset(transcript, 0, sizeof(transcript));

    return ret == 0;
}


// Derive directional encryption and Finished keys using HKDF-SHA256.
bool SecurityModule::deriveSessionKeys()
{
    if (!sharedSecretReady || !buildTranscriptHash())
        return false;

    static const uint8_t info[] =
        "SmartRoom-v1-Key-Schedule";

    uint8_t output[104] = {0};

    const mbedtls_md_info_t* mdInfo =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (mdInfo == nullptr)
        return false;

    int ret = mbedtls_hkdf(
        mdInfo,
        transcriptHash,
        sizeof(transcriptHash),
        sharedSecret,
        sharedSecretLength,
        info,
        sizeof(info) - 1,
        output,
        sizeof(output)
    );

    if (ret != 0)
    {
        memset(output, 0, sizeof(output));
        Serial.println("Security: HKDF derivation failed.");
        return false;
    }

    size_t offset = 0;

    memcpy(keyAB, output + offset, 16);
    offset += 16;

    memcpy(keyBA, output + offset, 16);
    offset += 16;

    memcpy(finishedKeyA, output + offset, 32);
    offset += 32;

    memcpy(finishedKeyB, output + offset, 32);
    offset += 32;

    memcpy(noncePrefixAB, output + offset, 4);
    offset += 4;

    memcpy(noncePrefixBA, output + offset, 4);

    memset(output, 0, sizeof(output));

    if (roomID == 'A')
    {
        transmitKey = keyAB;
        receiveKey = keyBA;

        transmitNoncePrefix = noncePrefixAB;
        receiveNoncePrefix = noncePrefixBA;

        localFinishedKey = finishedKeyA;
        peerFinishedKey = finishedKeyB;
    }
    else
    {
        transmitKey = keyBA;
        receiveKey = keyAB;

        transmitNoncePrefix = noncePrefixBA;
        receiveNoncePrefix = noncePrefixAB;

        localFinishedKey = finishedKeyB;
        peerFinishedKey = finishedKeyA;
    }

    keysReady = true;

    Serial.println("Security: HKDF key derivation successful.");

    return true;
}


// Process an authenticated peer HELLO.
bool SecurityModule::handleHello(
    const uint8_t* message,
    size_t length)
{
    if (!initialized || !localHelloReady || message == nullptr)
        return false;

    if (!verifyPeerHello(message, length))
    {
        Serial.println("Security: Peer HELLO authentication failed.");
        return false;
    }

    if (peerHelloReceived)
    {
        if (constantTimeEqual(
            peerHello,
            message,
            HELLO_LENGTH))
        {
            return true;
        }

        if (!peerSessionMismatchLogged)
        {
            Serial.println(
                "Security: New peer session detected. Restart both devices."
            );

            peerSessionMismatchLogged = true;
        }

        return false;
    }

    memcpy(peerHello, message, HELLO_LENGTH);

    memcpy(
        peerSessionID,
        message + 3,
        sizeof(peerSessionID)
    );

    memcpy(
        peerPublicKey,
        message + 19,
        sizeof(peerPublicKey)
    );

    // Do not mark the peer HELLO as accepted until key derivation succeeds.
    if (!calculateSharedSecret())
        return false;

    if (!deriveSessionKeys())
        return false;

    peerHelloReceived = true;

    Serial.println("Security: Authenticated ECDH and HKDF completed.");

    return true;
}


// Calculate role-specific Finished authentication tag.
bool SecurityModule::createFinishedTag(
    uint8_t* key,
    char role,
    uint8_t output[32])
{
    if (key == nullptr || output == nullptr)
        return false;

    uint8_t finishedData[42];

    memcpy(finishedData, "FINISHED|", 9);
    finishedData[9] = role;

    memcpy(
        finishedData + 10,
        transcriptHash,
        sizeof(transcriptHash)
    );

    bool result = calculateHMAC(
        key,
        32,
        finishedData,
        sizeof(finishedData),
        output
    );

    memset(finishedData, 0, sizeof(finishedData));

    return result;
}


// Build the Finished message.
const uint8_t* SecurityModule::getFinished()
{
    if (!keysReady)
        return nullptr;

    memset(finishedMessage, 0, sizeof(finishedMessage));

    finishedMessage[0] = 1;
    finishedMessage[1] = roomID;
    finishedMessage[2] = peerID;

    memcpy(finishedMessage + 3, localSessionID, 16);
    memcpy(finishedMessage + 19, peerSessionID, 16);

    uint8_t tag[32] = {0};

    if (!createFinishedTag(
        localFinishedKey,
        roomID,
        tag))
    {
        memset(tag, 0, sizeof(tag));
        return nullptr;
    }

    memcpy(finishedMessage + 35, tag, sizeof(tag));

    memset(tag, 0, sizeof(tag));

    return finishedMessage;
}


size_t SecurityModule::getFinishedLength() const
{
    return FINISHED_LENGTH;
}


void SecurityModule::markFinishedPublished()
{
    if (!keysReady || localFinishedPublished)
        return;

    localFinishedPublished = true;

    if (peerFinishedVerified && !sessionReady)
    {
        sessionReady = true;
        Serial.println("Security: SECURE SESSION READY.");
    }
}


// Verify the peer's Finished message.
bool SecurityModule::handleFinished(
    const uint8_t* message,
    size_t length)
{
    if (!keysReady || message == nullptr ||
        length != FINISHED_LENGTH)
        return false;

    if (message[0] != 1 ||
        message[1] != peerID ||
        message[2] != roomID)
        return false;

    if (memcmp(message + 3, peerSessionID, 16) != 0 ||
        memcmp(message + 19, localSessionID, 16) != 0)
        return false;

    uint8_t expectedTag[32] = {0};

    if (!createFinishedTag(
        peerFinishedKey,
        peerID,
        expectedTag))
    {
        return false;
    }

    bool valid = constantTimeEqual(
        expectedTag,
        message + 35,
        sizeof(expectedTag)
    );

    memset(expectedTag, 0, sizeof(expectedTag));

    if (!valid)
    {
        Serial.println("Security: Finished verification failed.");
        return false;
    }

    peerFinishedVerified = true;

    if (localFinishedPublished && !sessionReady)
    {
        sessionReady = true;
        Serial.println("Security: SECURE SESSION READY.");
    }

    return true;
}


bool SecurityModule::isSessionReady() const
{
    return sessionReady;
}


// Convert a counter into a 96-bit AES-GCM nonce.
void SecurityModule::createNonce(
    uint8_t nonce[12],
    uint8_t* prefix,
    uint64_t counter)
{
    memcpy(nonce, prefix, 4);

    writeUint64(nonce + 4, counter);
}


void SecurityModule::writeUint64(
    uint8_t* output,
    uint64_t value)
{
    for (int i = 7; i >= 0; i--)
    {
        output[i] = value & 0xFF;
        value >>= 8;
    }
}


uint64_t SecurityModule::readUint64(
    const uint8_t* input)
{
    uint64_t value = 0;

    for (int i = 0; i < 8; i++)
    {
        value = (value << 8) | input[i];
    }

    return value;
}


// Verify a user command signed with HMAC-SHA256.
// Packet: version (1) | room (1) | counter (8) | command (1) | HMAC (32)
bool SecurityModule::verifyUserCommand(
    const uint8_t* packet,
    size_t length,
    const uint8_t* key,
    size_t keyLength,
    uint64_t* counter,
    uint8_t* command)
{
    const size_t signedLength = USER_COMMAND_LENGTH - 32;

    if (!initialized ||
        packet == nullptr ||
        key == nullptr ||
        counter == nullptr ||
        command == nullptr ||
        length != USER_COMMAND_LENGTH)
        return false;

    // The room is signed, so a command cannot be reused in the other room.
    if (packet[0] != 2 || packet[1] != roomID)
        return false;

    uint8_t expectedHMAC[32] = {0};

    if (!calculateHMAC(key, keyLength, packet, signedLength, expectedHMAC))
        return false;

    bool valid = constantTimeEqual(
        expectedHMAC,
        packet + signedLength,
        sizeof(expectedHMAC)
    );

    memset(expectedHMAC, 0, sizeof(expectedHMAC));

    if (!valid)
        return false;

    *counter = readUint64(packet + 2);
    *command = packet[10];

    return true;
}


// Encrypt an application message using AES-128-GCM.
bool SecurityModule::encryptMessage(
    MessageType type,
    const uint8_t* plaintext,
    size_t plaintextLength,
    uint8_t* output,
    size_t outputCapacity,
    size_t* outputLength)
{
    if (!sessionReady ||
        plaintext == nullptr ||
        output == nullptr ||
        outputLength == nullptr ||
        transmitKey == nullptr ||
        transmitNoncePrefix == nullptr)
        return false;

    if (type < MSG_TEMPERATURE || type > MSG_COMMAND)
        return false;

    if (plaintextLength > MAX_PLAINTEXT)
        return false;

    size_t requiredLength =
        HEADER_LENGTH + plaintextLength + TAG_LENGTH;

    if (outputCapacity < requiredLength)
        return false;

    if (transmitCounter == UINT64_MAX)
    {
        Serial.println("Security: Counter exhausted. Restart both devices.");
        return false;
    }

    uint64_t counter = ++transmitCounter;

    memset(output, 0, requiredLength);

    output[0] = 1;
    output[1] = roomID;
    output[2] = peerID;

    memcpy(output + 3, localSessionID, 16);
    memcpy(output + 19, peerSessionID, 16);

    writeUint64(output + 35, counter);

    output[43] = (uint8_t)type;

    createNonce(
        output + 44,
        transmitNoncePrefix,
        counter
    );

    uint8_t* ciphertext = output + HEADER_LENGTH;
    uint8_t* tag = ciphertext + plaintextLength;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);

    int ret = mbedtls_gcm_setkey(
        &gcm,
        MBEDTLS_CIPHER_ID_AES,
        transmitKey,
        128
    );

    if (ret == 0)
    {
        ret = mbedtls_gcm_crypt_and_tag(
            &gcm,
            MBEDTLS_GCM_ENCRYPT,
            plaintextLength,
            output + 44,
            12,
            output,
            HEADER_LENGTH,
            plaintext,
            ciphertext,
            TAG_LENGTH,
            tag
        );
    }

    mbedtls_gcm_free(&gcm);

    if (ret != 0)
    {
        memset(output, 0, requiredLength);
        return false;
    }

    *outputLength = requiredLength;

    return true;
}


// Authenticate, decrypt and perform replay protection.
bool SecurityModule::decryptMessage(
    const uint8_t* packet,
    size_t packetLength,
    MessageType* type,
    uint8_t* plaintext,
    size_t plaintextCapacity,
    size_t* plaintextLength)
{
    if (!sessionReady ||
        packet == nullptr ||
        type == nullptr ||
        plaintext == nullptr ||
        plaintextLength == nullptr ||
        receiveKey == nullptr ||
        receiveNoncePrefix == nullptr)
        return false;

    if (packetLength < HEADER_LENGTH + TAG_LENGTH ||
        packetLength > MAX_PACKET)
        return false;

    if (packet[0] != 1 ||
        packet[1] != peerID ||
        packet[2] != roomID)
        return false;

    if (memcmp(packet + 3, peerSessionID, 16) != 0 ||
        memcmp(packet + 19, localSessionID, 16) != 0)
        return false;

    uint64_t counter = readUint64(packet + 35);

    if (counter == 0 || counter <= lastReceivedCounter)
    {
        Serial.println("Security: Replay/duplicate packet rejected.");
        return false;
    }

    uint8_t messageType = packet[43];

    if (messageType < MSG_TEMPERATURE ||
        messageType > MSG_COMMAND)
        return false;

    size_t ciphertextLength =
        packetLength - HEADER_LENGTH - TAG_LENGTH;

    if (ciphertextLength > MAX_PLAINTEXT ||
        plaintextCapacity < ciphertextLength + 1)
        return false;

    uint8_t expectedNonce[12] = {0};

    createNonce(
        expectedNonce,
        receiveNoncePrefix,
        counter
    );

    if (!constantTimeEqual(
        expectedNonce,
        packet + 44,
        sizeof(expectedNonce)))
    {
        Serial.println("Security: Invalid nonce.");
        return false;
    }

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);

    int ret = mbedtls_gcm_setkey(
        &gcm,
        MBEDTLS_CIPHER_ID_AES,
        receiveKey,
        128
    );

    if (ret == 0)
    {
        ret = mbedtls_gcm_auth_decrypt(
            &gcm,
            ciphertextLength,
            packet + 44,
            12,
            packet,
            HEADER_LENGTH,
            packet + HEADER_LENGTH + ciphertextLength,
            TAG_LENGTH,
            packet + HEADER_LENGTH,
            plaintext
        );
    }

    mbedtls_gcm_free(&gcm);

    if (ret != 0)
    {
        memset(plaintext, 0, plaintextCapacity);
        Serial.println("Security: AES-GCM authentication failed.");
        return false;
    }

    // Only accept a counter after successful authentication.
    lastReceivedCounter = counter;

    plaintext[ciphertextLength] = '\0';

    *plaintextLength = ciphertextLength;
    *type = (MessageType)messageType;

    return true;
}
