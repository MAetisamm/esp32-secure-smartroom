
#ifndef SECURITY_H
#define SECURITY_H

#include <Arduino.h>
#include <mbedtls/ecdh.h>
#include <stdint.h>

class SecurityModule
{
public:

    static const size_t HELLO_LENGTH = 117;
    static const size_t FINISHED_LENGTH = 67;
    static const size_t HEADER_LENGTH = 56;
    static const size_t TAG_LENGTH = 16;
    static const size_t MAX_PLAINTEXT = 128;
    static const size_t USER_COMMAND_LENGTH = 43;
    static const size_t MAX_PACKET = HEADER_LENGTH + MAX_PLAINTEXT + TAG_LENGTH;

    enum MessageType : uint8_t
    {
        MSG_TEMPERATURE = 1,
        MSG_HUMIDITY = 2,
        MSG_ALERT = 3,
        MSG_COMMAND = 4
    };

    SecurityModule();

    bool begin(
        char localRoom,
        char peerRoom,
        const uint8_t* psk,
        size_t pskLength
    );

    const uint8_t* getHello() const;
    size_t getHelloLength() const;

    bool handleHello(
        const uint8_t* message,
        size_t length
    );

    const uint8_t* getFinished();
    size_t getFinishedLength() const;

    void markFinishedPublished();

    bool handleFinished(
        const uint8_t* message,
        size_t length
    );

    bool isSessionReady() const;

    bool encryptMessage(
        MessageType type,
        const uint8_t* plaintext,
        size_t plaintextLength,
        uint8_t* output,
        size_t outputCapacity,
        size_t* outputLength
    );

    bool decryptMessage(
        const uint8_t* packet,
        size_t packetLength,
        MessageType* type,
        uint8_t* plaintext,
        size_t plaintextCapacity,
        size_t* plaintextLength
    );

    // Verify a signed user command. The caller must check the counter.
    bool verifyUserCommand(
        const uint8_t* packet,
        size_t length,
        const uint8_t* key,
        size_t keyLength,
        uint64_t* counter,
        uint8_t* command
    );

private:

    char roomID;
    char peerID;

    uint8_t pskKey[32];

    mbedtls_ecdh_context ecdhContext;

    uint8_t localPublicKey[66];
    size_t localPublicKeyLength;

    uint8_t localSessionID[16];
    uint8_t peerSessionID[16];

    uint8_t peerPublicKey[66];

    uint8_t localHello[HELLO_LENGTH];
    uint8_t peerHello[HELLO_LENGTH];

    uint8_t finishedMessage[FINISHED_LENGTH];

    uint8_t sharedSecret[32];
    size_t sharedSecretLength;

    uint8_t transcriptHash[32];

    uint8_t keyAB[16];
    uint8_t keyBA[16];

    uint8_t finishedKeyA[32];
    uint8_t finishedKeyB[32];

    uint8_t noncePrefixAB[4];
    uint8_t noncePrefixBA[4];

    uint8_t* transmitKey;
    uint8_t* receiveKey;

    uint8_t* transmitNoncePrefix;
    uint8_t* receiveNoncePrefix;

    uint8_t* localFinishedKey;
    uint8_t* peerFinishedKey;

    uint64_t transmitCounter;
    uint64_t lastReceivedCounter;

    bool initialized;
    bool localHelloReady;
    bool peerHelloReceived;
    bool sharedSecretReady;
    bool keysReady;
    bool localFinishedPublished;
    bool peerFinishedVerified;
    bool sessionReady;

    bool peerSessionMismatchLogged;

    static int randomCallback(
        void* context,
        unsigned char* output,
        size_t length
    );

    bool calculateHMAC(
        const uint8_t* key,
        size_t keyLength,
        const uint8_t* data,
        size_t dataLength,
        uint8_t output[32]
    );

    bool constantTimeEqual(
        const uint8_t* a,
        const uint8_t* b,
        size_t length
    );

    bool buildLocalHello();

    bool verifyPeerHello(
        const uint8_t* message,
        size_t length
    );

    bool calculateSharedSecret();

    bool buildTranscriptHash();

    bool deriveSessionKeys();

    bool createFinishedTag(
        uint8_t* key,
        char role,
        uint8_t output[32]
    );

    void createNonce(
        uint8_t nonce[12],
        uint8_t* prefix,
        uint64_t counter
    );

    void writeUint64(
        uint8_t* output,
        uint64_t value
    );

    uint64_t readUint64(
        const uint8_t* input
    );
};

#endif
