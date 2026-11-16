import { buildEddsa } from "circomlibjs";
import { randomBytes } from "node:crypto";

import {
    existsSync,
    mkdirSync,
    readFileSync,
    writeFileSync
} from "node:fs";


const INPUT_FILE = "input/valid.json";


// HELPER FUNCTIONS --------------------------------------------------------------------

function loadOrCreatePrivateKey(path) {
    if (!existsSync(path)) {
        const privateKey = randomBytes(32);

        writeFileSync(
            path,
            privateKey.toString("hex")
        );
    }

    return Buffer.from(
        readFileSync(path, "utf8").trim(),
        "hex"
    );
}


// SETUP --------------------------------------------------------------------

const eddsa = await buildEddsa();
const F = eddsa.babyJub.F;

mkdirSync("keys", { recursive: true });


// READ EXISTING CIRCUIT INPUT --------------------------------------------------------------------

const circuitInput = JSON.parse(
    readFileSync(INPUT_FILE, "utf8")
);


// Convert JSON strings into BigInts
const regionB = BigInt(circuitInput.region_B);
const regionP = BigInt(circuitInput.region_P);
const n_V = BigInt(circuitInput.n_V);
const sid = BigInt(circuitInput.sid);


// PRESENCE ATTESTER KEY PAIR --------------------------------------------------------------------

const attesterPrivateKey =
    loadOrCreatePrivateKey("keys/presence_attester.key");

const attesterPublicKey =
    eddsa.prv2pub(attesterPrivateKey);


// DEVICE KEY PAIR --------------------------------------------------------------------

// Prototype stand-in for a future hardware-bound device key
const devicePrivateKey =
    loadOrCreatePrivateKey("keys/device.key");

const devicePublicKey =
    eddsa.prv2pub(devicePrivateKey);


// BROWSER PRESENCE MESSAGE --------------------------------------------------------------------

/*
 * Must match the Circom circuit:
 *
 * Poseidon(
 *     1,
 *     region_B,
 *     n_V,
 *     sid
 * )
 */

const browserMessage =
    eddsa.poseidon([
        1n,
        regionB,
        n_V,
        sid
    ]);


const browserSignature =
    eddsa.signPoseidon(
        attesterPrivateKey,
        browserMessage
    );


// DEVICE PRESENCE MESSAGE --------------------------------------------------------------------

/*
 * Must match the Circom circuit:
 *
 * Poseidon(
 *     2,
 *     region_P,
 *     n_V,
 *     sid,
 *     pkPx,
 *     pkPy
 * )
 */

const deviceMessage =
    eddsa.poseidon([
        2n,
        regionP,
        n_V,
        sid,
        devicePublicKey[0],
        devicePublicKey[1]
    ]);


const deviceSignature =
    eddsa.signPoseidon(
        attesterPrivateKey,
        deviceMessage
    );


// CHECK SIGNATURES BEFORE USING THEM --------------------------------------------------------------------

const browserValid =
    eddsa.verifyPoseidon(
        browserMessage,
        browserSignature,
        attesterPublicKey
    );


const deviceValid =
    eddsa.verifyPoseidon(
        deviceMessage,
        deviceSignature,
        attesterPublicKey
    );


if (!browserValid) {
    throw new Error(
        "Browser Presence Attester signature failed."
    );
}


if (!deviceValid) {
    throw new Error(
        "Device Presence Attester signature failed."
    );
}


// CONVERT FIELD ELEMENTS FOR CIRCOM JSON --------------------------------------------------------------------

function fieldToString(value) {
    return F.toObject(value).toString();
}


// Presence Attester public key
circuitInput.attesterAx =
    fieldToString(attesterPublicKey[0]);

circuitInput.attesterAy =
    fieldToString(attesterPublicKey[1]);


// Browser Presence Attester signature
circuitInput.browserSigR8x =
    fieldToString(browserSignature.R8[0]);

circuitInput.browserSigR8y =
    fieldToString(browserSignature.R8[1]);

circuitInput.browserSigS =
    browserSignature.S.toString();


// Device Presence Attester signature
circuitInput.deviceSigR8x =
    fieldToString(deviceSignature.R8[0]);

circuitInput.deviceSigR8y =
    fieldToString(deviceSignature.R8[1]);

circuitInput.deviceSigS =
    deviceSignature.S.toString();


// Device public key
circuitInput.pkPx =
    fieldToString(devicePublicKey[0]);

circuitInput.pkPy =
    fieldToString(devicePublicKey[1]);


// WRITE UPDATED CIRCUIT INPUT --------------------------------------------------------------------

writeFileSync(
    INPUT_FILE,
    JSON.stringify(circuitInput, null, 2)
);


console.log("Presence Attester evidence created successfully.");
console.log("Browser signature valid:", browserValid);
console.log("Device signature valid:", deviceValid);
console.log("Updated:", INPUT_FILE);