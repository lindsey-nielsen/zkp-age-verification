import { randomBytes } from "node:crypto";
import {
    existsSync,
    mkdirSync,
    readFileSync,
    writeFileSync
} from "node:fs";

import {
    buildEddsa,
    buildPoseidon
} from "circomlibjs";


const INPUT_FILE = "input/valid.json";

const eddsa = await buildEddsa();
const poseidon = await buildPoseidon();

const F = eddsa.babyJub.F;

mkdirSync("keys", { recursive: true });


// Load existing private key or create a new one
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


// Convert field values to strings for Circom JSON input
function fieldToString(value) {
    return F.toObject(value).toString();
}


// Read existing circuit input
const circuitInput = JSON.parse(
    readFileSync(INPUT_FILE, "utf8")
);


// Credential data
const dob = BigInt(circuitInput.dob);


// Fake issuer key for the prototype
const issuerPrivateKey =
    loadOrCreatePrivateKey("keys/issuer.key");

const issuerPublicKey =
    eddsa.prv2pub(issuerPrivateKey);


// Hash the credential field
const credentialHash = poseidon([
    dob
]);


// Issuer signs the hash
const signature =
    eddsa.signPoseidon(
        issuerPrivateKey,
        credentialHash
    );


// Add issuer public key to circuit input
circuitInput.issuerAx =
    fieldToString(issuerPublicKey[0]);

circuitInput.issuerAy =
    fieldToString(issuerPublicKey[1]);


// Add issuer signature to circuit input
circuitInput.sigR8x =
    fieldToString(signature.R8[0]);

circuitInput.sigR8y =
    fieldToString(signature.R8[1]);

circuitInput.sigS =
    signature.S.toString();


// Write updated circuit input
writeFileSync(
    INPUT_FILE,
    JSON.stringify(circuitInput, null, 2)
);


console.log("Issuer credential created successfully.");
console.log("Updated:", INPUT_FILE);