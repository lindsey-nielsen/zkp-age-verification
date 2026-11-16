pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";

template AgeCredentialPresenceCheck() {

    // PUBLIC  INPUTS ---------------------------------------------------------------

    // Age requirement
    signal input cutoff;

    // Issuer public key
    signal input issuerAx;
    signal input issuerAy;

    // Verification session
    signal input n_V;
    signal input sid;

    // Presence Attester public key
    signal input attesterAx;
    signal input attesterAy;

    // Credential-bearing device public key
    signal input pkPx;
    signal input pkPy;

    // PRIVATE INPUTS ---------------------------------------------------------------

    // Credential information
    signal input dob;

    // Presence information
    signal input region_B;
    signal input region_P;

    // Issuer signature
    signal input sigR8x;
    signal input sigR8y;
    signal input sigS;

    // Browser presence signature
    signal input browserSigR8x;
    signal input browserSigR8y;
    signal input browserSigS;

    // Device presence signature
    signal input deviceSigR8x;
    signal input deviceSigR8y;
    signal input deviceSigS;

    // AGE CHECK --------------------------------------------------------------------
    component ageCheck = LessEqThan(32);

    ageCheck.in[0] <== dob;
    ageCheck.in[1] <== cutoff;

    ageCheck.out === 1;

    // REGION CHECK -----------------------------------------------------------------
    region_B === region_P;

    // CREDENTIAL CHECK -------------------------------------------------------------
    // Hash the private DOB
    component credentialHash = Poseidon(1);
    credentialHash.inputs[0] <== dob;

    // Verify that the issuer signed that DOB hash
    component issuerSignature = EdDSAPoseidonVerifier();

    issuerSignature.enabled <== 1;
    issuerSignature.Ax <== issuerAx;
    issuerSignature.Ay <== issuerAy;
    issuerSignature.R8x <== sigR8x;
    issuerSignature.R8y <== sigR8y;
    issuerSignature.S <== sigS;
    issuerSignature.M <== credentialHash.out;

    // BROWSER PRESENCE MESSAGE -----------------------------------------------------

    // 1 identifies this as browser presence evidence
    component browserPresenceHash = Poseidon(4);

    browserPresenceHash.inputs[0] <== 1;
    browserPresenceHash.inputs[1] <== region_B;
    browserPresenceHash.inputs[2] <== n_V;
    browserPresenceHash.inputs[3] <== sid;

    component browserPresenceSignature = EdDSAPoseidonVerifier();

    browserPresenceSignature.enabled <== 1;
    browserPresenceSignature.Ax <== attesterAx;
    browserPresenceSignature.Ay <== attesterAy;
    browserPresenceSignature.R8x <== browserSigR8x;
    browserPresenceSignature.R8y <== browserSigR8y;
    browserPresenceSignature.S <== browserSigS;
    browserPresenceSignature.M <== browserPresenceHash.out;

    // DEVICE PRESENCE MESSAGE --------------------------------------------------------

    // 2 identifies this as device presence evidence
    component devicePresenceHash = Poseidon(6);

    devicePresenceHash.inputs[0] <== 2;
    devicePresenceHash.inputs[1] <== region_P;
    devicePresenceHash.inputs[2] <== n_V;
    devicePresenceHash.inputs[3] <== sid;
    devicePresenceHash.inputs[4] <== pkPx;
    devicePresenceHash.inputs[5] <== pkPy;

    component devicePresenceSignature = EdDSAPoseidonVerifier();

    devicePresenceSignature.enabled <== 1;
    devicePresenceSignature.Ax <== attesterAx;
    devicePresenceSignature.Ay <== attesterAy;
    devicePresenceSignature.R8x <== deviceSigR8x;
    devicePresenceSignature.R8y <== deviceSigR8y;
    devicePresenceSignature.S <== deviceSigS;
    devicePresenceSignature.M <== devicePresenceHash.out;
}

component main {
    public [
        cutoff,
        issuerAx,
        issuerAy,
        n_V,
        sid,
        attesterAx,
        attesterAy,
        pkPx,
        pkPy
    ]
} = AgeCredentialPresenceCheck();