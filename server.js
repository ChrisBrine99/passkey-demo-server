const express       = require("express");
const cors          = require("cors");
const cookieParser  = require("cookie-parser");
const {
    getUserByEmail,
    getUserByID,
    createUser,
    updateUserCounter
} = require("./database");
const { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } = require("@simplewebauthn/server");

const app = express();
app.use(express.json());
app.use(cookieParser());

const CLIENT_URL    = "http://localhost:3000";
const RP_ID         = "localhost";
const PORT          = 8080;

app.use(cors({ origin : CLIENT_URL, credentials : true }));

app.get("/register", async (request, response) => {
    const email = request.query.email;
    if (!email){
        return response.status(400).json({ error : "Email is required!" });
    }

    if (getUserByEmail(email) != null){
        return response.status(400).json({ error : "User already exists!" });
    }

    const options = await generateRegistrationOptions({
        rpID        : RP_ID,
        rpName      : "Test Webauth App",
        userName    : email,
    });

    response.cookie("registerInfo", JSON.stringify({
        userId      : options.user.id,
        email       : email,
        challenge   : options.challenge
    }), { httpOnly : true , maxAge : 60000, secure : true });

    response.json(options);
});

app.post("/register", async (request, response) => {
    const registerInfo = JSON.parse(request.cookies.registerInfo);
    if (!registerInfo) {
        return response.status(400).json({ error : "Registration info not found!" });
    }

    const verification = await verifyRegistrationResponse({
        response            : request.body,
        expectedChallenge   : registerInfo.challenge,
        expectedOrigin      : CLIENT_URL,
        expectedRPID        : RP_ID
    });

    if (verification.verified) {
        createUser(registerInfo.userId, registerInfo.email, {
            id          : verification.registrationInfo.credential.id,
            publicKey   : verification.registrationInfo.credential.publicKey,
            counter     : verification.registrationInfo.credential.counter,
            deviceType  : verification.registrationInfo.credentialDeviceType,
            backedUp    : verification.registrationInfo.credentialBackedUp,
            transports  : request.body.transports
        });
        console.log(getUserByEmail(registerInfo.email));
        response.clearCookie("registerInfo");

        return response.status(200).json({
            verified : verification.verified
        });
    }
    return response.status(400).json({ verified : false, error : "Verification failed!" });
});

app.get("/authenticate", async (request, response) => {
    const email = request.query.email;
    if (!email){
        return response.status(400).json({ error : "Email is required!" });
    }

    const user = getUserByEmail(email);
    if (user == null){
        return response.status(400).json({ error : "No user for this email!" });
    }

    const options = await generateAuthenticationOptions({
        rpID : RP_ID,
        allowCredentials : [
            { id : user.passkey.id, type : "public-key", transport : user.passkey.transports }
        ]
    });

    response.cookie("authInfo", JSON.stringify({
        userId      : user.id,
        challenge   : options.challenge,
    }), { httpOnly : true, maxAge : 60000, secure : true });

    response.json(options);
});

app.post("/authenticate", async (request, response) => {
    const authInfo = JSON.parse(request.cookies.authInfo);
    if (!authInfo) {
        return response.status(400).json({ error : "Authentication info not found!" });
    }

    const user = getUserByID(authInfo.userId);
    if (user == null || user.passkey.id != request.body.id){
        return response.status(400).json({ error : "Invalid user!" });
    }

    const verification = await verifyAuthenticationResponse({
        response            : request.body,
        expectedChallenge   : authInfo.challenge,
        expectedOrigin      : CLIENT_URL,
        expectedRPID        : RP_ID,
        credential : {
            id          : user.passkey.id,
            publicKey   : user.passkey.publicKey,
            counter     : user.passkey.counter,
            transports  : user.passkey.transports
        }
    });

    if (verification.verified) {
        updateUserCounter(user.id, verification.authenticationInfo.newCounter);
        response.clearCookie("authInfo");

        return response.status(200).json({
            verified : verification.verified
        });
    }
    return response.status(400).json({ verified : false, error : "Verification failed!" });
});

app.listen(PORT, () => {
    console.log("Server is successfully running on port " + PORT);
});