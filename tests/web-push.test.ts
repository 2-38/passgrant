import { base64UrlEncode, bytesToUtf8, randomBytes } from "@passgrant/core";
import {
  createVapidAuthorizationHeader,
  decryptWebPushPayload,
  encryptWebPushPayload,
  generateVapidKeyPair,
  verifyVapidJwt,
} from "@passgrant/core/web-push";
import { describe, expect, it } from "vitest";

describe("@passgrant/core/web-push (RFC 8292 VAPID + RFC 8291 aes128gcm)", () => {
  it("generates and verifies VAPID ES256 JWTs and rejects wrong audience or expiry", async () => {
    const vapid = await generateVapidKeyPair();
    const endpoint = "https://push.example.com/v2/subscription/abc123";
    const now = 1766200000;

    const { authorization, jwt } = await createVapidAuthorizationHeader({
      endpoint,
      subject: "mailto:security@passgrant.example",
      vapidPrivateKeyJwk: vapid.privateKeyJwk,
      vapidPublicKey: vapid.publicKey,
      ttlSeconds: 600,
      now,
    });

    expect(authorization.startsWith("vapid t=")).toBe(true);
    expect(authorization.includes(`, k=${vapid.publicKey}`)).toBe(true);

    const ok = await verifyVapidJwt({
      jwt,
      vapidPublicKey: vapid.publicKey,
      expectedAudience: "https://push.example.com",
      now: now + 100,
    });
    expect(ok.valid).toBe(true);
    expect(ok.payload?.sub).toBe("mailto:security@passgrant.example");

    const wrongAud = await verifyVapidJwt({
      jwt,
      vapidPublicKey: vapid.publicKey,
      expectedAudience: "https://other.example.com",
      now: now + 100,
    });
    expect(wrongAud.valid).toBe(false);

    const expired = await verifyVapidJwt({
      jwt,
      vapidPublicKey: vapid.publicKey,
      expectedAudience: "https://push.example.com",
      now: now + 601,
    });
    expect(expired.valid).toBe(false);
  });

  it("encrypts and decrypts RFC 8291 aes128gcm push payloads round-trip and fails closed on tampering", async () => {
    const uaKeyPair = (await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"],
    )) as CryptoKeyPair;
    const uaPublicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", uaKeyPair.publicKey));
    const authSecret = randomBytes(16);

    const message = JSON.stringify({
      title: "本番デプロイ承認",
      verificationCode: "K7M2-P9QX",
      approvalUrl: "/approve/apr_push_01",
    });

    const encrypted = await encryptWebPushPayload({
      payload: message,
      subscription: {
        endpoint: "https://push.example.com/sub/1",
        keys: {
          p256dh: base64UrlEncode(uaPublicRaw),
          auth: base64UrlEncode(authSecret),
        },
      },
    });

    expect(encrypted.headers["Content-Encoding"]).toBe("aes128gcm");
    expect(encrypted.body.byteLength).toBeGreaterThan(86);

    const decrypted = await decryptWebPushPayload({
      body: encrypted.body,
      uaPrivateKey: uaKeyPair.privateKey,
      uaPublicKey: uaPublicRaw,
      authSecret,
    });
    expect(bytesToUtf8(decrypted)).toBe(message);

    // 1-byte ciphertext tamper must fail decryption
    const tampered = new Uint8Array(encrypted.body);
    tampered[tampered.length - 1] = (tampered[tampered.length - 1]! ^ 0x01) & 0xff;
    await expect(
      decryptWebPushPayload({
        body: tampered,
        uaPrivateKey: uaKeyPair.privateKey,
        uaPublicKey: uaPublicRaw,
        authSecret,
      }),
    ).rejects.toThrow();

    // Wrong auth secret must fail decryption
    await expect(
      decryptWebPushPayload({
        body: encrypted.body,
        uaPrivateKey: uaKeyPair.privateKey,
        uaPublicKey: uaPublicRaw,
        authSecret: randomBytes(16),
      }),
    ).rejects.toThrow();
  });
});
