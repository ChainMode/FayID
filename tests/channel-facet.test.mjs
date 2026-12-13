import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import {
  ChannelFacetVault,
  MonotonicRevocationList,
  PLATFORM_CATEGORIES,
  channelFacetErrorCodes,
  createFayIdVerifier,
  deriveChannelFacet,
  deriveEntityKeypair,
  issuePlatformRegistration,
  matchesChannelFacetPublicKey,
  parseChannelFacetId,
  signFayIdRequest,
  verifyChannelFacetSignature,
  verifyPlatformRegistration,
} from "../src/index.mjs";

function makeFixture() {
  const masterSeed = Buffer.alloc(32, 0x42);
  const human = deriveEntityKeypair(masterSeed, "hid", 0).value;
  const ifay = deriveEntityKeypair(masterSeed, "ifay", "personal-assistant-01").value;
  const platformSeed = Buffer.alloc(32, 0x99);
  const platformKey = deriveEntityKeypair(platformSeed, "org", "zhipin").value;
  return {
    masterSeed,
    human: { ...human, id: human.entityId },
    ifay: { ...ifay, id: ifay.entityId },
    platformKey,
  };
}

test("Channel Facet (chn_): deterministic HKDF derivation, unlinkability across platforms, and zero root ID leakage", () => {
  const { masterSeed, ifay } = makeFixture();
  const nonceA = Buffer.alloc(16, 0x11);
  const nonceB = Buffer.alloc(16, 0x11); // even with same nonce, different platform MUST produce unlinkable chn_

  const facetA1 = deriveChannelFacet({
    masterSeed,
    ownerFayId: ifay.id,
    platformId: "org_zhipin",
    epochNonce: nonceA,
    issuedAtSec: 1_700_000_000,
  });
  const facetA2 = deriveChannelFacet({
    masterSeed,
    ownerFayId: ifay.id,
    platformId: "org_zhipin",
    epochNonce: nonceA,
    issuedAtSec: 1_700_000_000,
  });
  const facetB = deriveChannelFacet({
    masterSeed,
    ownerFayId: ifay.id,
    platformId: "org_github-community",
    epochNonce: nonceB,
    issuedAtSec: 1_700_000_000,
  });

  assert.equal(facetA1.ok, true);
  assert.equal(facetA2.ok, true);
  assert.equal(facetB.ok, true);

  // Deterministic for identical inputs
  assert.equal(facetA1.value.channelId, facetA2.value.channelId);
  assert.equal(facetA1.value.publicKeyHex, facetA2.value.publicKeyHex);

  // Unlinkable across distinct platforms
  assert.notEqual(facetA1.value.channelId, facetB.value.channelId);
  assert.notEqual(facetA1.value.publicKeyHex, facetB.value.publicKeyHex);

  // Valid chn_ format & self-certifying public key
  const parsed = parseChannelFacetId(facetA1.value.channelId);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.value.kind, "CHANNEL_FACET");
  assert.equal(
    matchesChannelFacetPublicKey(facetA1.value.channelId, facetA1.value.publicKeyHex),
    true,
  );

  // Zero root ID leakage in public descriptor
  const descJson = JSON.stringify(facetA1.value.toPublicDescriptor());
  assert.equal(descJson.includes(ifay.id), false);
  assert.equal(descJson.includes("hid_"), false);
  assert.equal(descJson.includes("ifay_"), false);
});

test("Channel Facet (chn_): rejects hid_ as direct owner and enforces unilateral local key destruction", () => {
  const { masterSeed, human, ifay } = makeFixture();
  const badOwner = deriveChannelFacet({
    masterSeed,
    ownerFayId: human.id,
    platformId: "org_zhipin",
  });
  assert.equal(badOwner.ok, false);
  assert.equal(badOwner.error, channelFacetErrorCodes.CHANNEL_FACET_OWNER_NOT_ALLOWED);

  const facet = deriveChannelFacet({
    masterSeed,
    ownerFayId: ifay.id,
    platformId: "org_zhipin",
    epochNonce: randomBytes(16),
  });
  assert.equal(facet.ok, true);

  const payload = Buffer.from("hello-hr", "utf8");
  const sig = facet.value.signPayload(payload);
  const revList = new MonotonicRevocationList();

  const verifiedBefore = verifyChannelFacetSignature({
    channelId: facet.value.channelId,
    channelPublicKeyHex: facet.value.publicKeyHex,
    payloadBytes: payload,
    signatureHex: sig.toString("hex"),
    revocationList: revList,
  });
  assert.equal(verifiedBefore.ok, true);

  // Unilateral immediate local destruction
  const burnRes = facet.value.destroy(1_700_000_100);
  assert.equal(burnRes.ok, true);
  assert.equal(facet.value.destroyed, true);
  assert.throws(
    () => facet.value.signPayload(payload),
    (err) => err && err.code === channelFacetErrorCodes.CHANNEL_FACET_DESTROYED,
  );

  // Once added to revocation list, even previously signed payloads are rejected
  revList.revoke(facet.value.channelId, { reason: "platform-sever" });
  const verifiedAfter = verifyChannelFacetSignature({
    channelId: facet.value.channelId,
    channelPublicKeyHex: facet.value.publicKeyHex,
    payloadBytes: payload,
    signatureHex: sig.toString("hex"),
    revocationList: revList,
  });
  assert.equal(verifiedAfter.ok, false);
  assert.equal(verifiedAfter.error, channelFacetErrorCodes.CHANNEL_FACET_REVOKED);
});

test("ChannelFacetVault: strictly enforces 1-platform-1-facet, unilateral burn, and clean rotation", () => {
  const { masterSeed, ifay } = makeFixture();
  const revList = new MonotonicRevocationList();
  const vault = new ChannelFacetVault({
    masterSeed,
    ownerFayId: ifay.id,
    revocationList: revList,
  });

  const first = vault.openPlatformFacet("org_zhipin", { issuedAtSec: 1_700_000_000 });
  assert.equal(first.ok, true);

  // 1-platform-1-facet: opening a second active facet on the same platform MUST fail
  const duplicate = vault.openPlatformFacet("org_zhipin", { issuedAtSec: 1_700_000_010 });
  assert.equal(duplicate.ok, false);
  assert.equal(duplicate.error, channelFacetErrorCodes.CHANNEL_PLATFORM_ALREADY_ACTIVE);

  // Different platform succeeds independently
  const secondPlatform = vault.openPlatformFacet("org_tech-forum", { issuedAtSec: 1_700_000_010 });
  assert.equal(secondPlatform.ok, true);
  assert.equal(vault.listActiveFacets().length, 2);

  // Unilateral burn of org_zhipin destroys its key and revokes ONLY org_zhipin
  const burned = vault.burnPlatformFacet("org_zhipin", {
    nowSec: 1_700_000_050,
    reason: "left-job-board",
  });
  assert.equal(burned.ok, true);
  assert.equal(burned.value.channelId, first.value.channelId);
  assert.equal(vault.isFacetActive(first.value.channelId), false);
  assert.equal(vault.isFacetActive(secondPlatform.value.channelId), true);
  assert.equal(revList.isRevoked(first.value.channelId), true);
  assert.equal(revList.isRevoked(secondPlatform.value.channelId), false);

  // Re-opening on org_zhipin after burn yields a brand new unlinkable channelId
  const reopened = vault.openPlatformFacet("org_zhipin", { issuedAtSec: 1_700_000_100 });
  assert.equal(reopened.ok, true);
  assert.notEqual(reopened.value.channelId, first.value.channelId);

  // Atomic rotation burns previous and opens fresh
  const rotated = vault.rotatePlatformFacet("org_zhipin", { issuedAtSec: 1_700_000_200 });
  assert.equal(rotated.ok, true);
  assert.equal(rotated.value.previousBurned.channelId, reopened.value.channelId);
  assert.notEqual(rotated.value.facet.channelId, reopened.value.channelId);
  assert.equal(vault.isFacetActive(reopened.value.channelId), false);
  assert.equal(vault.isFacetActive(rotated.value.facet.channelId), true);
});

test("Channel Facet (chn_) integrates seamlessly with PlatformRegistration and Verify with FayID middleware", () => {
  const { masterSeed, ifay, platformKey } = makeFixture();
  const revList = new MonotonicRevocationList();
  const vault = new ChannelFacetVault({
    masterSeed,
    ownerFayId: ifay.id,
    revocationList: revList,
  });

  const facet = vault.openPlatformFacet("org_zhipin", { issuedAtSec: 1_700_000_000 });
  assert.equal(facet.ok, true);

  // Dual-signed platform registration using chn_ instead of raw ifay_
  const reg = issuePlatformRegistration({
    subjectId: facet.value.channelId,
    subjectSigner: facet.value,
    platformId: "org_zhipin",
    platformCategory: PLATFORM_CATEGORIES.SERVICE,
    platformSigner: platformKey,
    handle: "senior-rust-candidate",
    scopes: ["jobs:discoverable", "jobs:chat"],
    issuedAtSec: 1_700_000_000,
    expiresAtSec: 1_700_086_400,
  });
  assert.equal(reg.ok, true);
  assert.equal(reg.value.subjectKind, "CHANNEL_FACET");
  assert.equal(JSON.stringify(reg.value).includes(ifay.id), false);

  const verifiedReg = verifyPlatformRegistration(reg.value, {
    revocationList: revList,
    nowSec: 1_700_000_010,
  });
  assert.equal(verifiedReg.ok, true);

  // Verify with FayID HTTP middleware accepts chn_ Holder-of-Key requests
  const verifier = createFayIdVerifier({
    revocationList: revList,
    trustedPlatformKeys: { org_zhipin: platformKey.publicKeyHex },
    requiredPlatformId: "org_zhipin",
  });

  const headers = signFayIdRequest({
    method: "POST",
    url: "/api/apply",
    body: { role: "staff-engineer" },
    presenterId: facet.value.channelId,
    signer: facet.value,
    registrations: [reg.value],
    nowSec: 1_700_000_020,
  });
  const okReq = verifier.verifyRequest({
    method: "POST",
    url: "/api/apply",
    headers,
    body: { role: "staff-engineer" },
    nowSec: 1_700_000_025,
  });
  assert.equal(okReq.ok, true);
  assert.equal(okReq.value.subjectKind, "CHANNEL_FACET");
  assert.equal(okReq.value.subjectRef, facet.value.channelId);

  // Prepare a second valid request (fresh nonce) before burning to verify IDENTITY_REVOKED takes effect
  const headers2 = signFayIdRequest({
    method: "POST",
    url: "/api/apply",
    body: { role: "staff-engineer" },
    presenterId: facet.value.channelId,
    signer: facet.value,
    registrations: [reg.value],
    nowSec: 1_700_000_026,
  });

  // Burning the channel facet immediately causes Verify with FayID to fail closed with IDENTITY_REVOKED
  vault.burnPlatformFacet("org_zhipin", { nowSec: 1_700_000_030, reason: "sever-channel" });
  const afterBurn = verifier.verifyRequest({
    method: "POST",
    url: "/api/apply",
    headers: headers2,
    body: { role: "staff-engineer" },
    nowSec: 1_700_000_035,
  });
  assert.equal(afterBurn.ok, false);
  assert.equal(afterBurn.error, "IDENTITY_REVOKED");
});
