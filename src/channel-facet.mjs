import {
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  randomBytes,
  sign,
} from "node:crypto";
import { err, errorCodes, ok } from "../schema/draft/testkit/reference/fayid.js";
import {
  accountErrorCodes,
  base32EncodeNoPad,
  canonicalizeJcs,
  parseCanonicalFayID,
  verifyEd25519Signature,
} from "./fayid-toolkit.mjs";

export const CHANNEL_FACET_PREFIX = "chn_";
export const CHANNEL_FACET_DOMAIN = "ifay.fayid.channel-facet.v1";
export const CHANNEL_FACET_DEFAULT_TTL_SEC = 86_400; // 24 hours

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const CHANNEL_FACET_RE = /^chn_[a-z2-7]{16,64}$/;

export const channelFacetErrorCodes = Object.freeze({
  ...accountErrorCodes,
  CHANNEL_FACET_INVALID: "CHANNEL_FACET_INVALID",
  CHANNEL_FACET_OWNER_NOT_ALLOWED: "CHANNEL_FACET_OWNER_NOT_ALLOWED",
  CHANNEL_FACET_DESTROYED: "CHANNEL_FACET_DESTROYED",
  CHANNEL_FACET_EXPIRED: "CHANNEL_FACET_EXPIRED",
  CHANNEL_FACET_REVOKED: "CHANNEL_FACET_REVOKED",
  CHANNEL_PLATFORM_ALREADY_ACTIVE: "CHANNEL_PLATFORM_ALREADY_ACTIVE",
  CHANNEL_PLATFORM_NOT_FOUND: "CHANNEL_PLATFORM_NOT_FOUND",
  CHANNEL_SCOPE_REQUIRED: "CHANNEL_SCOPE_REQUIRED",
});

/**
 * Normalizes a platform/channel scope identifier (e.g. `org_zhipin` or `platform:zhipin.example`).
 * @param {string} platformId
 */
export function normalizeChannelPlatformId(platformId) {
  if (typeof platformId !== "string" || platformId.trim().length === 0) {
    return err(channelFacetErrorCodes.CHANNEL_SCOPE_REQUIRED);
  }
  const normalized = platformId.trim().toLowerCase();
  if (/\bhid_[a-z2-7]{16,}\b/i.test(normalized)) {
    return err(channelFacetErrorCodes.CHANNEL_FACET_OWNER_NOT_ALLOWED);
  }
  return ok(normalized);
}

/**
 * Parses and validates a canonical Channel Facet identifier (`chn_<base32>`).
 * @param {string} input
 */
export function parseChannelFacetId(input) {
  if (typeof input !== "string" || input.trim().length === 0) {
    return err(errorCodes.MALFORMED_FAYID_STRING);
  }
  const normalized = input.trim().toLowerCase();
  if (!CHANNEL_FACET_RE.test(normalized)) {
    return err(errorCodes.MALFORMED_FAYID_STRING);
  }
  return ok({ kind: "CHANNEL_FACET", value: normalized });
}

/**
 * Verifies that a 32-byte Ed25519 public key self-certifies a `chn_<base32>` Channel Facet ID.
 * @param {string} channelId
 * @param {Uint8Array | string} publicKeyRawOrHex
 */
export function matchesChannelFacetPublicKey(channelId, publicKeyRawOrHex) {
  const parsed = parseChannelFacetId(channelId);
  if (!parsed.ok) return false;
  const pubRaw =
    typeof publicKeyRawOrHex === "string"
      ? Buffer.from(publicKeyRawOrHex, "hex")
      : Buffer.from(publicKeyRawOrHex);
  if (pubRaw.length !== 32) return false;
  const digest = createHash("sha256").update(pubRaw).digest();
  const expected = `${CHANNEL_FACET_PREFIX}${base32EncodeNoPad(digest)}`;
  return expected === parsed.value.value;
}

/**
 * Derives a one-way, unlinkable, platform-scoped Channel Facet (`chn_<base32>`) and its isolated
 * Ed25519 keypair from the owner's master seed via HKDF-SHA256.
 *
 * Security invariants:
 * - Neither `ownerFayId` (`ifay_`/`cofay_`) nor `hid_` is ever embedded in the channel ID or public descriptor.
 * - Two facets derived for different platforms (or different `epochNonce`) are cryptographically unlinkable.
 * - Calling `destroy()` zeroes the derived 32-byte seed in memory and permanently disables signing.
 */
export function deriveChannelFacet({
  masterSeed,
  ownerFayId,
  platformId,
  epochNonce = randomBytes(16),
  issuedAtSec = Math.floor(Date.now() / 1000),
  ttlSec = CHANNEL_FACET_DEFAULT_TTL_SEC,
}) {
  const seedBuf = Buffer.isBuffer(masterSeed)
    ? masterSeed
    : masterSeed instanceof Uint8Array
      ? Buffer.from(masterSeed)
      : null;
  if (!seedBuf || seedBuf.length < 32) {
    return err(errorCodes.INSUFFICIENT_ENTROPY);
  }

  const parsedOwner = parseCanonicalFayID(ownerFayId);
  if (
    !parsedOwner.ok ||
    (parsedOwner.value.kind !== "IFAY_ID" && parsedOwner.value.kind !== "COFAY_ID")
  ) {
    return err(channelFacetErrorCodes.CHANNEL_FACET_OWNER_NOT_ALLOWED);
  }

  const normPlatform = normalizeChannelPlatformId(platformId);
  if (!normPlatform.ok) {
    return normPlatform;
  }

  if (typeof ttlSec !== "number" || !Number.isFinite(ttlSec) || ttlSec <= 0) {
    return err(channelFacetErrorCodes.CHANNEL_FACET_INVALID);
  }

  const nonceBuf =
    typeof epochNonce === "string"
      ? Buffer.from(epochNonce, "hex")
      : Buffer.from(epochNonce);
  if (nonceBuf.length < 16) {
    return err(errorCodes.INSUFFICIENT_ENTROPY);
  }
  const epochNonceHex = nonceBuf.toString("hex");

  const salt = Buffer.from(`channel:${normPlatform.value}:${epochNonceHex}`, "utf8");
  const info = Buffer.from(`${CHANNEL_FACET_DOMAIN}|${parsedOwner.value.value}`, "utf8");
  const derivedSeed = Buffer.from(hkdfSync("sha256", seedBuf, salt, info, 32));

  let privKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, derivedSeed]),
    format: "der",
    type: "pkcs8",
  });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: "der", type: "spki" });
  const publicKeyRaw = Buffer.from(spki.subarray(spki.length - 32));
  const publicKeyHex = publicKeyRaw.toString("hex");
  const channelId = `${CHANNEL_FACET_PREFIX}${base32EncodeNoPad(
    createHash("sha256").update(publicKeyRaw).digest(),
  )}`;

  let destroyed = false;
  let destroyedAtSec = null;
  const expiresAtSec = issuedAtSec + ttlSec;

  const handle = {
    version: "1.0",
    domain: CHANNEL_FACET_DOMAIN,
    channelId,
    platformId: normPlatform.value,
    epochNonceHex,
    publicKeyRaw,
    publicKeyHex,
    issuedAtSec,
    expiresAtSec,
    get destroyed() {
      return destroyed;
    },
    get destroyedAtSec() {
      return destroyedAtSec;
    },
    signPayload(payloadBytes) {
      if (destroyed || !privKey) {
        const error = new Error(`Channel facet ${channelId} has been destroyed`);
        error.code = channelFacetErrorCodes.CHANNEL_FACET_DESTROYED;
        throw error;
      }
      return sign(null, Buffer.from(payloadBytes), privKey);
    },
    signJson(obj) {
      return this.signPayload(Buffer.from(canonicalizeJcs(obj), "utf8"));
    },
    destroy(nowSec = Math.floor(Date.now() / 1000)) {
      if (!destroyed) {
        derivedSeed.fill(0);
        privKey = null;
        destroyed = true;
        destroyedAtSec = nowSec;
      }
      return ok({
        channelId,
        platformId: normPlatform.value,
        destroyed: true,
        destroyedAtSec,
      });
    },
    toPublicDescriptor() {
      return Object.freeze({
        version: "1.0",
        domain: CHANNEL_FACET_DOMAIN,
        channelId,
        channelPublicKeyHex: publicKeyHex,
        platformId: normPlatform.value,
        issuedAtSec,
        expiresAtSec,
      });
    },
  };

  return ok(handle);
}

/**
 * Verifies a signed payload allegedly produced by a `chn_<base32>` Channel Facet.
 */
export function verifyChannelFacetSignature({
  channelId,
  channelPublicKeyHex,
  payloadBytes,
  signatureHex,
  revocationList = null,
}) {
  if (!matchesChannelFacetPublicKey(channelId, channelPublicKeyHex)) {
    return err(channelFacetErrorCodes.CHANNEL_FACET_INVALID);
  }
  const normId = channelId.trim().toLowerCase();
  if (revocationList && revocationList.isRevoked(normId)) {
    return err(channelFacetErrorCodes.CHANNEL_FACET_REVOKED);
  }
  const pubRaw =
    typeof channelPublicKeyHex === "string"
      ? Buffer.from(channelPublicKeyHex, "hex")
      : Buffer.from(channelPublicKeyHex);
  const sigBuf =
    typeof signatureHex === "string"
      ? Buffer.from(signatureHex, "hex")
      : Buffer.from(signatureHex);
  const valid = verifyEd25519Signature(pubRaw, payloadBytes, sigBuf);
  if (!valid) {
    return err(errorCodes.OWNERSHIP_NOT_PROVEN);
  }
  return ok({
    channelId: normId,
    channelPublicKeyHex: channelPublicKeyHex.toLowerCase(),
  });
}

/**
 * Local 1-Platform-1-Facet Vault enforcing:
 * 1. At most ONE active `chn_` facet per `platformId` at any time (no multi-sockpuppet per platform).
 * 2. Immediate local unilateral key destruction (`burnPlatformFacet`) regardless of platform reachability.
 */
export class ChannelFacetVault {
  constructor({ masterSeed, ownerFayId, revocationList = null }) {
    const seedBuf = Buffer.isBuffer(masterSeed)
      ? Buffer.from(masterSeed)
      : masterSeed instanceof Uint8Array
        ? Buffer.from(masterSeed)
        : null;
    if (!seedBuf || seedBuf.length < 32) {
      throw new Error("ChannelFacetVault requires a >=32-byte masterSeed");
    }
    const parsedOwner = parseCanonicalFayID(ownerFayId);
    if (
      !parsedOwner.ok ||
      (parsedOwner.value.kind !== "IFAY_ID" && parsedOwner.value.kind !== "COFAY_ID")
    ) {
      throw new Error("ChannelFacetVault ownerFayId must be an ifay_ or cofay_ identifier");
    }
    this._masterSeed = seedBuf;
    this.ownerFayId = parsedOwner.value.value;
    this.revocationList = revocationList;
    /** @type {Map<string, ReturnType<typeof deriveChannelFacet>["value"]>} */
    this._activeByPlatform = new Map();
    /** @type {Map<string, ReturnType<typeof deriveChannelFacet>["value"]>} */
    this._byChannelId = new Map();
    /** @type {Map<string, { channelId: string; platformId: string; burnedAtSec: number; reason: string }>} */
    this._burnedHistory = new Map();
  }

  /**
   * Opens a new `chn_` facet for a platform. Enforces 1-platform-1-facet strictly.
   */
  openPlatformFacet(platformId, options = {}) {
    const normPlatform = normalizeChannelPlatformId(platformId);
    if (!normPlatform.ok) return normPlatform;

    const existing = this._activeByPlatform.get(normPlatform.value);
    if (existing && !existing.destroyed) {
      return err(channelFacetErrorCodes.CHANNEL_PLATFORM_ALREADY_ACTIVE);
    }

    const derived = deriveChannelFacet({
      masterSeed: this._masterSeed,
      ownerFayId: this.ownerFayId,
      platformId: normPlatform.value,
      epochNonce: options.epochNonce ?? randomBytes(16),
      issuedAtSec: options.issuedAtSec ?? Math.floor(Date.now() / 1000),
      ttlSec: options.ttlSec ?? CHANNEL_FACET_DEFAULT_TTL_SEC,
    });
    if (!derived.ok) return derived;

    this._activeByPlatform.set(normPlatform.value, derived.value);
    this._byChannelId.set(derived.value.channelId, derived.value);
    return derived;
  }

  /**
   * Unilaterally destroys the active `chn_` key for `platformId` immediately on the local device.
   * Safe to call even when the remote platform is offline or refuses checkout.
   */
  burnPlatformFacet(platformId, options = {}) {
    const normPlatform = normalizeChannelPlatformId(platformId);
    if (!normPlatform.ok) return normPlatform;

    const existing = this._activeByPlatform.get(normPlatform.value);
    if (!existing) {
      return err(channelFacetErrorCodes.CHANNEL_PLATFORM_NOT_FOUND);
    }

    const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
    const reason = options.reason ?? "unilateral-local-burn";
    existing.destroy(nowSec);
    this._activeByPlatform.delete(normPlatform.value);

    const record = Object.freeze({
      channelId: existing.channelId,
      platformId: normPlatform.value,
      burnedAtSec: nowSec,
      reason,
    });
    this._burnedHistory.set(existing.channelId, record);

    const targetRevList = options.revocationList ?? this.revocationList;
    if (targetRevList) {
      targetRevList.revoke(existing.channelId, { reason, revokedAtSec: nowSec });
    }

    return ok(record);
  }

  /**
   * Atomically burns any existing facet for `platformId` and derives a fresh unlinkable facet.
   */
  rotatePlatformFacet(platformId, options = {}) {
    const normPlatform = normalizeChannelPlatformId(platformId);
    if (!normPlatform.ok) return normPlatform;

    let burned = null;
    if (this._activeByPlatform.has(normPlatform.value)) {
      const burnRes = this.burnPlatformFacet(normPlatform.value, {
        reason: options.reason ?? "facet-rotation",
        nowSec: options.issuedAtSec ?? Math.floor(Date.now() / 1000),
        revocationList: options.revocationList,
      });
      if (!burnRes.ok) return burnRes;
      burned = burnRes.value;
    }
    const opened = this.openPlatformFacet(normPlatform.value, options);
    if (!opened.ok) return opened;
    return ok({ facet: opened.value, previousBurned: burned });
  }

  getActiveFacet(platformId) {
    const normPlatform = normalizeChannelPlatformId(platformId);
    if (!normPlatform.ok) return null;
    const facet = this._activeByPlatform.get(normPlatform.value) ?? null;
    return facet && !facet.destroyed ? facet : null;
  }

  getFacetById(channelId) {
    if (typeof channelId !== "string") return null;
    return this._byChannelId.get(channelId.trim().toLowerCase()) ?? null;
  }

  isFacetActive(channelId) {
    const facet = this.getFacetById(channelId);
    return Boolean(facet && !facet.destroyed);
  }

  listActiveFacets() {
    return Array.from(this._activeByPlatform.values())
      .filter((f) => !f.destroyed)
      .map((f) => f.toPublicDescriptor());
  }

  listBurnedFacets() {
    return Array.from(this._burnedHistory.values());
  }
}
