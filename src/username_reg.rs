//! Username-claim receipts — `{protocol_namespace}/username-reg/1.0`.
//!
//! The relay countersigns username claims with a first-seen timestamp,
//! giving free-tier users a trusted ordering signal (tier 1) between
//! bare self-asserted claims (tier 0) and Cardano-anchored claims
//! (tier 2). Wire format matches `domain::username_claim` in the main
//! app — the repos share no code, only the JSON/CBOR shape.
//!
//! First-seen semantics:
//!   - First claim ever seen for a username → receipt granted, row
//!     persisted.
//!   - Same DID again (refresh/republish) → the ORIGINAL receipt is
//!     re-issued; refreshing never resets priority.
//!   - Different DID → refused, with the existing holder's first-seen
//!     time so the client can explain the conflict.
//!
//! Receipts persist in [`crate::store::RegistryStore`], which also mirrors
//! Kademlia records so the DHT survives relay restarts (the kad store itself
//! is in-memory).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Protocol suffix appended to the network's `protocol_namespace`
/// (`{protocol_namespace}/username-reg/1.0`).
pub const PROTOCOL_SUFFIX: &str = "username-reg/1.0";

/// Grace window before a released username frees up (mirrors the main
/// app's `RELEASE_GRACE_SECS`).
pub const RELEASE_GRACE_SECS: i64 = 30 * 24 * 3600;

/// When a name released at `released_at` frees up. The release time is
/// owner-signed and unchecked, so the sum saturates: a release dated near
/// the end of time keeps the name held rather than wrapping into the past.
pub(crate) fn release_frees_at(released_at: i64) -> i64 {
    released_at.saturating_add(RELEASE_GRACE_SECS)
}

// ── Wire types (mirror the main app's domain::username_claim) ──────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RelayReceipt {
    pub relay_peer_id: String,
    pub received_at: i64,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Release {
    pub released_at: i64,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CardanoAnchor {
    pub tx_hash: String,
    pub slot: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UsernameClaim {
    pub version: u32,
    pub username: String,
    pub did: String,
    /// Long-form `did:peer:4zQm...:z...` document matching `did` for offline
    /// claim verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_document: Option<String>,
    pub claimed_at: i64,
    pub sig: String,
    /// Receipts from independent relays.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<RelayReceipt>,
    /// Legacy single-receipt field kept for backward compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<RelayReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<CardanoAnchor>,
    /// Owner-signed tombstone — frees the name after the grace window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<Release>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptRequest {
    pub claim: UsernameClaim,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ReceiptResponse {
    Granted(RelayReceipt),
    Refused {
        reason: String,
        existing_did: Option<String>,
        existing_received_at: Option<i64>,
    },
}

impl ReceiptResponse {
    /// A refusal that names no existing holder.
    pub fn refused(reason: impl Into<String>) -> Self {
        ReceiptResponse::Refused {
            reason: reason.into(),
            existing_did: None,
            existing_received_at: None,
        }
    }
}

// ── Claim verification (did:peer:4 and legacy did:key → ed25519) ───

/// The `did:peer:4` scheme + numalgo prefix.
const DID_PEER_4_PREFIX: &str = "did:peer:4";

/// Exact length of a short-form `did:peer:4zQm...` identifier:
/// `"did:peer:4"` (10) + `"zQm"` (3) + 44 base58btc chars = 57.
pub const SHORT_PEER_DID_4_LEN: usize = 57;

/// Longest `did` string accepted for legacy `did:key` before any decoding.
///
/// An Ed25519 `did:key` is fixed-width: the 8-byte `did:key:` prefix, the
/// multibase `z`, and base58btc of 34 bytes (multicodec `0xed 0x01` plus the
/// 32-byte key), which is at most 47 characters — 56 in total. The bound
/// leaves a little slack and exists because base58 decoding is quadratic in
/// its input: without it, one receipt request carrying a DID near the codec's
/// size limit pins the swarm's event loop for seconds, and request budgets are
/// keyed on PeerIds, which cost nothing to mint.
pub const MAX_DID_KEY_LEN: usize = 64;

/// Longest `encoded_doc` segment (`z...`) accepted in a `did:peer:4` long-form
/// document before any hashing or base58 decoding.
///
/// A canonical four-key Alexandria `did:peer:4` Input Document (~4.8 KiB of
/// compact JSON) encodes to ~6.5 KiB of base58btc. Capping at 16 KiB leaves
/// generous headroom while keeping base58 decoding strictly bounded.
pub const MAX_PEER_DID_4_ENCODED_DOC_LEN: usize = 16 * 1024;

/// Maximum length of a long-form `did:peer:4zQm...:z...` identifier.
const MAX_LONG_PEER_DID_4_LEN: usize = SHORT_PEER_DID_4_LEN + 1 + MAX_PEER_DID_4_ENCODED_DOC_LEN;

/// Multicodec varint for `json` (`0x0200` -> unsigned LEB128 `[0x80, 0x04]`).
const MULTICODEC_JSON: [u8; 2] = [0x80, 0x04];

/// Multihash header for `sha2-256` (`0x12`) with 32-byte digest (`0x20`).
const MULTIHASH_SHA2_256: [u8; 2] = [0x12, 0x20];

/// Ed25519 public-key multicodec varint: `0xed` (`ed25519-pub`) -> `[0xed, 0x01]`.
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// Canonical relative verification method ID for the Ed25519 signing key in an
/// Alexandria `did:peer:4` Input Document.
const KEY_ID_ED25519: &str = "#key-ed25519";

/// Canonical short identifier stored in the receipt table and returned by HTTP
/// lookups.
///
/// For a long-form `did:peer:4zQm...:z...`, strips the `:encoded_doc` suffix
/// to yield the 57-character short form `did:peer:4zQm...`. Short `did:peer:4`
/// and legacy `did:key` identifiers are returned unchanged.
pub(crate) fn canonical_did(did: &str) -> &str {
    if let Some(body) = did.strip_prefix(DID_PEER_4_PREFIX) {
        if let Some(colon) = body.find(':') {
            return &did[..DID_PEER_4_PREFIX.len() + colon];
        }
    }
    did
}

/// Decode `'z'` + base58btc(`[0xed, 0x01] || 32-byte Ed25519 pubkey`).
fn decode_ed25519_multibase(multibase: &str) -> Result<ed25519_dalek::VerifyingKey, String> {
    if multibase.len() > MAX_DID_KEY_LEN {
        return Err("ed25519 multikey too long".to_string());
    }
    let body = multibase
        .strip_prefix('z')
        .ok_or("ed25519 multikey must use base58btc multibase prefix 'z'")?;
    let bytes = bs58::decode(body)
        .into_vec()
        .map_err(|e| format!("bad base58: {e}"))?;
    if bytes.len() != 34 || bytes[..2] != ED25519_MULTICODEC {
        return Err("not an ed25519 multikey".to_string());
    }
    let key: [u8; 32] = bytes[2..].try_into().map_err(|_| "bad key length")?;
    ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|e| format!("bad key: {e}"))
}

/// Extract the Ed25519 verifying key from a legacy `did:key:z6Mk…` string.
/// Multibase 'z' (base58btc) over multicodec 0xed 0x01 + 32 key bytes.
fn did_key_to_verifying_key(did: &str) -> Result<ed25519_dalek::VerifyingKey, String> {
    if did.len() > MAX_DID_KEY_LEN {
        return Err("did too long for an ed25519 did:key".to_string());
    }
    let multibase = did.strip_prefix("did:key:").ok_or("not a did:key")?;
    if !multibase.starts_with('z') {
        return Err("not a did:key with base58btc multibase".to_string());
    }
    decode_ed25519_multibase(multibase)
}

/// Compute the DIF `did:peer:4` SHA2-256 multihash (`"zQm..."`) over the UTF-8
/// bytes of the multibase-encoded document string (`"z..."`).
fn hash_encoded_doc(encoded_doc: &str) -> String {
    let digest = Sha256::digest(encoded_doc.as_bytes());
    let mut multihash = [0u8; 34];
    multihash[..2].copy_from_slice(&MULTIHASH_SHA2_256);
    multihash[2..].copy_from_slice(&digest);
    format!("z{}", bs58::encode(multihash).into_string())
}

/// Validate that `hash_part` is a well-formed 47-character `zQm...` SHA2-256
/// multihash (`[0x12, 0x20]` + 32-byte digest).
fn verify_short_hash_format(hash_part: &str) -> Result<(), String> {
    let b58_body = hash_part
        .strip_prefix('z')
        .ok_or("did:peer:4 hash must use base58btc prefix 'z'")?;
    if b58_body.len() != 46 || !b58_body.starts_with("Qm") {
        return Err(format!(
            "did:peer:4 hash must be 47-char zQm... SHA2-256 multihash, got len {}",
            hash_part.len()
        ));
    }
    let bytes = bs58::decode(b58_body)
        .into_vec()
        .map_err(|e| format!("did:peer:4 hash bad base58: {e}"))?;
    if bytes.len() != 34 || bytes[..2] != MULTIHASH_SHA2_256 {
        return Err("did:peer:4 hash is not a 32-byte SHA2-256 multihash (0x12 0x20)".to_string());
    }
    Ok(())
}

/// Split a long-form `did:peer:4zQm...:z...` into `(hash_part, encoded_doc)`,
/// enforcing the size bound before any scanning or decoding.
fn split_long_peer_did_4(s: &str) -> Result<(&str, &str), String> {
    if s.len() > MAX_LONG_PEER_DID_4_LEN {
        return Err("did:peer:4 encoded document exceeds size limit".to_string());
    }
    let body = s
        .strip_prefix(DID_PEER_4_PREFIX)
        .ok_or("did_document is not a did:peer:4")?;
    let (hash_part, encoded_doc) = body.split_once(':').ok_or("not a long-form did:peer:4")?;
    if encoded_doc.len() > MAX_PEER_DID_4_ENCODED_DOC_LEN {
        return Err("did:peer:4 encoded document exceeds size limit".to_string());
    }
    if encoded_doc.contains(':') {
        return Err("unexpected ':' inside did:peer:4 encoded document".to_string());
    }
    Ok((hash_part, encoded_doc))
}

/// Validate the decoded `did:peer:4` Input Document and extract the
/// `#key-ed25519` Multikey verifying key.
fn extract_ed25519_from_input_doc(
    doc: &serde_json::Value,
) -> Result<ed25519_dalek::VerifyingKey, String> {
    let obj = doc
        .as_object()
        .ok_or("did:peer:4 input document must be a JSON object")?;
    if obj.contains_key("id") {
        return Err("did:peer:4 input document must not contain root 'id'".to_string());
    }
    for rel in ["authentication", "assertionMethod"] {
        let arr = obj
            .get(rel)
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| format!("did:peer:4 document missing {rel} array"))?;
        if !arr.iter().any(|v| v.as_str() == Some(KEY_ID_ED25519)) {
            return Err(format!(
                "did:peer:4 document {rel} missing {KEY_ID_ED25519}"
            ));
        }
    }
    let vms = obj
        .get("verificationMethod")
        .and_then(serde_json::Value::as_array)
        .ok_or("did:peer:4 document missing verificationMethod array")?;
    let mut found: Option<ed25519_dalek::VerifyingKey> = None;
    for vm in vms {
        let vm_obj = vm
            .as_object()
            .ok_or("did:peer:4 verificationMethod entry must be an object")?;
        if vm_obj.get("id").and_then(serde_json::Value::as_str) != Some(KEY_ID_ED25519) {
            continue;
        }
        if found.is_some() {
            return Err("did:peer:4 document has duplicate #key-ed25519".to_string());
        }
        if vm_obj.contains_key("controller") {
            return Err(
                "did:peer:4 self-controlled verificationMethod must omit controller".to_string(),
            );
        }
        if vm_obj.get("type").and_then(serde_json::Value::as_str) != Some("Multikey") {
            return Err("did:peer:4 #key-ed25519 type must be Multikey".to_string());
        }
        let mb = vm_obj
            .get("publicKeyMultibase")
            .and_then(serde_json::Value::as_str)
            .ok_or("did:peer:4 #key-ed25519 missing publicKeyMultibase")?;
        found = Some(decode_ed25519_multibase(mb)?);
    }
    found.ok_or_else(|| "did:peer:4 document missing #key-ed25519 verification method".to_string())
}

/// Resolve the `#key-ed25519` verifying key from a `did:peer:4` claim.
///
/// Accepts either:
/// - short form (`did:peer:4zQm...`, 57 chars) paired with a long-form
///   `did_document` (`did:peer:4zQm...:z...`), or
/// - long form directly in `did` (if `did_document` is also present it must
///   match `did` identically).
///
/// Enforces the `encoded_doc` length bound and verifies the SHA2-256 multihash
/// commitment before base58-decoding the JSON document.
fn did_peer_4_to_verifying_key(
    did: &str,
    did_document: Option<&str>,
) -> Result<ed25519_dalek::VerifyingKey, String> {
    if did.len() > MAX_LONG_PEER_DID_4_LEN {
        return Err("did:peer:4 exceeds size limit".to_string());
    }
    let body = did
        .strip_prefix(DID_PEER_4_PREFIX)
        .ok_or("not a did:peer:4")?;

    let (hash_part, encoded_doc) = if body.contains(':') {
        let (h, enc) = split_long_peer_did_4(did)?;
        verify_short_hash_format(h)?;
        if let Some(doc) = did_document {
            if doc != did {
                return Err("did_document does not match long-form did".to_string());
            }
        }
        (h, enc)
    } else {
        if did.len() != SHORT_PEER_DID_4_LEN {
            return Err(format!(
                "short-form did:peer:4 must be {SHORT_PEER_DID_4_LEN} chars, got {}",
                did.len()
            ));
        }
        verify_short_hash_format(body)?;
        let long_did = did_document.ok_or("short-form did:peer:4 requires did_document")?;
        let (doc_hash, enc) = split_long_peer_did_4(long_did)?;
        if doc_hash != body {
            return Err("did_document hash does not match did".to_string());
        }
        (body, enc)
    };

    let b58_doc = encoded_doc
        .strip_prefix('z')
        .ok_or("did:peer:4 encoded document must use base58btc prefix 'z'")?;
    if b58_doc.len() < 6 {
        return Err("did:peer:4 encoded document too short".to_string());
    }
    if hash_encoded_doc(encoded_doc) != hash_part {
        return Err("did:peer:4 document hash does not match identifier".to_string());
    }

    let decoded_bytes = bs58::decode(b58_doc)
        .into_vec()
        .map_err(|e| format!("did:peer:4 encoded document bad base58: {e}"))?;
    if decoded_bytes.len() < MULTICODEC_JSON.len() + 2 {
        return Err("did:peer:4 decoded document payload too short".to_string());
    }
    if decoded_bytes[..MULTICODEC_JSON.len()] != MULTICODEC_JSON {
        return Err("did:peer:4 document multicodec is not json (0x80 0x04)".to_string());
    }
    let doc: serde_json::Value = serde_json::from_slice(&decoded_bytes[MULTICODEC_JSON.len()..])
        .map_err(|e| format!("did:peer:4 JSON parse failed: {e}"))?;
    extract_ed25519_from_input_doc(&doc)
}

/// Resolve the Ed25519 verifying key for a claim (`did:peer:4` primary,
/// legacy `did:key` fallback).
fn claim_verifying_key(claim: &UsernameClaim) -> Result<ed25519_dalek::VerifyingKey, String> {
    if claim.did.starts_with(DID_PEER_4_PREFIX) {
        did_peer_4_to_verifying_key(&claim.did, claim.did_document.as_deref())
    } else if claim.did.starts_with("did:key:") {
        did_key_to_verifying_key(&claim.did)
    } else {
        Err("unsupported DID method (expected did:peer:4 or did:key)".to_string())
    }
}

pub(crate) fn canonical_release_bytes(username: &str, did: &str, released_at: i64) -> Vec<u8> {
    format!("alexandria-username-release-v1|{username}|{did}|{released_at}").into_bytes()
}

/// Verify a claim's release tombstone against the claim's own DID key.
pub fn release_valid(claim: &UsernameClaim) -> bool {
    let Some(ref rel) = claim.release else {
        return false;
    };
    let Ok(vk) = claim_verifying_key(claim) else {
        return false;
    };
    let Ok(bytes) = hex::decode(&rel.sig) else {
        return false;
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(bytes) else {
        return false;
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    vk.verify_strict(
        &canonical_release_bytes(&claim.username, &claim.did, rel.released_at),
        &sig,
    )
    .is_ok()
}

pub(crate) fn canonical_claim_bytes(username: &str, did: &str, claimed_at: i64) -> Vec<u8> {
    format!("alexandria-username-claim-v1|{username}|{did}|{claimed_at}").into_bytes()
}

/// Verify the claim's owner signature. Same canonical bytes as the
/// main app.
pub fn verify_claim(claim: &UsernameClaim) -> Result<(), String> {
    if claim.version != 1 {
        return Err(format!("unsupported claim version {}", claim.version));
    }
    if claim.username.len() < 3
        || claim.username.len() > 32
        || !claim
            .username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err("invalid username".to_string());
    }
    let vk = claim_verifying_key(claim)?;
    let sig_bytes: [u8; 64] = hex::decode(&claim.sig)
        .map_err(|e| format!("bad sig hex: {e}"))?
        .try_into()
        .map_err(|_| "bad sig length".to_string())?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    vk.verify_strict(
        &canonical_claim_bytes(&claim.username, &claim.did, claim.claimed_at),
        &sig,
    )
    .map_err(|_| "signature verification failed".to_string())
}

/// Countersign `bytes` with the relay key, or `None` if signing failed.
///
/// Returning `None` rather than an empty signature is the point. The previous
/// `keypair.sign(..).unwrap_or_default()` hex-encoded an empty `Vec` to `""`
/// on failure and then stored and returned it inside a `Granted` response — a
/// receipt that reads as granted and carries no signature at all. Any client
/// that treats `Granted` as the trust signal, rather than verifying the
/// countersignature, would have accepted it.
pub(crate) fn countersign(keypair: &libp2p::identity::Keypair, bytes: &[u8]) -> Option<String> {
    match keypair.sign(bytes) {
        Ok(sig) if !sig.is_empty() => Some(hex::encode(sig)),
        Ok(_) => {
            log::error!("relay countersign produced an empty signature — refusing the receipt");
            None
        }
        Err(e) => {
            log::error!("relay countersign failed: {e}");
            None
        }
    }
}

/// Bytes the relay countersigns. Covers the owner sig (binding the
/// receipt to this exact claim), the first-seen time, and the relay id.
pub fn canonical_receipt_bytes(claim_sig: &str, received_at: i64, relay_peer_id: &str) -> Vec<u8> {
    format!("alexandria-username-receipt-v1|{claim_sig}|{received_at}|{relay_peer_id}").into_bytes()
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Build a realistic four-key Alexandria `did:peer:4` Input Document JSON
    /// matching the size and shape emitted by the main app (~6.5 KiB encoded).
    pub(crate) fn four_key_input_doc(key: &SigningKey) -> serde_json::Value {
        let mut ed_payload = Vec::with_capacity(34);
        ed_payload.extend_from_slice(&ED25519_MULTICODEC);
        ed_payload.extend_from_slice(key.verifying_key().as_bytes());
        let ed_mb = format!("z{}", bs58::encode(ed_payload).into_string());

        // Realistic base64url-nopad lengths for ML-DSA-65 (1952B + 2B),
        // SLH-DSA-192s (48B + 2B), and X-Wing (1216B + 2B).
        let mldsa_mb = format!("u{}", "A".repeat(2606));
        let slh_mb = format!("u{}", "B".repeat(67));
        let xwing_mb = format!("u{}", "C".repeat(1624));

        serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "verificationMethod": [
                {
                    "id": "#key-ed25519",
                    "type": "Multikey",
                    "publicKeyMultibase": ed_mb,
                },
                {
                    "id": "#key-mldsa65",
                    "type": "Multikey",
                    "publicKeyMultibase": mldsa_mb,
                },
                {
                    "id": "#key-slhdsa192s",
                    "type": "Multikey",
                    "publicKeyMultibase": slh_mb,
                },
                {
                    "id": "#key-xwing",
                    "type": "Multikey",
                    "publicKeyMultibase": xwing_mb,
                },
            ],
            "authentication": ["#key-ed25519"],
            "assertionMethod": ["#key-ed25519", "#key-mldsa65"],
            "keyAgreement": ["#key-xwing"],
        })
    }

    /// Encode a JSON Input Document into `(short_did, long_did)` per DIF
    /// `did:peer:4`.
    pub(crate) fn encode_peer_did_4(doc: &serde_json::Value) -> (String, String) {
        let compact = serde_json::to_vec(doc).expect("serialize input doc");
        let mut payload = Vec::with_capacity(MULTICODEC_JSON.len() + compact.len());
        payload.extend_from_slice(&MULTICODEC_JSON);
        payload.extend_from_slice(&compact);
        let encoded_doc = format!("z{}", bs58::encode(payload).into_string());
        let hash = hash_encoded_doc(&encoded_doc);
        let short = format!("{DID_PEER_4_PREFIX}{hash}");
        let long = format!("{short}:{encoded_doc}");
        (short, long)
    }

    pub(crate) fn make_peer_did_4_claim(
        seed: u8,
        username: &str,
        claimed_at: i64,
    ) -> (SigningKey, UsernameClaim) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let (short, long) = encode_peer_did_4(&four_key_input_doc(&key));
        let sig = key.sign(&canonical_claim_bytes(username, &short, claimed_at));
        let claim = UsernameClaim {
            version: 1,
            username: username.to_string(),
            did: short,
            did_document: Some(long),
            claimed_at,
            sig: hex::encode(sig.to_bytes()),
            receipts: Vec::new(),
            receipt: None,
            anchor: None,
            release: None,
        };
        (key, claim)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn valid_did_peer_4_short_and_document_claim_verifies() {
        let (_, claim) = make_peer_did_4_claim(7, "ada_99", 1_700_000_000);
        assert_eq!(claim.did.len(), SHORT_PEER_DID_4_LEN);
        assert!(claim.did.starts_with("did:peer:4zQm"));
        let long = claim.did_document.as_deref().unwrap();
        let (_, enc) = split_long_peer_did_4(long).unwrap();
        // Realistic four-key encoded doc is ~6.5 KiB and fits well under the cap.
        assert!(enc.len() > 6_000 && enc.len() <= MAX_PEER_DID_4_ENCODED_DOC_LEN);
        verify_claim(&claim).expect("valid short+doc did:peer:4 claim must verify");
    }

    #[test]
    fn valid_did_peer_4_long_form_claim_verifies() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let (short, long) = encode_peer_did_4(&four_key_input_doc(&key));
        let sig = key.sign(&canonical_claim_bytes("grace_1", &long, 1_700_000_000));
        let mut claim = UsernameClaim {
            version: 1,
            username: "grace_1".to_string(),
            did: long.clone(),
            did_document: None,
            claimed_at: 1_700_000_000,
            sig: hex::encode(sig.to_bytes()),
            receipts: Vec::new(),
            receipt: None,
            anchor: None,
            release: None,
        };
        verify_claim(&claim).expect("long-form claim without did_document must verify");
        assert_eq!(canonical_did(&claim.did), short);

        // Matching did_document is also accepted.
        claim.did_document = Some(long);
        verify_claim(&claim).expect("long-form claim with matching did_document must verify");

        // Mismatched did_document is rejected.
        let other = SigningKey::from_bytes(&[10; 32]);
        let (_, other_long) = encode_peer_did_4(&four_key_input_doc(&other));
        claim.did_document = Some(other_long);
        assert!(verify_claim(&claim).is_err());
    }

    #[test]
    fn did_peer_4_release_tombstone_verifies_and_rejects_forgery() {
        let (key, mut claim) = make_peer_did_4_claim(11, "ada_99", 1_700_000_000);
        assert!(!release_valid(&claim));

        let rel_at = 1_700_001_000;
        let sig = key.sign(&canonical_release_bytes(
            &claim.username,
            &claim.did,
            rel_at,
        ));
        claim.release = Some(Release {
            released_at: rel_at,
            sig: hex::encode(sig.to_bytes()),
        });
        assert!(release_valid(&claim));

        // Wrong key cannot release.
        let other = SigningKey::from_bytes(&[12; 32]);
        let forged = other.sign(&canonical_release_bytes(
            &claim.username,
            &claim.did,
            rel_at,
        ));
        claim.release = Some(Release {
            released_at: rel_at,
            sig: hex::encode(forged.to_bytes()),
        });
        assert!(!release_valid(&claim));
    }

    #[test]
    fn did_peer_4_hash_mismatch_is_rejected() {
        let (_, mut claim) = make_peer_did_4_claim(1, "ada_99", 1_700_000_000);
        let (_, other_claim) = make_peer_did_4_claim(2, "ada_99", 1_700_000_000);

        // Entirely different did_document.
        claim.did_document = other_claim.did_document.clone();
        let err = verify_claim(&claim).unwrap_err();
        assert!(err.contains("hash"), "{err}");

        // Splicing another identity's encoded_doc onto our short DID prefix.
        let other_long = other_claim.did_document.as_deref().unwrap();
        let (_, other_enc) = split_long_peer_did_4(other_long).unwrap();
        claim.did_document = Some(format!("{}:{other_enc}", claim.did));
        let err = verify_claim(&claim).unwrap_err();
        assert!(err.contains("hash"), "{err}");
    }

    #[test]
    fn did_peer_4_missing_document_is_rejected() {
        let (_, mut claim) = make_peer_did_4_claim(1, "ada_99", 1_700_000_000);
        claim.did_document = None;
        let err = verify_claim(&claim).unwrap_err();
        assert!(err.contains("did_document"), "{err}");
    }

    #[test]
    fn did_peer_4_oversized_document_is_rejected_before_decoding() {
        let (_, mut claim) = make_peer_did_4_claim(1, "ada_99", 1_700_000_000);
        let huge = format!("{}:z{}", claim.did, "2".repeat(200_000));
        claim.did_document = Some(huge.clone());

        let started = std::time::Instant::now();
        let err = verify_claim(&claim).unwrap_err();
        let elapsed = started.elapsed();
        assert!(err.contains("size limit"), "{err}");
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "oversized did_document took {elapsed:?}"
        );

        // Oversized long-form did directly in claim.did is also bounded.
        claim.did = huge;
        claim.did_document = None;
        let started = std::time::Instant::now();
        assert!(verify_claim(&claim).is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
        assert!(!release_valid(&UsernameClaim {
            release: Some(Release {
                released_at: 0,
                sig: "00".repeat(64),
            }),
            ..claim
        }));
    }

    #[test]
    fn did_peer_4_invalid_signature_is_rejected() {
        let (_, mut claim) = make_peer_did_4_claim(3, "ada_99", 1_700_000_000);
        claim.username = "tampered".to_string();
        assert!(verify_claim(&claim).is_err());

        let (_, mut claim2) = make_peer_did_4_claim(3, "ada_99", 1_700_000_000);
        claim2.sig = "00".repeat(64);
        assert!(verify_claim(&claim2).is_err());
    }

    #[test]
    fn did_peer_4_malformed_documents_are_rejected() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let sign_doc = |doc: serde_json::Value| {
            let (short, long) = encode_peer_did_4(&doc);
            let sig = key.sign(&canonical_claim_bytes("ada_99", &short, 1000));
            UsernameClaim {
                version: 1,
                username: "ada_99".to_string(),
                did: short,
                did_document: Some(long),
                claimed_at: 1000,
                sig: hex::encode(sig.to_bytes()),
                receipts: Vec::new(),
                receipt: None,
                anchor: None,
                release: None,
            }
        };

        // Root `id` forbidden in input document.
        let mut with_root_id = four_key_input_doc(&key);
        with_root_id["id"] = serde_json::json!("did:peer:4zQmFake");
        assert!(verify_claim(&sign_doc(with_root_id)).is_err());

        // Missing `#key-ed25519` from `authentication`.
        let mut no_auth = four_key_input_doc(&key);
        no_auth["authentication"] = serde_json::json!([]);
        assert!(verify_claim(&sign_doc(no_auth)).is_err());

        // Missing `#key-ed25519` from `assertionMethod`.
        let mut no_assert = four_key_input_doc(&key);
        no_assert["assertionMethod"] = serde_json::json!(["#key-mldsa65"]);
        assert!(verify_claim(&sign_doc(no_assert)).is_err());

        // Wrong verificationMethod type.
        let mut wrong_type = four_key_input_doc(&key);
        wrong_type["verificationMethod"][0]["type"] =
            serde_json::json!("Ed25519VerificationKey2020");
        assert!(verify_claim(&sign_doc(wrong_type)).is_err());

        // Controller present on self-controlled verificationMethod.
        let mut with_controller = four_key_input_doc(&key);
        with_controller["verificationMethod"][0]["controller"] =
            serde_json::json!("did:peer:4zQmFake");
        assert!(verify_claim(&sign_doc(with_controller)).is_err());

        // Wrong multicodec header (not 0x80 0x04).
        let compact = serde_json::to_vec(&four_key_input_doc(&key)).unwrap();
        let mut bad_codec = vec![0x00, 0x00];
        bad_codec.extend_from_slice(&compact);
        let enc = format!("z{}", bs58::encode(bad_codec).into_string());
        let short = format!("{DID_PEER_4_PREFIX}{}", hash_encoded_doc(&enc));
        let sig = key.sign(&canonical_claim_bytes("ada_99", &short, 1000));
        let bad_codec_claim = UsernameClaim {
            version: 1,
            username: "ada_99".to_string(),
            did: short.clone(),
            did_document: Some(format!("{short}:{enc}")),
            claimed_at: 1000,
            sig: hex::encode(sig.to_bytes()),
            receipts: Vec::new(),
            receipt: None,
            anchor: None,
            release: None,
        };
        assert!(verify_claim(&bad_codec_claim).is_err());
    }

    #[test]
    fn unsupported_did_methods_are_rejected() {
        let (_, mut claim) = make_peer_did_4_claim(1, "ada_99", 1000);
        for bad in [
            "did:web:example.com",
            "did:peer:0z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            "not-a-did",
        ] {
            claim.did = bad.to_string();
            assert!(verify_claim(&claim).is_err(), "{bad}");
        }
    }
}
