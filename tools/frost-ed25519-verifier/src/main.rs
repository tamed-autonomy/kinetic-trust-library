//! Verification-only bridge for an independently installed public-key package.
use frost_ed25519 as frost;
use serde::Deserialize;
use std::{collections::BTreeMap, io::Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transcript {
    public_keys: Vec<u8>,
    minimum_signers: u16,
    enrolled: Vec<Vec<u8>>,
    message: Vec<u8>,
    signing_package: Vec<u8>,
    shares: Vec<Share>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    identifier: Vec<u8>,
    signature: Vec<u8>,
}

fn verify(input: Transcript) -> Result<(), Box<dyn std::error::Error>> {
    let keys = frost::keys::PublicKeyPackage::deserialize(&input.public_keys)?;
    let package = frost::SigningPackage::deserialize(&input.signing_package)?;
    let enrolled = input.enrolled.iter()
        .map(|raw| frost::Identifier::deserialize(raw))
        .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
    if keys.min_signers() != Some(input.minimum_signers)
        || input.minimum_signers < 2
        || enrolled.len() < 3
        || enrolled.len() != input.enrolled.len()
        || !keys.verifying_shares().keys().eq(enrolled.iter())
        || package.message() != &input.message
    {
        return Err("profile or signing message mismatch".into());
    }

    let mut shares = BTreeMap::new();
    for record in input.shares {
        let identifier = frost::Identifier::deserialize(&record.identifier)?;
        let key = keys.verifying_shares().get(&identifier).ok_or("unknown signer")?;
        let share = frost::round2::SignatureShare::deserialize(&record.signature)?;
        if shares.insert(identifier, share).is_some() {
            return Err("duplicate signer".into());
        }
        frost_core::verify_signature_share(
            identifier, key, &share, &package, keys.verifying_key(),
        )?;
    }
    if shares.len() < usize::from(input.minimum_signers) {
        return Err("insufficient verified shares".into());
    }
    frost::aggregate(&package, &shares, &keys)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = Vec::new();
    std::io::stdin().take(1_048_577).read_to_end(&mut raw)?;
    if raw.len() > 1_048_576 {
        return Err("transcript exceeds input limit".into());
    }
    verify(serde_json::from_slice(&raw)?)
}
