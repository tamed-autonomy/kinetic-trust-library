//! Generate an ephemeral public interoperability fixture. Never exports secrets.
use frost_ed25519 as frost;
use rand_core::OsRng;
use serde_json::json;
use std::{collections::BTreeMap, io::Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut message = Vec::new();
    std::io::stdin().read_to_end(&mut message)?;
    let mut args = std::env::args().skip(1);
    let total = args.next().map(|value| value.parse()).transpose()?.unwrap_or(3);
    let minimum = args.next().map(|value| value.parse()).transpose()?.unwrap_or(2);
    let (shares, keys) = frost::keys::generate_with_dealer(
        total, minimum, frost::keys::IdentifierList::Default, &mut OsRng,
    )?;
    let enrolled: Vec<_> = shares.keys().map(|id| id.serialize()).collect();
    let mut commitments = BTreeMap::new();
    let mut signing_keys = BTreeMap::new();
    for (id, share) in shares.into_iter().take(usize::from(minimum)) {
        let key = frost::keys::KeyPackage::try_from(share)?;
        let (nonces, commitment) = frost::round1::commit(key.signing_share(), &mut OsRng);
        commitments.insert(id, commitment);
        signing_keys.insert(id, (key, nonces));
    }
    let package = frost::SigningPackage::new(commitments, &message);
    let signatures = signing_keys.iter().map(|(id, (key, nonces))| {
        Ok((*id, frost::round2::sign(&package, nonces, key)?))
    }).collect::<Result<BTreeMap<_, _>, frost::Error>>()?;
    let aggregate = frost::aggregate(&package, &signatures, &keys)?;
    println!("{}", json!({
        "enrolled": enrolled,
        "public_keys": keys.serialize()?,
        "group_key": keys.verifying_key().serialize()?,
        "signature": aggregate.serialize()?,
        "signing_package": package.serialize()?,
        "shares": signatures.values().map(|share| share.serialize()).collect::<Vec<_>>(),
    }));
    Ok(())
}
