//! opentdf-rs on both ends of OpenTDFKit's ML-KEM-1024 interop test.
//!
//! - `keygen <key file>` writes a KAS private key and prints its public key PEM.
//! - `rewrap <key file>` reads `{"wrappedKey", "policy", "binding",
//!   "clientPublicKey"}` on stdin, opens the key, checks the policy binding and
//!   prints it wrapped to the client's ML-KEM-1024 key (base64).
//! - `open <key file> tdf|json|cbor` reads a container on stdin, opens its key
//!   access object with the KAS key and prints the decrypted payload.
//! - `seal <public key PEM file> json|cbor` encrypts stdin to a KAS public key
//!   and prints the container.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use opentdf::{Policy, TdfArchive, TdfJson, manifest::EncryptionInformation, tdf_cbor::TdfCbor};
use opentdf_crypto::MlKemLevel;
use opentdf_kas::{
    KasMlKemKeypair, client_public_key_level, mlkem_rewrap_for_client, mlkem_unwrap,
    verify_standard_policy_binding,
};
use std::{
    env,
    error::Error,
    fs,
    io::{self, Read, Write},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", key_file] => {
            let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024)?;
            fs::write(key_file, kas.private_key_bytes())?;
            print!("{}", kas.public_key_pem());
        }
        ["rewrap", key_file] => {
            let request: serde_json::Value = serde_json::from_reader(io::stdin())?;
            let field = |name: &str| request[name].as_str().ok_or(format!("missing {name}"));
            let client_key = field("clientPublicKey")?;
            if client_public_key_level(client_key) != Some(MlKemLevel::Kem1024) {
                return Err("clientPublicKey is not ML-KEM-1024".into());
            }
            let share = unwrap(
                key_file,
                field("wrappedKey")?,
                field("policy")?,
                field("binding")?,
            )?;
            print!(
                "{}",
                STANDARD.encode(mlkem_rewrap_for_client(&share, client_key)?)
            );
        }
        ["open", key_file, format] => {
            let container = stdin()?;
            let key = |info: &EncryptionInformation| {
                let kao = info.key_access.first().ok_or("no key access object")?;
                if kao.access_type != "mlkem-wrapped" {
                    return Err(format!("key access type {}", kao.access_type).into());
                }
                unwrap(
                    key_file,
                    &kao.wrapped_key,
                    &info.policy,
                    &kao.policy_binding.hash,
                )
            };
            let plaintext = match format {
                "json" => {
                    let tdf: TdfJson = serde_json::from_slice(&container)?;
                    tdf.decrypt_with_key(&key(&tdf.manifest.encryption_information)?)?
                }
                "cbor" => {
                    let tdf = TdfCbor::from_bytes(&container)?;
                    tdf.decrypt_with_key(&key(&tdf.manifest.encryption_information)?)?
                }
                "tdf" => {
                    let mut archive = TdfArchive::new(io::Cursor::new(container))?;
                    let entry = archive.by_index()?;
                    entry.decrypt_with_key(&key(&entry.manifest.encryption_information)?)?
                }
                _ => return Err("format is tdf, json or cbor".into()),
            };
            io::stdout().write_all(&plaintext)?;
        }
        ["seal", pem_file, format] => {
            let (data, pem) = (stdin()?, fs::read_to_string(pem_file)?);
            // The uuid is the Policy ID: a lowercase hyphenated UUID, or
            // OpenTDFKit refuses to open the container.
            let policy = Policy::new(
                "6a0c9a6e-2f3b-4d1e-9c8a-5b7d4e3f2a10".into(),
                vec![],
                vec![],
            );
            let url = "https://kas.example.com/kas";
            let container = match format {
                "json" => TdfJson::encrypt(&data)
                    .kas_url(url)
                    .kas_public_key(&pem)
                    .kas_key_id("m1")
                    .policy(policy)
                    .build()?
                    .to_bytes()?,
                "cbor" => TdfCbor::encrypt(&data)
                    .kas_url(url)
                    .kas_public_key(&pem)
                    .kas_key_id("m1")
                    .policy(policy)
                    .build()?
                    .to_bytes()?,
                _ => return Err("format is json or cbor".into()),
            };
            io::stdout().write_all(&container)?;
        }
        _ => return Err("usage: mlkem-interop keygen|rewrap|open|seal …".into()),
    }
    Ok(())
}

fn stdin() -> Result<Vec<u8>> {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data)?;
    Ok(data)
}

/// Opens a key access object's wrapped key and checks its policy binding.
fn unwrap(key_file: &str, wrapped_key: &str, policy: &str, binding: &str) -> Result<Vec<u8>> {
    let kas = KasMlKemKeypair::from_private_key_bytes(MlKemLevel::Kem1024, &fs::read(key_file)?)?;
    let share = mlkem_unwrap(&STANDARD.decode(wrapped_key)?, &kas)?;
    verify_standard_policy_binding(&share, policy, binding)?;
    Ok(share.to_vec())
}
