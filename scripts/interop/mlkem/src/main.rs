//! An opentdf-rs KAS for OpenTDFKit's ML-KEM-1024 interop test.
//!
//! `keygen <key file>` writes a KAS private key and prints its public key PEM.
//! `rewrap <key file>` reads `{"wrappedKey", "policy", "binding",
//! "clientPublicKey"}` on stdin, opens the key, checks the policy binding and
//! prints it wrapped to the client's ML-KEM-1024 key (base64).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use opentdf_crypto::MlKemLevel;
use opentdf_kas::{
    KasMlKemKeypair, client_public_key_level, mlkem_rewrap_for_client, mlkem_unwrap,
    verify_standard_policy_binding,
};
use std::{env, error::Error, fs, io};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", key_file] => {
            let kas = KasMlKemKeypair::generate(MlKemLevel::Kem1024)?;
            fs::write(key_file, kas.private_key_bytes())?;
            print!("{}", kas.public_key_pem());
        }
        ["rewrap", key_file] => {
            let kas =
                KasMlKemKeypair::from_private_key_bytes(MlKemLevel::Kem1024, &fs::read(key_file)?)?;
            let request: serde_json::Value = serde_json::from_reader(io::stdin())?;
            let field = |name: &str| request[name].as_str().ok_or(format!("missing {name}"));

            let client_key = field("clientPublicKey")?;
            if client_public_key_level(client_key) != Some(MlKemLevel::Kem1024) {
                return Err("clientPublicKey is not ML-KEM-1024".into());
            }
            let share = mlkem_unwrap(&STANDARD.decode(field("wrappedKey")?)?, &kas)?;
            verify_standard_policy_binding(&share, field("policy")?, field("binding")?)?;
            print!(
                "{}",
                STANDARD.encode(mlkem_rewrap_for_client(&share, client_key)?)
            );
        }
        _ => return Err("usage: mlkem-interop keygen|rewrap <key file>".into()),
    }
    Ok(())
}
