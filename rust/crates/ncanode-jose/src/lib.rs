//! JWT and JWS signing & verification (`GG2015`, `GG2004`, `ES256/384/512`, `RS256/384/512`).

use ncanode_types::AppError;

pub fn supported_jose_alg(alg: &str) -> Result<&'static str, AppError> {
    match alg {
        "GG2015" => Ok("GG2015"),
        "GG2004" => Ok("GG2004"),
        "ES256" => Ok("ES256"),
        "ES384" => Ok("ES384"),
        "ES512" => Ok("ES512"),
        "RS256" => Ok("RS256"),
        "RS384" => Ok("RS384"),
        "RS512" => Ok("RS512"),
        _ => Err(AppError::client(format!("Unsupported algorithm: {alg}"))),
    }
}
