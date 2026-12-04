use bytes::Bytes;
use futures::StreamExt;
use http::{Method, Request, StatusCode};
use maple_sdk::{OpenSecretClient, Pcr0Environment};
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_BACKEND_URL: &str = "https://enclave.trymaple.ai";
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(25);

fn parse_pcr0_environment(raw: &str) -> Result<Pcr0Environment, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "production" => Ok(Pcr0Environment::Production),
        "development" => Ok(Pcr0Environment::Development),
        other => Err(format!("unsupported MAPLE_PCR0_ENVIRONMENT: {other}")),
    }
}

fn validate_models_json(body: &[u8]) -> Result<(), String> {
    let val: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON from Maple: {e}"))?;
    if !val.get("data").is_some_and(|d| d.is_array()) {
        return Err("unexpected model list shape from Maple".to_string());
    }
    Ok(())
}

async fn fetch_models(backend_url: &str, pcr0_env: Pcr0Environment) -> Result<Vec<u8>, String> {
    let client = OpenSecretClient::new_with_pcr0_environment(backend_url, pcr0_env)
        .map_err(|e| format!("OpenSecret client init failed: {e}"))?;
    client
        .perform_attestation_handshake()
        .await
        .map_err(|e| format!("attestation handshake failed: {e}"))?;

    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/models")
        .body(Bytes::new())
        .map_err(|e| format!("request build failed: {e}"))?;

    let resp = client
        .send_inference_request(req)
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    let status = resp.status();
    let mut stream = resp.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("response stream failed: {e}"))?;
        if body.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
            return Err("Maple /v1/models response exceeded 4 MiB limit".to_string());
        }
        body.extend_from_slice(&chunk);
    }

    if status != StatusCode::OK {
        return Err(format!("Maple /v1/models returned HTTP {}", status.as_u16()));
    }

    validate_models_json(&body)?;
    Ok(body)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let backend_url = env::var("MAPLE_BACKEND_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_BACKEND_URL.to_string());

    let pcr0_raw = env::var("MAPLE_PCR0_ENVIRONMENT").unwrap_or_default();
    let pcr0_env = match parse_pcr0_environment(&pcr0_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let result = tokio::time::timeout(FETCH_TIMEOUT, fetch_models(&backend_url, pcr0_env)).await;
    match result {
        Ok(Ok(body)) => {
            let mut stdout = io::stdout().lock();
            if let Err(e) = stdout.write_all(&body).and_then(|_| stdout.flush()) {
                eprintln!("stdout write failed: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("timed out fetching models from Maple");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pcr0_environments() {
        assert_eq!(parse_pcr0_environment("").unwrap(), Pcr0Environment::Production);
        assert_eq!(
            parse_pcr0_environment("production").unwrap(),
            Pcr0Environment::Production
        );
        assert_eq!(
            parse_pcr0_environment("DEVELOPMENT").unwrap(),
            Pcr0Environment::Development
        );
        assert!(parse_pcr0_environment("staging").is_err());
    }

    #[test]
    fn validates_openai_models_shape() {
        assert!(validate_models_json(br#"{"object":"list","data":[{"id":"m1"}]}"#).is_ok());
        assert!(validate_models_json(br#"{"object":"list"}"#).is_err());
        assert!(validate_models_json(br#"{"data":"not-an-array"}"#).is_err());
        assert!(validate_models_json(b"not json").is_err());
    }
}
