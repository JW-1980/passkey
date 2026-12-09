//! HTTP transport for native programs (feature `reqwest`).

use std::time::Duration;

use crate::{Method, Request, Response, Transport, TransportError};

/// Largest answer the transport reads. The contract's answers are small.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Sends the contract's requests with `reqwest` (rustls). No cookies, no redirects, 30 seconds.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    http: reqwest::Client,
}

impl ReqwestTransport {
    /// A transport with its own HTTP client.
    pub fn new() -> Result<Self, TransportError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| TransportError(e.without_url().to_string()))?;
        Ok(Self { http })
    }

    /// With the application's own client (its TLS settings, proxy, pinning). The application is
    /// then responsible for not following redirects to other hosts.
    pub fn with_client(http: reqwest::Client) -> Self {
        Self { http }
    }
}

impl Transport for ReqwestTransport {
    async fn send(&self, request: Request) -> Result<Response, TransportError> {
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut builder = self.http.request(method, &request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        let mut response = builder
            .send()
            .await
            .map_err(|e| TransportError(e.without_url().to_string()))?;
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| TransportError(e.without_url().to_string()))?
        {
            if bytes.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(TransportError("the answer is too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Response {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }
}
