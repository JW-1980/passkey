//! HTTP transport for native programs (feature `reqwest`).

use std::time::Duration;

use zeroize::Zeroize;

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

    /// With the application's own client settings (TLS, proxy, pinning), given as a builder so
    /// that the transport itself can switch redirects off (`redirect::Policy::none()`) before the
    /// client is built. Prefer this over [`with_client`](Self::with_client).
    pub fn with_client_builder(builder: reqwest::ClientBuilder) -> Result<Self, TransportError> {
        let http = builder
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| TransportError(e.without_url().to_string()))?;
        Ok(Self { http })
    }

    /// With the application's own, already built client (its TLS settings, proxy, pinning).
    ///
    /// **The client must not follow redirects** (`redirect::Policy::none()`). A built client does
    /// not show its redirect policy, so this cannot be checked beforehand. What the transport
    /// does: an answer that arrived from another address than the one requested (a redirect was
    /// followed) is refused as a transport error and its body is not read. By then the request,
    /// with the caller's headers, has already gone to the other address; `reqwest` itself drops
    /// `Authorization` and `Cookie` when the host changes, other headers (a CSRF token) travel
    /// along. Use [`with_client_builder`](Self::with_client_builder) to rule this out.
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
        let requested = reqwest::Url::parse(&request.url)
            .map_err(|_| TransportError("the address is not a URL".into()))?;
        let mut builder = self.http.request(method, requested.clone());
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
        if *response.url() != requested {
            // Only possible with an application's client that follows redirects.
            return Err(TransportError(
                "the answer came from another address (a redirect was followed)".into(),
            ));
        }
        let status = response.status().as_u16();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| TransportError(e.without_url().to_string()))?
        {
            if bytes.len() + chunk.len() > MAX_BODY_BYTES {
                bytes.zeroize();
                return Err(TransportError("the answer is too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        // The body can be a session. Valid UTF-8 becomes the text without a copy; otherwise the
        // bytes are wiped once the text with replacement characters exists.
        let body = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                let mut bytes = error.into_bytes();
                let text = String::from_utf8_lossy(&bytes).into_owned();
                bytes.zeroize();
                text
            }
        };
        Ok(Response { status, body })
    }
}
