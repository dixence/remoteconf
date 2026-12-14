// Copyright Idempotent Ltd, licensed under the Mozilla Public License Version 2.0.
// SPDX-License-Identifier: MPL-2.0

//! The one HTTP exchange the S3 store needs: reqwest natively, fetch in a browser.

use crate::store::StoreError;

/// `Send + Sync` natively, nothing in a browser, whose values never cross threads.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSync for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// Names in lowercase.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait Http: MaybeSync {
    /// Any answer the server gave, whatever its status; an error only when no answer came.
    async fn send(&self, request: Request) -> Result<Response, StoreError>;
    /// The longest a request takes before its answer or its failure.
    fn timeout(&self) -> std::time::Duration;
}

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
pub use native::ReqwestHttp;

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod native {
    use super::{Http, Request, Response};
    use crate::s3::ConfigError;
    use crate::store::{MAX_HOLD, StoreError};
    use std::time::Duration;

    pub struct ReqwestHttp {
        client: reqwest::Client,
        timeout: Duration,
    }

    impl ReqwestHttp {
        /// `timeout` bounds each request, so it must outlast the longest held listing.
        pub fn new(timeout: Duration) -> Result<Self, ConfigError> {
            if timeout <= MAX_HOLD {
                return Err(ConfigError::TimeoutWithinHold(timeout));
            }
            let client = reqwest::Client::builder().timeout(timeout).build().map_err(|e| ConfigError::HttpClient(e.to_string()))?;
            Ok(Self { client, timeout })
        }
    }

    #[async_trait::async_trait]
    impl Http for ReqwestHttp {
        async fn send(&self, request: Request) -> Result<Response, StoreError> {
            let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| StoreError::Transport(e.to_string()))?;
            let mut builder = self.client.request(method, &request.url);
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            let response = builder.body(request.body).send().await.map_err(|e| StoreError::Transport(e.to_string()))?;
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter_map(|(name, value)| Some((name.as_str().to_string(), value.to_str().ok()?.to_string())))
                .collect();
            let body = response.bytes().await.map_err(|e| StoreError::Transport(e.to_string()))?.to_vec();
            Ok(Response { status, headers, body })
        }

        fn timeout(&self) -> Duration {
            self.timeout
        }
    }
}

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub use browser::FetchHttp;

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
mod browser {
    use super::{Http, Request, Response};
    use crate::store::StoreError;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    /// fetch of the page or of the worker it runs in.
    pub struct FetchHttp;

    fn transport(value: JsValue) -> StoreError {
        StoreError::Transport(value.as_string().unwrap_or_else(|| format!("{value:?}")))
    }

    #[async_trait::async_trait(?Send)]
    impl Http for FetchHttp {
        async fn send(&self, request: Request) -> Result<Response, StoreError> {
            let headers = web_sys::Headers::new().map_err(transport)?;
            for (name, value) in &request.headers {
                headers.append(name, value).map_err(transport)?;
            }
            let init = web_sys::RequestInit::new();
            init.set_method(request.method);
            init.set_headers(&headers);
            if !request.body.is_empty() {
                init.set_body(&js_sys::Uint8Array::from(request.body.as_slice()));
            }
            let global = js_sys::global();
            let promise = if let Some(window) = global.dyn_ref::<web_sys::Window>() {
                window.fetch_with_str_and_init(&request.url, &init)
            } else if let Some(worker) = global.dyn_ref::<web_sys::WorkerGlobalScope>() {
                worker.fetch_with_str_and_init(&request.url, &init)
            } else {
                return Err(StoreError::Transport("no window nor worker to fetch from".into()));
            };
            let response: web_sys::Response = JsFuture::from(promise).await.map_err(transport)?.unchecked_into();
            let mut answer_headers = Vec::new();
            let entries = js_sys::try_iter(&response.headers()).map_err(transport)?;
            for entry in entries.into_iter().flatten() {
                let pair: js_sys::Array = entry.map_err(transport)?.unchecked_into();
                if let (Some(name), Some(value)) = (pair.get(0).as_string(), pair.get(1).as_string()) {
                    answer_headers.push((name.to_ascii_lowercase(), value));
                }
            }
            let buffer = JsFuture::from(response.array_buffer().map_err(transport)?).await.map_err(transport)?;
            let body = js_sys::Uint8Array::new(&buffer).to_vec();
            Ok(Response { status: response.status(), headers: answer_headers, body })
        }

        /// fetch sets no bound: a request may take forever.
        fn timeout(&self) -> std::time::Duration {
            std::time::Duration::MAX
        }
    }
}
