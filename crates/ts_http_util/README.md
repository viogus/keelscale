# ts_http_util

A collection of utilities for working with HTTP/1.1, HTTP/2, and TLS (`tls`) client connections
over plaintext or rustls (`ring`) streams. Built on top of [`http`], [`hyper`], and [`tokio`] for
use with Keelscale.

This crate is tailored for our needs, and is probably a poor fit for other use cases. If you're
looking for a general-purpose HTTP client crate, we recommend using [`hyper`] directly, or
looking at [`ureq`].

[`ureq`]: https://docs.rs/ureq/latest
