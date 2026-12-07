# proxy-attest

Shared foundational library for the `proxy-iroh` ecosystem.

`proxy-attest` provides reusable authentication, cryptographic and support utilities used by client implementations. It keeps common functionality in one place to ensure consistent behaviour across the proxy ecosystem.

## Usage

Add `proxy-attest` as a workspace dependency:

```toml
[dependencies]
proxy-attest = { path = "../proxy-attest" }
```

The library is exposed under the crate name `proxy_attest`:

```rust
use proxy_attest::crypto;
```

## License

Licensed under the [MIT License](../LICENSE).
