# ts_derp

DERP v2 relay wire protocol, `crypto_box` framing, rate limiter, and async client for Keelscale (Cargo package `keelscale_derp`).

- Implements `Codec` frame encoding/decoding (non-fatal unknown wire frame skipping up to `MAX_RECV_FRAME_SIZE`), `ClientInfoPayload` / `ServerInfoPayload` negotiation, and token-bucket rate limiting shared with Keelscale's built-in `keel-derper` server.
- Wire framing, `ServerInfoPayload` clamping, and chunked reads are continuously tested via the `parse_derp_frames` `libFuzzer` harness.
