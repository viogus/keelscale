# ts_netcheck

Network reachability, STUN reflexive-endpoint discovery, and DERP latency prober for Keelscale (Cargo package `keelscale_netcheck`).

- Discovers IPv4/IPv6 UDP STUN endpoints across configured relays and measures DERP HTTPS latency while prioritizing reachable Tier-1 private relays (`region_id >= 900`).
- Bounds concurrent public DERP probes (`Config::max_public_probes`, default `2`) so periodic sweeps stay within strict open-FD budgets (`<= 32` peak FDs on VPS and OpenWrt routers).
