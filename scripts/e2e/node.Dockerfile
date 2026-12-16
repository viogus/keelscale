# Node image for the offline E2E harness (scripts/e2e/run.sh).
# Plain Ubuntu 24.04 plus the tools the TUN-mode, DERP-TLS, MagicDNS, ACL and subnet-router checks
# need: `ip` (to inspect and deliberately break the kernel routing state), `ping` (to send real ICMP
# through the TUN device), `openssl` + `socat` + `curl` + `ca-certificates` (to generate a pinned
# ECDSA P-256 cert, terminate TLS in front of Headscale's embedded DERP, probe TCP ACLs/NoSNAT
# source IPs, and check HTTP/HTTPS endpoints), and `dig` (`bind9-dnsutils` for UDP/TCP MagicDNS
# A/AAAA/PTR assertions). The keelscaled binary is bind-mounted at run time, so this image never
# contains it.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}
RUN (apt-get -o Acquire::Retries=5 update && apt-get -o Acquire::Retries=5 install -y --no-install-recommends iproute2 iputils-ping openssl socat curl ca-certificates bind9-dnsutils \
  || (sleep 3 && apt-get -o Acquire::Retries=5 update && apt-get -o Acquire::Retries=5 install -y --no-install-recommends iproute2 iputils-ping openssl socat curl ca-certificates bind9-dnsutils)) \
 && rm -rf /var/lib/apt/lists/*
