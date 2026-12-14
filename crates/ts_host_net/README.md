# ts_host_net

Host route + DNS programming for TUN transport mode.

The single host-integration chokepoint (the host-side analogue of
`ts_forwarder`'s `RealDialer`): it programs dual-stack IPv4/IPv6 routes,
RPDB rules, fail-closed IPv6 exit blackholes, and host split-DNS, and
reverses them on teardown.
