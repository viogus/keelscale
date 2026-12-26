use core::net::IpAddr;

use bytes::Bytes;

use crate::netcore::{
    ChannelClosedError, Error, HasChannel, MAX_INJECTED_INGRESS, Netstack, Response,
    command::stack_control,
};

/// Extension methods for control channels ([`HasChannel`]) supporting ergonomic operations
/// around [`stack_control::Command`]s.
pub trait NetstackControl: HasChannel {
    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips_blocking(&self, ips: impl IntoIterator<Item = IpAddr>) -> Result<(), Error> {
        self.request_blocking(
            None,
            stack_control::Command::SetIps {
                new_ips: ips.into_iter().collect(),
            },
        )?
        .to_ok()
    }

    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();
        let new_ips = ips.into_iter().collect();

        async move {
            crate::netcore::request(channel, None, stack_control::Command::SetIps { new_ips })
                .await?
                .to_ok()
        }
    }

    /// Enable or disable "any-IP" acceptance on the netstack interface.
    ///
    /// See [`stack_control::Command::SetAnyIp`] for the safety constraints: this must only be
    /// used on a dedicated forwarder netstack.
    fn set_any_ip_blocking(&self, enabled: bool) -> Result<(), Error> {
        self.request_blocking(None, stack_control::Command::SetAnyIp { enabled })?
            .to_ok()
    }

    /// Enable or disable "any-IP" acceptance on the netstack interface.
    ///
    /// See [`stack_control::Command::SetAnyIp`] for the safety constraints: this must only be
    /// used on a dedicated forwarder netstack.
    fn set_any_ip(&self, enabled: bool) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();

        async move {
            crate::netcore::request(channel, None, stack_control::Command::SetAnyIp { enabled })
                .await?
                .to_ok()
        }
    }

    /// Enqueue a raw IP packet for immediate ingress replay without awaiting a reply.
    fn inject_ingress_nonblocking(&self, packet: Bytes) -> Result<(), ChannelClosedError> {
        self.request_nonblocking(None, stack_control::Command::InjectIngress { packet })
    }

    /// Enqueue a raw IP packet for immediate ingress replay.
    fn inject_ingress(&self, packet: Bytes) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();

        async move {
            crate::netcore::request(
                channel,
                None,
                stack_control::Command::InjectIngress { packet },
            )
            .await?
            .to_ok()
        }
    }
}

impl<T> NetstackControl for T where T: HasChannel {}

impl Netstack {
    #[tracing::instrument(skip(self), level = "debug")]
    pub(crate) fn process_stack_control(&mut self, command: stack_control::Command) -> Response {
        match command {
            stack_control::Command::SetIps { new_ips } => {
                if !self.direct_set_ips(new_ips.iter().copied()) {
                    tracing::error!(
                        ?new_ips,
                        "not enough address storage space configured in smoltcp"
                    );

                    return Error::buffer_full().into();
                }

                Response::Ok
            }
            stack_control::Command::SetAnyIp { enabled } => {
                self.iface.set_any_ip(enabled);
                tracing::debug!(enabled, "set any-IP acceptance");
                Response::Ok
            }
            stack_control::Command::InjectIngress { packet } => {
                if self.injected_ingress.len() < MAX_INJECTED_INGRESS {
                    self.injected_ingress.push_back(packet);
                } else {
                    tracing::trace!(
                        cap = MAX_INJECTED_INGRESS,
                        "injected_ingress queue full; tail-dropping replayed frame"
                    );
                }
                Response::Ok
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use smoltcp::time::Instant;

    use crate::netcore::{Config, HasChannel, MAX_INJECTED_INGRESS, Netstack, NetstackControl};

    #[test]
    fn injected_ingress_queue_caps_at_max_injected_ingress() {
        let mut stack = Netstack::new(Config::default(), Instant::ZERO);
        let ch = stack.command_channel();
        let pkt = Bytes::from_static(&[0x45, 0x00, 0x00, 0x14]);
        for _ in 0..(MAX_INJECTED_INGRESS + 64) {
            ch.inject_ingress_nonblocking(pkt.clone())
                .expect("channel open");
        }
        stack.process_cmds();
        assert_eq!(stack.injected_ingress_len(), MAX_INJECTED_INGRESS);
    }
}
