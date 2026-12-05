use super::Resolver;
use crate::network;

impl Resolver {
    /// Checks the networks against each other and finds the paths of every flow.
    pub(super) fn finish_networks(&mut self) {
        network::finish(&mut self.model, &mut self.diags, self.network_broken);
    }
}
