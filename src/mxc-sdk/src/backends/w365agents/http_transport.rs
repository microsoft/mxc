// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::time::Instant;
use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, NextTimeout, Transport};

/// Caps native TLS's relative I/O timeouts by the whole request's deadline.
#[derive(Debug)]
pub(super) struct DeadlineConnector(pub(super) Instant);

impl<T: Transport> Connector<T> for DeadlineConnector {
    type Out = DeadlineTransport<T>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        chained: Option<T>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        #[cfg(feature = "test-support")]
        if let Some(value) = std::env::var_os("MXC_W365_TEST_CONNECT_DELAY_MS") {
            let milliseconds = value
                .to_str()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid W365 fixture connect delay",
                    )
                })?;
            // Model time already spent connecting TCP before native TLS starts.
            std::thread::sleep(std::time::Duration::from_millis(milliseconds));
        }
        Ok(chained.map(|inner| DeadlineTransport {
            inner,
            deadline: self.0,
        }))
    }
}

#[derive(Debug)]
pub(super) struct DeadlineTransport<T> {
    inner: T,
    deadline: Instant,
}

impl<T: Transport> DeadlineTransport<T> {
    fn remaining(&self, mut timeout: NextTimeout) -> Result<NextTimeout, ureq::Error> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ureq::Error::Timeout(ureq::Timeout::Global));
        }
        if *timeout.after > remaining {
            timeout.after = remaining.into();
            timeout.reason = ureq::Timeout::Global;
        }
        Ok(timeout)
    }
}

impl<T: Transport> Transport for DeadlineTransport<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.inner.transmit_output(amount, self.remaining(timeout)?)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner.await_input(self.remaining(timeout)?)
    }

    fn is_open(&mut self) -> bool {
        Instant::now() < self.deadline && self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}
