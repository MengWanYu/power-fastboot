use std::collections::VecDeque;
use std::time::Duration;

use crate::{ProtoError, Transport};

/// Deterministic in-memory transport for unit and integration testing.
#[derive(Debug, Default)]
pub struct MockTransport {
    sent: Vec<Vec<u8>>,
    responses: VecDeque<Result<Vec<u8>, ProtoError>>,
    fail_next_write: Option<ProtoError>,
}

impl MockTransport {
    /// Create an empty [`MockTransport`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a raw byte packet to be returned by the next `read` call.
    pub fn push_read(&mut self, packet: impl Into<Vec<u8>>) -> &mut Self {
        self.responses.push_back(Ok(packet.into()));
        self
    }

    /// Queue a text Fastboot frame such as `"OKAY"` or `"INFOproduct: demo"`.
    pub fn push_frame(&mut self, frame: &str) -> &mut Self {
        self.push_read(frame.as_bytes().to_vec())
    }

    /// Queue an error to be returned by the next `read` call.
    pub fn push_read_err(&mut self, err: ProtoError) -> &mut Self {
        self.responses.push_back(Err(err));
        self
    }

    /// Make the next `write` call return `err`.
    pub fn fail_next_write(&mut self, err: ProtoError) -> &mut Self {
        self.fail_next_write = Some(err);
        self
    }

    /// All raw buffers written to the transport in order.
    pub fn sent_packets(&self) -> &[Vec<u8>] {
        &self.sent
    }

    /// Sent packets interpreted as UTF-8 strings (useful for inspecting commands).
    pub fn sent_strings(&self) -> Vec<String> {
        self.sent
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect()
    }

    /// Queue a sanitized LK `getvar:all` response modeled on a real MTK/LK device.
    pub fn push_sanitized_lk_getvar_all(&mut self) -> &mut Self {
        let lines = [
            "INFO\toff-mode-charge: 1",
            "INFO\tslot-retry-count:b: 0",
            "INFO\tslot-retry-count:a: 1",
            "INFO\tslot-successful:b: no",
            "INFO\tslot-successful:a: yes",
            "INFO\tslot-unbootable:b: yes",
            "INFO\tslot-unbootable:a: no",
            "INFO\tslot-count: 2",
            "INFO\tcurrent-slot: a",
            "INFO\tunlocked: yes",
            "INFO\tsecure: no",
            "INFO\tpartition-type:lk_b: raw",
            "INFO\tpartition-type:lk_a: raw",
            "INFO\tpartition-size:lk_b: 1000000",
            "INFO\tpartition-size:lk_a: 1000000",
            "INFO\thas-slot:lk: yes",
            "INFO\tis-userspace: no",
            "INFO\tserialno: TESTSERIAL00001",
            "INFO\tproduct: generic_arm64",
            "INFO\tmax-download-size: 0x8000000",
            "INFO\tversion-bootloader: generic_lk_20260101",
            "INFO\tversion: 1.9",
            "OKAYDone!!",
        ];
        for line in lines {
            self.push_frame(line);
        }
        self
    }
}

impl Transport for MockTransport {
    fn write(&mut self, data: &[u8], _timeout: Duration) -> Result<usize, ProtoError> {
        if let Some(err) = self.fail_next_write.take() {
            return Err(err);
        }
        self.sent.push(data.to_vec());
        Ok(data.len())
    }

    fn read(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<usize, ProtoError> {
        let next = self
            .responses
            .pop_front()
            .ok_or_else(|| ProtoError::Protocol("MockTransport read queue exhausted".into()))?;
        let data = next?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        if data.len() > buf.len() {
            self.responses.push_front(Ok(data[n..].to_vec()));
        }
        Ok(n)
    }
}
