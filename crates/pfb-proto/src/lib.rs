//! Pure Rust Fastboot wire protocol implementation and `Transport` abstraction.

pub mod device_mode;
pub mod error;
pub mod frame;
pub mod mock;
pub mod transport;

pub use device_mode::{
    build_device_status, classify_device_mode, parse_bool_var, parse_fastboot_size, DeviceMode,
    DeviceStatus,
};
pub use error::ProtoError;
pub use frame::{parse_frame, parse_getvar_all_lines, CommandResponse, ResponseFrame};
pub use transport::{
    is_android_sparse, FastbootClient, RebootKind, RebootResult, Transport, DEFAULT_CMD_TIMEOUT,
    DEFAULT_IO_TIMEOUT, DEFAULT_REBOOT_TIMEOUT,
};

/// USB interface class for Android Fastboot (Vendor Specific).
pub const FASTBOOT_USB_CLASS: u8 = 0xFF;

/// USB interface subclass for Android Fastboot.
pub const FASTBOOT_USB_SUBCLASS: u8 = 0x42;

/// USB interface protocol for Android Fastboot.
pub const FASTBOOT_USB_PROTOCOL: u8 = 0x03;

/// Little-endian magic header identifying an Android Sparse image.
pub const ANDROID_SPARSE_MAGIC: u32 = 0xED26_FF3A;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockTransport;

    #[test]
    fn parse_all_frame_types() {
        assert_eq!(
            parse_frame(b"OKAY1.9").unwrap(),
            ResponseFrame::Okay("1.9".into())
        );
        assert_eq!(
            parse_frame(b"OKAY\0\0").unwrap(),
            ResponseFrame::Okay(String::new())
        );
        assert_eq!(
            parse_frame(b"FAILunknown command").unwrap(),
            ResponseFrame::Fail("unknown command".into())
        );
        assert_eq!(
            parse_frame(b"INFO\tproduct: demo").unwrap(),
            ResponseFrame::Info("\tproduct: demo".into())
        );
        assert_eq!(
            parse_frame(b"TEXTline one").unwrap(),
            ResponseFrame::Text("line one".into())
        );
        assert_eq!(
            parse_frame(b"DATA00001000").unwrap(),
            ResponseFrame::Data(0x1000)
        );
        assert!(parse_frame(b"OK").is_err());
        assert!(parse_frame(b"NOPE1234").is_err());
        assert!(parse_frame(b"DATA1234").is_err());
    }

    #[test]
    fn getvar_all_parses_tabbed_and_composite_keys() {
        let mut mock = MockTransport::new();
        mock.push_sanitized_lk_getvar_all();
        let mut client = FastbootClient::new(mock);

        let (vars, resp) = client.getvar_all().unwrap();
        assert_eq!(resp.message, "Done!!");
        assert_eq!(
            vars.get("serialno").map(String::as_str),
            Some("TESTSERIAL00001")
        );
        assert_eq!(vars.get("current-slot").map(String::as_str), Some("a"));
        assert_eq!(
            vars.get("partition-size:lk_a").map(String::as_str),
            Some("1000000")
        );
        assert_eq!(vars.get("has-slot:lk").map(String::as_str), Some("yes"));
        assert_eq!(vars.get("is-userspace").map(String::as_str), Some("no"));
        assert_eq!(
            vars.get("max-download-size").map(String::as_str),
            Some("0x8000000")
        );
        assert_eq!(client.transport().sent_strings(), vec!["getvar:all"]);
    }

    #[test]
    fn status_classifies_modes() {
        let mut mock = MockTransport::new();
        mock.push_sanitized_lk_getvar_all();
        let mut client = FastbootClient::new(mock);

        let st = client.status(None, &[]).unwrap();
        assert_eq!(st.mode, DeviceMode::NormalLk);
        assert_eq!(st.serial.as_deref(), Some("TESTSERIAL00001"));
        assert_eq!(st.current_slot.as_deref(), Some("a"));
        assert_eq!(st.max_download_size, Some(0x800_0000));
        assert_eq!(st.is_userspace, Some(false));
        assert_eq!(st.unlocked, Some(true));
        assert_eq!(st.secure, Some(false));

        let mut fastbootd_vars = std::collections::BTreeMap::new();
        fastbootd_vars.insert("is-userspace".into(), "yes".into());
        assert_eq!(
            classify_device_mode(&fastbootd_vars, &[]),
            DeviceMode::Fastbootd
        );

        let mut aee_vars = std::collections::BTreeMap::new();
        aee_vars.insert("is-userspace".into(), "no".into());
        aee_vars.insert("version-bootloader".into(), "mtk_aee_fastboot_v1".into());
        assert_eq!(
            classify_device_mode(&aee_vars, &[]),
            DeviceMode::AeeFastboot
        );

        let mut custom_vars = std::collections::BTreeMap::new();
        custom_vars.insert("is-userspace".into(), "no".into());
        custom_vars.insert("version-bootloader".into(), "custom_dev_bl".into());
        assert_eq!(
            classify_device_mode(&custom_vars, &["custom_dev"]),
            DeviceMode::CustomBootloader
        );
    }

    #[test]
    fn oem_uses_spaces_and_flashing_is_direct() {
        let mut mock = MockTransport::new();
        mock.push_frame("INFOdiag ok").push_frame("OKAY");
        mock.push_frame("OKAYunlocked");
        let mut client = FastbootClient::new(mock);

        let oem_resp = client.oem(&["device-info", "--verbose"]).unwrap();
        assert_eq!(oem_resp.info, vec!["diag ok"]);

        let flash_resp = client.flashing("get_unlock_ability").unwrap();
        assert_eq!(flash_resp.message, "unlocked");

        assert_eq!(
            client.transport().sent_strings(),
            vec!["oem device-info --verbose", "flashing get_unlock_ability"]
        );
    }

    #[test]
    fn reboot_distinguishes_fail_from_disconnect_and_timeout() {
        // Explicit FAIL must return Err(RemoteFail)
        let mut mock = MockTransport::new();
        mock.push_frame("FAILreboot blocked");
        let mut client = FastbootClient::new(mock);
        let err = client.reboot(RebootKind::Bootloader).unwrap_err();
        assert!(matches!(err, ProtoError::RemoteFail { .. }));

        // Disconnect after send is success
        let mut mock = MockTransport::new();
        mock.push_read_err(ProtoError::Disconnected("usb vanished".into()));
        let mut client = FastbootClient::new(mock);
        let res = client.reboot(RebootKind::System).unwrap();
        assert!(!res.acknowledged);
        assert!(res.disconnected_after_send);
        assert_eq!(client.transport().sent_strings(), vec!["reboot"]);

        // Timeout after send is success
        let mut mock = MockTransport::new();
        mock.push_read_err(ProtoError::Timeout);
        let mut client = FastbootClient::new(mock);
        let res = client.reboot(RebootKind::Fastboot).unwrap();
        assert!(res.disconnected_after_send);
        assert_eq!(client.transport().sent_strings(), vec!["reboot-fastboot"]);

        // OKAY response is acknowledged success
        let mut mock = MockTransport::new();
        mock.push_frame("OKAY");
        let mut client = FastbootClient::new(mock);
        let res = client.reboot(RebootKind::Recovery).unwrap();
        assert!(res.acknowledged);
        assert!(!res.disconnected_after_send);
        assert_eq!(client.transport().sent_strings(), vec!["reboot-recovery"]);
    }

    #[test]
    fn flash_streams_raw_and_rejects_sparse_before_wire_io() {
        // Sparse image must fail before sending any wire bytes
        let sparse_header = ANDROID_SPARSE_MAGIC.to_le_bytes();
        let mut sparse_img = sparse_header.to_vec();
        sparse_img.extend_from_slice(&[0u8; 64]);

        let mock = MockTransport::new();
        let mut client = FastbootClient::new(mock);
        let err = client.flash_bytes("super", &sparse_img).unwrap_err();
        assert!(matches!(
            err,
            ProtoError::SparseImageUnsupported {
                magic: ANDROID_SPARSE_MAGIC
            }
        ));
        assert!(client.transport().sent_packets().is_empty());

        // Raw image streams download + flash
        let payload = b"RAW_BOOT_IMAGE_BYTES";
        let mut mock = MockTransport::new();
        mock.push_frame(&format!("DATA{:08x}", payload.len()))
            .push_frame("OKAY")
            .push_frame("INFOwriting boot_a")
            .push_frame("OKAY");
        let mut client = FastbootClient::new(mock);
        let resp = client.flash_bytes("boot_a", payload).unwrap();
        assert_eq!(resp.info, vec!["writing boot_a"]);
        assert_eq!(
            client.transport().sent_strings(),
            vec![
                format!("download:{:08x}", payload.len()),
                "RAW_BOOT_IMAGE_BYTES".into(),
                "flash:boot_a".into(),
            ]
        );
    }

    #[test]
    fn upload_and_fetch_chunk_primitives() {
        let mut mock = MockTransport::new();
        mock.push_frame("DATA00000008")
            .push_read(b"DEADBEEF".to_vec())
            .push_frame("OKAY");
        let mut client = FastbootClient::new(mock);
        let (bytes, _) = client.upload().unwrap();
        assert_eq!(bytes, b"DEADBEEF");
        assert_eq!(client.transport().sent_strings(), vec!["upload"]);

        let mut mock = MockTransport::new();
        mock.push_frame("DATA00000004")
            .push_read(b"EXP!".to_vec())
            .push_frame("OKAY");
        let mut client = FastbootClient::new(mock);
        let (chunk, _) = client.fetch_chunk("expdb", 0x8000, 0x8000).unwrap();
        assert_eq!(chunk, b"EXP!");
        assert_eq!(
            client.transport().sent_strings(),
            vec!["fetch:expdb:0x00008000:0x00008000"]
        );
    }

    #[test]
    fn erase_set_active_boot_continue() {
        let mut mock = MockTransport::new();
        mock.push_frame("OKAY")
            .push_frame("OKAY")
            .push_frame("DATA00000004")
            .push_frame("OKAY")
            .push_frame("OKAY")
            .push_frame("OKAY");
        let mut client = FastbootClient::new(mock);

        client.erase("cache").unwrap();
        client.set_active("a").unwrap();
        client.boot_bytes(b"KERN").unwrap();
        client.continue_boot().unwrap();

        assert_eq!(
            client.transport().sent_strings(),
            vec![
                "erase:cache",
                "set_active:a",
                "download:00000004",
                "KERN",
                "boot",
                "continue",
            ]
        );
    }
}
