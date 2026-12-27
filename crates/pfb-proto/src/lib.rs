//! Pure Rust Fastboot wire protocol implementation and `Transport` abstraction.

pub mod device_mode;
pub mod error;
pub mod frame;
pub mod mock;
pub mod sparse;
pub mod transport;

pub use device_mode::{
    build_device_status, classify_device_mode, parse_bool_var, parse_fastboot_size, DeviceMode,
    DeviceStatus,
};
pub use error::ProtoError;
pub use frame::{parse_frame, parse_getvar_all_lines, CommandResponse, ResponseFrame};
pub use sparse::{
    is_android_sparse, parse_sparse_metadata, plan_raw_splits, plan_sparse_splits, SplitReader,
    DEFAULT_SPARSE_LIMIT,
};
pub use transport::{
    FastbootClient, FetchOptions, FetchReport, FetchWireFormat, FlashReport, RebootKind,
    RebootResult, Transport, DEFAULT_CMD_TIMEOUT, DEFAULT_FETCH_CHUNK_SIZE, DEFAULT_IO_TIMEOUT,
    DEFAULT_REBOOT_TIMEOUT,
};

/// USB interface class for Android Fastboot (Vendor Specific).
pub const FASTBOOT_USB_CLASS: u8 = 0xFF;

/// USB interface subclass for Android Fastboot.
pub const FASTBOOT_USB_SUBCLASS: u8 = 0x42;

/// USB interface protocol for Android Fastboot.
pub const FASTBOOT_USB_PROTOCOL: u8 = 0x03;

/// Little-endian magic header identifying an Android Sparse image.
pub const ANDROID_SPARSE_MAGIC: u32 = android_sparse_image::HEADER_MAGIC;

#[cfg(test)]
mod tests {
    use android_sparse_image::{ChunkHeader, FileHeader, DEFAULT_BLOCKSIZE};

    use super::*;
    use crate::mock::MockTransport;
    use crate::sparse::encode_sparse_for_test;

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
            ResponseFrame::Data {
                len: 0x1000,
                trailing: Vec::new()
            }
        );
        assert_eq!(
            parse_frame(b"DATA00000004ABCD").unwrap(),
            ResponseFrame::Data {
                len: 4,
                trailing: b"ABCD".to_vec()
            }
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
        let mut mock = MockTransport::new();
        mock.push_frame("FAILreboot blocked");
        let mut client = FastbootClient::new(mock);
        let err = client.reboot(RebootKind::Bootloader).unwrap_err();
        assert!(matches!(err, ProtoError::RemoteFail { .. }));

        let mut mock = MockTransport::new();
        mock.push_read_err(ProtoError::Disconnected("usb vanished".into()));
        let mut client = FastbootClient::new(mock);
        let res = client.reboot(RebootKind::System).unwrap();
        assert!(!res.acknowledged);
        assert!(res.disconnected_after_send);
        assert_eq!(client.transport().sent_strings(), vec!["reboot"]);

        let mut mock = MockTransport::new();
        mock.push_read_err(ProtoError::Timeout);
        let mut client = FastbootClient::new(mock);
        let res = client.reboot(RebootKind::Fastboot).unwrap();
        assert!(res.disconnected_after_send);
        assert_eq!(client.transport().sent_strings(), vec!["reboot-fastboot"]);

        let mut mock = MockTransport::new();
        mock.push_frame("OKAY");
        let mut client = FastbootClient::new(mock);
        let res = client.reboot(RebootKind::Recovery).unwrap();
        assert!(res.acknowledged);
        assert!(!res.disconnected_after_send);
        assert_eq!(client.transport().sent_strings(), vec!["reboot-recovery"]);
    }

    #[test]
    fn flash_small_raw_direct() {
        let payload = b"RAW_BOOT_IMAGE_BYTES";
        let mut mock = MockTransport::new();
        mock.push_frame(&format!("DATA{:08x}", payload.len()))
            .push_frame("OKAY")
            .push_frame("INFOwriting boot_a")
            .push_frame("OKAY");
        let mut client = FastbootClient::new(mock);
        let report = client
            .flash_bytes("boot_a", payload, Some(0x800_0000), false)
            .unwrap();
        assert_eq!(report.chunks_flashed, 1);
        assert!(!report.used_sparse);
        assert_eq!(report.info, vec!["writing boot_a"]);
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
    fn flash_large_raw_auto_splits_into_android_sparse() {
        // 3 blocks (12 KiB) raw image with an artificial 9 KiB max-download-size
        // -> forces auto-sparse encoding into multiple valid sparse downloads.
        let mut raw = vec![0u8; 4096 * 3];
        raw[0..4].copy_from_slice(b"BLK0");
        raw[4096..4100].copy_from_slice(b"BLK1");
        raw[8192..8196].copy_from_slice(b"BLK2");

        let max_dl = 9000u64;
        let expected_splits = plan_raw_splits(raw.len() as u64, max_dl).unwrap();
        assert!(expected_splits.len() >= 2);

        let mut mock = MockTransport::new();
        for s in &expected_splits {
            mock.push_frame(&format!("DATA{:08x}", s.sparse_size()))
                .push_frame("OKAY")
                .push_frame("OKAY");
        }

        let mut client = FastbootClient::new(mock);
        let report = client
            .flash_bytes("super", &raw, Some(max_dl), false)
            .unwrap();
        assert!(report.used_sparse);
        assert_eq!(report.chunks_flashed, expected_splits.len());

        // Verify every downloaded payload starts with valid Android Sparse magic
        // and follows download -> payload -> flash:super ordering.
        let sent = client.transport().sent_packets();
        assert_eq!(sent.len(), expected_splits.len() * 3);
        for (idx, s) in expected_splits.iter().enumerate() {
            let cmd = String::from_utf8_lossy(&sent[idx * 3]);
            assert_eq!(cmd, format!("download:{:08x}", s.sparse_size()));
            let body = &sent[idx * 3 + 1];
            assert_eq!(body.len() as u64, s.sparse_size());
            assert!(is_android_sparse(body));
            let fh = FileHeader::from_bytes(body[..28].try_into().unwrap()).unwrap();
            assert_eq!(fh.block_size, DEFAULT_BLOCKSIZE);
            assert_eq!(String::from_utf8_lossy(&sent[idx * 3 + 2]), "flash:super");
        }
    }

    #[test]
    fn flash_existing_sparse_with_raw_fill_dontcare_splits_cleanly() {
        let bs = DEFAULT_BLOCKSIZE;
        let raw_block = vec![0xABu8; 4096 * 2]; // 2 raw blocks = 8192 B
        let fill_word = 0x1122_3344u32.to_le_bytes();
        let sparse_img = encode_sparse_for_test(
            bs.get(),
            &[
                (ChunkHeader::new_raw(2, bs).unwrap(), &raw_block),
                (ChunkHeader::new_fill(4), &fill_word),
                (ChunkHeader::new_dontcare(8), &[]),
                (ChunkHeader::new_raw(1, bs).unwrap(), &vec![0xCDu8; 4096]),
            ],
        );

        let max_dl = 6000u64; // smaller than 2 raw blocks -> forces resplitting!
        let mut cur = std::io::Cursor::new(&sparse_img);
        let expected_splits = plan_sparse_splits(&mut cur, max_dl).unwrap();
        assert!(expected_splits.len() >= 3);

        let mut mock = MockTransport::new();
        for s in &expected_splits {
            mock.push_frame(&format!("DATA{:08x}", s.sparse_size()))
                .push_frame("OKAY")
                .push_frame("OKAY");
        }

        let mut client = FastbootClient::new(mock);
        let report = client
            .flash_bytes("system", &sparse_img, Some(max_dl), false)
            .unwrap();
        assert!(report.used_sparse);
        assert_eq!(report.chunks_flashed, expected_splits.len());

        // Each split must be a valid Android Sparse image <= max_dl.
        let sent = client.transport().sent_packets();
        for idx in 0..expected_splits.len() {
            let body = &sent[idx * 3 + 1];
            assert!(body.len() as u64 <= max_dl);
            let mut body_cur = std::io::Cursor::new(body);
            let (fh, chunks) = parse_sparse_metadata(&mut body_cur).unwrap();
            assert_eq!(fh.block_size, bs);
            assert!(!chunks.is_empty());
        }
    }

    #[test]
    fn windowed_fetch_exact_non_multiple_and_offset() {
        // 10-byte fetch with 4-byte chunks at offset 0x100 -> 3 windows: 4 + 4 + 2 bytes.
        let mut mock = MockTransport::new();
        mock.push_frame("DATA00000004")
            .push_read(b"AAAA".to_vec())
            .push_frame("OKAY")
            .push_frame("DATA00000004")
            .push_read(b"BBBB".to_vec())
            .push_frame("OKAY")
            .push_frame("DATA00000002")
            .push_read(b"CC".to_vec())
            .push_frame("OKAY");

        let mut client = FastbootClient::new(mock);
        let mut out = Vec::new();
        let report = client
            .fetch_windowed(
                "expdb",
                &mut out,
                &FetchOptions {
                    offset: 0x100,
                    size: Some(10),
                    chunk_size: 4,
                },
            )
            .unwrap();

        assert_eq!(out, b"AAAABBBBCC");
        assert_eq!(report.bytes_fetched, 10);
        assert_eq!(report.chunks, 3);
        assert_eq!(report.wire_format, FetchWireFormat::AospHex0x);
        assert_eq!(
            client.transport().sent_strings(),
            vec![
                "fetch:expdb:0x00000100:0x00000004",
                "fetch:expdb:0x00000104:0x00000004",
                "fetch:expdb:0x00000108:0x00000002",
            ]
        );
    }

    #[test]
    fn windowed_fetch_queries_partition_size_and_propagates_midstream_disconnect() {
        // Queries partition-size:expdb = 8, fetches chunk 0 (4B), disconnects on chunk 1 -> Err!
        let mut mock = MockTransport::new();
        mock.push_frame("OKAY0x8")
            .push_frame("DATA00000004")
            .push_read(b"1234".to_vec())
            .push_frame("OKAY")
            .push_read_err(ProtoError::Disconnected("device rebooted".into()));

        let mut client = FastbootClient::new(mock);
        let mut out = Vec::new();
        let err = client
            .fetch_windowed(
                "expdb",
                &mut out,
                &FetchOptions {
                    offset: 0,
                    size: None,
                    chunk_size: 4,
                },
            )
            .unwrap_err();
        assert!(matches!(err, ProtoError::Disconnected(_)));
        assert_eq!(out, b"1234");
    }

    #[test]
    fn windowed_fetch_negotiates_zofs_fallback() {
        // Bootloader rejects AospHex0x and PlainHex with FAIL, accepts getvar:zofs + fetch:<part>.
        let mut mock = MockTransport::new();
        mock.push_frame("FAILunknown command") // AospHex0x rejected
            .push_frame("FAILunknown command") // PlainHex rejected
            .push_frame("OKAY") // getvar:zofs:00000000
            .push_frame("DATA00000004")
            .push_read(b"ZOF1".to_vec())
            .push_frame("OKAY")
            .push_frame("OKAY") // getvar:zofs:00000004
            .push_frame("DATA00000004")
            .push_read(b"ZOF2".to_vec())
            .push_frame("OKAY");

        let mut client = FastbootClient::new(mock);
        let mut out = Vec::new();
        let report = client
            .fetch_windowed(
                "expdb",
                &mut out,
                &FetchOptions {
                    offset: 0,
                    size: Some(8),
                    chunk_size: 4,
                },
            )
            .unwrap();
        assert_eq!(out, b"ZOF1ZOF2");
        assert_eq!(report.wire_format, FetchWireFormat::ZofsThenFetch);
        assert_eq!(report.chunks, 2);
    }

    #[test]
    fn upload_and_erase_set_active_boot_continue() {
        let mut mock = MockTransport::new();
        mock.push_frame("DATA00000008")
            .push_read(b"DEADBEEF".to_vec())
            .push_frame("OKAY")
            .push_frame("OKAY")
            .push_frame("OKAY")
            .push_frame("DATA00000004")
            .push_frame("OKAY")
            .push_frame("OKAY")
            .push_frame("OKAY");
        let mut client = FastbootClient::new(mock);

        let (bytes, _) = client.upload().unwrap();
        assert_eq!(bytes, b"DEADBEEF");
        client.erase("cache").unwrap();
        client.set_active("a").unwrap();
        client.boot_bytes(b"KERN").unwrap();
        client.continue_boot().unwrap();

        assert_eq!(
            client.transport().sent_strings(),
            vec![
                "upload",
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
