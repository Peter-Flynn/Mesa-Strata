// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_proto::local::LOCAL_MSG;

// zfsd parses netd's messages and the client's halves parse each other's: every decoder
// must reject or round-trip exactly.
fuzz_target!(|data: &[u8]| {
    let mut buf = [0u8; LOCAL_MSG];
    let n = data.len().min(LOCAL_MSG);
    buf[..n].copy_from_slice(&data[..n]);
    if let Ok(r) = strata_proto::zipc::ZReq::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_proto::zipc::ZResp::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_proto::zipc::MountReq::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_proto::zipc::MountResp::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_client::ipc::CReq::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_client::ipc::CResp::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_client::open_helper::OpenReq::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_client::open_helper::OpenResp::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_svc::ipc::WReq::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_svc::ipc::WResp::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_svc::ipc::CliReq::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
    if let Ok(r) = strata_svc::ipc::CliResp::decode(&buf) {
        assert_eq!(*r.encode().unwrap(), buf);
    }
});
