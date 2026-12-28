// SPDX-License-Identifier: CC0-1.0

//! Emits a minimal x86_64 COFF `.rsrc` object carrying a 3-entry `RT_MESSAGETABLE`
//! (Event IDs 1000, 2000, 3000 -> `"%1\r\n"`) and links it strictly into `strata-svc`.

use std::env;
use std::fs;
use std::path::PathBuf;

// Must match `EVENT_ID_INFO`, `EVENT_ID_WARN`, `EVENT_ID_ERROR` in `src/win/eventlog.rs`.
const EVENT_IDS: [u32; 3] = [1000, 2000, 3000];
const RT_MESSAGETABLE: u32 = 11;
const LANG_EN_US: u32 = 0x0409;
const MESSAGE_RESOURCE_UNICODE: u16 = 0x0001;

// COFF / PE constants from Microsoft PE/COFF specification.
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_LINE_NUMS_STRIPPED: u16 = 0x0004;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_ALIGN_4BYTES: u32 = 0x0030_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_REL_AMD64_ADDR32NB: u16 = 3;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn build_message_resource_data() -> Vec<u8> {
    let mut entry = Vec::new();
    let utf16: Vec<u16> = "%1\r\n\0".encode_utf16().collect();
    let raw_len = 4 + utf16.len() * 2;
    let padded_len = (raw_len + 3) & !3;
    push_u16(&mut entry, padded_len as u16);
    push_u16(&mut entry, MESSAGE_RESOURCE_UNICODE);
    for unit in utf16 {
        push_u16(&mut entry, unit);
    }
    entry.resize(padded_len, 0);

    let mut data = Vec::new();
    let block_count = EVENT_IDS.len() as u32;
    push_u32(&mut data, block_count);
    let entries_base = 4 + block_count * 12;
    for (idx, &id) in EVENT_IDS.iter().enumerate() {
        push_u32(&mut data, id);
        push_u32(&mut data, id);
        push_u32(&mut data, entries_base + (idx as u32) * (padded_len as u32));
    }
    for _ in EVENT_IDS {
        data.extend_from_slice(&entry);
    }
    data
}

fn push_res_dir_single_id(buf: &mut Vec<u8>, id: u32, offset_to_data: u32) {
    // IMAGE_RESOURCE_DIRECTORY (16 bytes): Characteristics, TimeDateStamp, Major, Minor, Named=0, Id=1.
    push_u32(buf, 0);
    push_u32(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 1);
    // IMAGE_RESOURCE_DIRECTORY_ENTRY (8 bytes).
    push_u32(buf, id);
    push_u32(buf, offset_to_data);
}

fn build_rsrc_coff() -> Vec<u8> {
    let payload = build_message_resource_data();

    // 3 directory levels (24 bytes each = 0x48) + IMAGE_RESOURCE_DATA_ENTRY (16 bytes) = 0x58.
    const DIR_LEVEL2_OFF: u32 = 0x18;
    const DIR_LEVEL3_OFF: u32 = 0x30;
    const DATA_ENTRY_OFF: u32 = 0x48;
    const PAYLOAD_OFF: u32 = 0x58;
    const SUBDIR_BIT: u32 = 0x8000_0000;

    let mut rsrc = Vec::with_capacity(PAYLOAD_OFF as usize + payload.len());
    push_res_dir_single_id(&mut rsrc, RT_MESSAGETABLE, SUBDIR_BIT | DIR_LEVEL2_OFF);
    push_res_dir_single_id(&mut rsrc, 1, SUBDIR_BIT | DIR_LEVEL3_OFF);
    push_res_dir_single_id(&mut rsrc, LANG_EN_US, DATA_ENTRY_OFF);

    // IMAGE_RESOURCE_DATA_ENTRY: OffsetToData carries the section-relative addend (`PAYLOAD_OFF`)
    // relocated by `IMAGE_REL_AMD64_ADDR32NB` against `.rsrc` into the final image RVA.
    push_u32(&mut rsrc, PAYLOAD_OFF);
    push_u32(&mut rsrc, payload.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);
    assert_eq!(rsrc.len(), PAYLOAD_OFF as usize);
    rsrc.extend_from_slice(&payload);

    // COFF file layout: 20-byte header + 40-byte section header + `.rsrc` + 10-byte reloc + 18-byte sym + 4-byte strtab.
    const RAW_DATA_OFF: u32 = 20 + 40;
    let reloc_off = RAW_DATA_OFF + rsrc.len() as u32;
    let symtab_off = reloc_off + 10;

    let mut obj = Vec::with_capacity(symtab_off as usize + 18 + 4);
    // IMAGE_FILE_HEADER (20 bytes).
    push_u16(&mut obj, IMAGE_FILE_MACHINE_AMD64);
    push_u16(&mut obj, 1);
    push_u32(&mut obj, 0);
    push_u32(&mut obj, symtab_off);
    push_u32(&mut obj, 1);
    push_u16(&mut obj, 0);
    push_u16(&mut obj, IMAGE_FILE_LINE_NUMS_STRIPPED);

    // IMAGE_SECTION_HEADER (40 bytes).
    obj.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut obj, 0);
    push_u32(&mut obj, 0);
    push_u32(&mut obj, rsrc.len() as u32);
    push_u32(&mut obj, RAW_DATA_OFF);
    push_u32(&mut obj, reloc_off);
    push_u32(&mut obj, 0);
    push_u16(&mut obj, 1);
    push_u16(&mut obj, 0);
    push_u32(&mut obj, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_ALIGN_4BYTES | IMAGE_SCN_MEM_READ);

    // Raw `.rsrc` bytes.
    obj.extend_from_slice(&rsrc);

    // IMAGE_RELOCATION (10 bytes): relocate `IMAGE_RESOURCE_DATA_ENTRY.OffsetToData` at `DATA_ENTRY_OFF`.
    push_u32(&mut obj, DATA_ENTRY_OFF);
    push_u32(&mut obj, 0);
    push_u16(&mut obj, IMAGE_REL_AMD64_ADDR32NB);

    // IMAGE_SYMBOL (18 bytes): static section symbol `.rsrc` (SectionNumber = 1, Value = 0).
    obj.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut obj, 0);
    push_u16(&mut obj, 1);
    push_u16(&mut obj, 0);
    obj.push(IMAGE_SYM_CLASS_STATIC);
    obj.push(0);

    // String table (minimum 4-byte size header, empty).
    push_u32(&mut obj, 4);
    obj
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR not set"));
    let obj_path = out_dir.join("strata_eventlog_msg.o");
    fs::write(&obj_path, build_rsrc_coff()).expect("writing strata_eventlog_msg.o");
    println!("cargo:rustc-link-arg-bin=strata-svc={}", obj_path.display());
}
