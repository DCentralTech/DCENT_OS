//! Shared Bitcoin developer-reference, Mujina, ESP-Miner and synthetic V1 vectors.
#![cfg(feature = "sv2")]

use dcentrald_stratum::v1::job::{generate_extranonce2, process_job};
use dcentrald_stratum::v2::adapter::sv2_to_job_template;
use dcentrald_stratum::v2::types::{NewMiningJob, SetNewPrevHash};
use dcentrald_stratum::work::{
    bip310_version_bits, compute_midstate_from_prefix, validate_full_header,
};
use dcentrald_stratum::WorkBuilder;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn known_answers_through_real_work_builder() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../scripts/fixtures/mining_kat_vectors.json"
    ))
    .unwrap();
    let decode = |field: &Value| hex::decode(field.as_str().unwrap()).unwrap();
    let header = decode(&vectors["header"]);
    let word = |offset| u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap());
    let prev = SetNewPrevHash {
        channel_id: 7,
        job_id: 11,
        prev_hash: header[4..36].try_into().unwrap(),
        min_ntime: word(68),
        nbits: word(72),
    };
    let job = NewMiningJob {
        channel_id: 7,
        job_id: 11,
        future_job: false,
        version: word(0),
        merkle_root: header[36..68].try_into().unwrap(),
    };
    let mut template = sv2_to_job_template(&job, &prev, 7, &[], 0, [0xff; 32]);
    let work = WorkBuilder::new().next_work(&template).unwrap();
    let mut actual = work.version.to_le_bytes().to_vec();
    actual.extend(work.prev_block_hash);
    actual.extend(work.merkle_root);
    actual.extend(work.ntime.to_le_bytes());
    actual.extend(work.nbits.to_le_bytes());
    actual.extend(word(76).to_le_bytes());
    assert_eq!(
        actual, header,
        "SV2 previous hash must survive work assembly"
    );
    let mut hash = Sha256::digest(Sha256::digest(actual));
    hash.reverse();
    assert_eq!(hex::encode(hash), vectors["display_hash"]);

    let notify = &vectors["notify"];
    template.coinbase1 = decode(&notify[2]);
    template.coinbase2 = decode(&notify[3]);
    template.extranonce1 = decode(&vectors["extranonce1"]);
    template.merkle_branches = vec![decode(&notify[4][0]).try_into().unwrap()];
    for row in vectors["widths"].as_array().unwrap() {
        let en2 = decode(&row["en2"]);
        template.extranonce2_size = en2.len();
        let counter = row["counter"].as_u64().unwrap();
        assert_eq!(generate_extranonce2(counter, en2.len()).unwrap(), en2);
        let (root, _, _) = process_job(&template, counter).unwrap();
        assert_eq!(hex::encode(root), row["merkle"]);
    }

    for name in ["esp13", "block_881423"] {
        let row = &vectors[name];
        let notify = &row["notify"];
        let header: [u8; 80] = decode(&row["header"]).try_into().unwrap();
        let number = |s: &Value| u32::from_str_radix(s.as_str().unwrap(), 16).unwrap();
        template.prev_block_hash = decode(&notify[1]).try_into().unwrap();
        template.coinbase1 = decode(&notify[2]);
        template.coinbase2 = decode(&notify[3]);
        template.merkle_branches = notify[4]
            .as_array()
            .unwrap()
            .iter()
            .map(|branch| decode(branch).try_into().unwrap())
            .collect();
        template.extranonce1 = decode(&row["extranonce1"]);
        template.extranonce2_size = 4;
        template.ntime = number(&notify[7]);
        template.nbits = number(&notify[6]);
        template.version = number(&notify[5]);
        if name == "block_881423" {
            let bits = number(&row["raw_version_bits"]) << 13;
            template.version = (template.version & !0x1fff_e000) | bits;
            assert_eq!(
                bip310_version_bits(template.version, 0x1fff_e000).as_deref(),
                row["submit"][4].as_str()
            );
        } else {
            let targets = &vectors["targets"]["683.515"];
            for (mode, accepted) in [("bdiff", false), ("pdiff", true)] {
                assert_eq!(
                    validate_full_header(&header, &decode(&targets[mode]).try_into().unwrap()),
                    accepted
                );
            }
        }
        let en2 = u32::from_le_bytes(decode(&row["submit"][1]).try_into().unwrap());
        let (root, midstate, tail) = process_job(&template, en2.into()).unwrap();
        assert_eq!(root, header[36..68]);
        assert_eq!(hex::encode(midstate), row["midstate"]);
        assert_eq!(
            midstate,
            compute_midstate_from_prefix(header[..64].try_into().unwrap())
        );
        assert_eq!(tail[..12], header[64..76]);
        assert_eq!(number(&row["submit"][3]).to_le_bytes(), header[76..]);
        assert_eq!(
            hex::encode(
                Sha256::digest(Sha256::digest(header))
                    .iter()
                    .rev()
                    .copied()
                    .collect::<Vec<_>>()
            ),
            row["display_hash"]
        );
    }
}
