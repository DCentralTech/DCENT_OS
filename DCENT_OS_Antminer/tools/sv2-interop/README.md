# Independent SV2 interoperability tests

This separate host workspace runs DCENT_OS's production `StratumV2Client` against the official [SRI libraries](https://github.com/stratum-mining/stratum/tree/d3a05cfa8b51c6923df81f42bdac7f76b2147830), pinned to `d3a05cfa8b51c6923df81f42bdac7f76b2147830`. SRI constructs and verifies Noise, frames and binary messages; the peer does not use DCENT_OS's mock server, frame builder or certificate signer.

```sh
cd DCENT_OS_Antminer/tools/sv2-interop
cargo +1.90.0 test --locked
```

The seventeen tests exercise a pinned authority, incorrect authority, expired certificate, authenticated transport and replay rejection; fragmented TCP handshakes and frames; standard and extended channel negotiation; parked future jobs before and after a tip; active jobs carrying their own timestamp; independently calculated coinbase merkle roots; submit fields and channel flags; accepted/rejected replies and replacement jobs. The peer explicitly selects `sv2_mining_dialect = "sri_min_ntime"`. Its TCP journeys also verify nonuniform previous-hash bytes in real work headers and flush invalidated work before reconnect. Every async lifecycle has a 15-second deadline and an abort-on-drop client task. Only loopback sockets are opened. Tests run on every PR and weekly through the `dcentos-sv2-interop` CI workflow.

Two tests run the actual pinned SRI serializer against the production channel and work builder without sockets. They provide a useful codec check on restricted hosts, separately from the TCP client's clean-job and dispatcher-flush behavior. To select those two tests, run `cargo test --locked codec_future_active_and_header_journey`. The peer's accepted/rejected share replies are controlled accounting fixtures; they do not prove the submitted nonce met a real pool's target.

Two additional tests independently decode nonuniform DCENT channel-open targets with SRI's U256 codec. Two additional TCP journeys verify exact incoming targets, `SetTarget`, stable active-job targets and updated targets for parked jobs. The standard journey checks a published Bitcoin header and real nonce through production work/midstate validation: target `hash - 1` rejects, and `hash + 1` accepts. This guards numeric byte order and precision without using floating-point difficulty as the target oracle.

Four admission tests check complete channel-open responses, request/mode ownership, every truncation, missing group, extra bytes, duplicates and terminal failure/reset. Both real TCP clients close an upstream-encoded response truncated to its request/channel IDs and emit no mining work before an assigned target. The historical legacy response profile remains a separate explicitly selected behavior.

Two additional tests join negotiated extended extranonce sizes to the actual SRI B032 submission field. Zero and 32 remain legal independently of the prefix; sizes 33 and 65535 disconnect the real client before mining. A prospective-prefix TCP test compares unchanged, pre-job update and parked-job update journeys against independent raw coinbase/80-byte header literals, then decodes the actual submitted extranonce.

The harness originally discovered three production bugs: certificate verification hashed 64 wire bytes instead of the decoded 32-byte x-only static key; a single TCP read could truncate the handshake; and channel-specific submissions omitted bit 15 of the extension header. The certificate correction follows [SV2 protocol security, section 4.3.1.1](https://github.com/stratum-mining/sv2-spec/blob/main/04-Protocol-Security.md#4311-ec-point-encoding-remarks). The exact handshake read also applies to the JD transport.

The harness has its own lockfile, initially aligned with production versions for shared dependencies. None of the SRI crates is a production dependency. The dependency-age gate accepts only this exact reviewed Git source; changed registry versions still require seven days and matching checksums. Refresh the pin and lock deliberately, review API/wire changes, and rerun both this suite and the ordinary Stratum tests.

This is independent library interoperability evidence, not a full SRI pool/Bitcoin Core regtest deployment, real proof-of-work validation, live accepted-share evidence, or proof of JD mining support. Industrial hardware admission and the project's SV2 bench limits remain in force.

D-Central Technologies: [docs and recovery](https://d-central.tech) · [Fund / Donate / Support](https://d-central.tech/fund/).
