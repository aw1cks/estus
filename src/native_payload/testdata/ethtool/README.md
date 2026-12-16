# ethtool netlink replay corpus

Raw ethtool-netlink frames recorded from real servers, replayed offline by
`../../test_ethtool_replay.py` through `estus_ethtool.get` and the vendored
YNL decoder.

## Provenance

- Captured on 2026-12-16 from eight idle x86_64 bare-metal servers during the
  validation of PR #34, with the library at commit `052b496`
  (`feat/ethtool-netlink`). Every request and every received datagram was
  kept verbatim, one hex line each.
- One file per (kernel, driver), taken from one interface of that pair:
  EL9 `5.14.0-362.el9_3`, EL9 `5.14.0-611.el9_7` and `6.18.37`; in-tree `ice`,
  `mlx5_core`, `i40e`, `igb`, `bnxt_en`, `tg3`, `sfc`, plus the out-of-tree
  `sfc` 6.4 (link down, reports `speed` 0) and `exanic` drivers.
- The decoded results are what the library returned on the server. Every
  reply field was also compared against `ethtool` text output taken the same
  minute (497 of 498 checks agreed; the one difference was `sfc` 6.4's
  `speed` 0 against `Unknown!`, a collector issue, not a decode issue). The
  oracle text is not kept here.

## File format

Each `<kernel>-<driver>.json` holds `kernel`, `driver`, `ifname`, the genetlink
`family_id` the kernel assigned to `ethtool` and `ops`: one entry per capture,
keyed by capture name (`module-eeprom-0x50-128` is a `module-eeprom` read at
offset 128 of address 0x50). An entry has

- `op` and `args`: the `estus_ethtool.get` call (the interface name is
  `ifname`);
- `requests`: the datagrams the library sent, hex. `stats` also lists the
  `strset-get` requests that name its counters. Sequence numbers differ from
  run to run and are ignored when comparing;
- `replies`: the datagrams the kernel returned, hex, one per `recv`. Each
  request is answered by its reply and an `NLMSG_ERROR` ack, or by an
  `NLMSG_ERROR` carrying the failure alone;
- `expect`: `value` (the decoded dict) or `error`, `errno`, `extack` and `msg`
  (the typed exception). `Bits` are `{"__bits__": true, "set", "mask",
  "size"}` and binary attributes are `{"__bytes__": "<hex>"}`.

The `GETFAMILY` probe was not recorded; the test synthesises it from
`family_id`.

## Redaction

The capture was redacted before it was copied here:

- MAC addresses, serial numbers and interface names are replaced
  (`eth01_ice0`, module serials `SNX0001`).
- RSS hash keys are zeroed in the reply frames and in `expect`. The capture's
  own JSON held only the key's length and SHA-256, so `expect` was rewritten to
  the zero key the replay decodes; a test fails if any key is non-zero.
- The one extra unredacted serial found when the corpus was assembled (a
  vendor-specific EEPROM field of the `mlx5_core` QSFP module) is masked with
  `X`.

Two capture encodings were rewritten to the form `expect` uses: `module-eeprom`
was stored as `{"len", "hex"}` and is now `{"data": {"__bytes__": hex}}`. The
timing and stderr fields were dropped.

## Adding a capture

Record a new interface the same way (every request and datagram, one hex line
each), redact it, and add its entries to a file here; the test needs no code
change. `test_corpus_covers_every_read_op_and_error_class` lists what the corpus
must keep covering.
