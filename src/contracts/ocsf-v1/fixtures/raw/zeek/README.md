# Zeek raw fixtures

These files are inputs of the reference mapper (`tools/probe_ocsf/mapper.py`).
Values are synthetic test data.

## Two JSON shapes

| Files | Shape | Purpose |
| --- | --- | --- |
| `conn.json`, `dns.json`, `http.json`, `ssl.json`, `files.json`, `conn-missing-id.json` | nested `"id": {"orig_h": ...}` | legacy regression fixtures used by the first contract version |
| `conn-flat.json`, `dns-flat.json`, `http-flat.json`, `ssl-flat.json` | flat `id.orig_h` / `id.orig_p` / `id.resp_h` / `id.resp_p` keys | real Zeek 9.0.2 JSON formatter / probe writer shape |

The probe writer backend (`PROBE_UDS`) serializes Zeek logs with the JSON
formatter and `include_unset_fields=false`, so nested records become dotted
keys and unset fields are omitted. `TS_EPOCH` keeps `ts` as epoch seconds, and
Zeek `bool` fields stay JSON booleans.

The fixture field sets follow the Zeek 9.0.2 default scripts:

- **conn**: `ts`, `uid`, `id`, `proto`, `service`, `duration`, `orig_bytes`,
  `resp_bytes`, `conn_state`, `local_orig`, `local_resp`, `missed_bytes`,
  `history`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes`,
  `ip_proto` (`community_id` is added by the conn policy).
- **dns**: `ts`, `uid`, `id`, `proto`, `trans_id`, `rtt`, `query`, `qclass`,
  `qclass_name`, `qtype`, `qtype_name`, `rcode`, `rcode_name`, `AA`, `TC`,
  `RD`, `RA`, `Z`, `answers`, `TTLs`, `rejected`.
- **http**: `ts`, `uid`, `id`, `trans_depth`, `method`, `host`, `uri`,
  `version`, `user_agent`, `request_body_len`, `response_body_len`,
  `status_code`, `status_msg`, `tags`, `username`, `orig_fuids`,
  `resp_fuids`, `resp_filenames`, `resp_mime_types` (`orig_fuids` and friends
  come from `http/entities.zeek`). Zeek 9.0.2 has no `content_type` column;
  the nested `http.json` fixture keeps it only to exercise the optional
  writer-provided path.
- **ssl**: `ts`, `uid`, `id`, `version`, `cipher`, `curve`, `server_name`,
  `resumed`, `next_protocol`, `established`, `cert_chain_fps`,
  `client_cert_chain_fps`, `sni_matches_cert`. The default 9.0.2 `ssl.log`
  does not include `ja3`, `ja3s`, `subject`, `issuer` or `validation_status`;
  the nested fixture keeps the latter three as optional writer extensions.

`tests/test_mapper.py::test_flat_and_nested_id_shapes_map_identically` rewrites
each flat `id.*` fixture into the nested shape and asserts both map to the same
golden event, so the two shapes cannot drift apart.

`files.json` and `conn-missing-id.json` have no flat twin: `files.log` is not
part of the HTTP OCSF change and `conn-missing-id.json` only exercises the raw
fallback path.
