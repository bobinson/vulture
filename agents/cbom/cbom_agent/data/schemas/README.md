# Vendored JSON schemas

These JSON schemas are copies of published standards. They are kept here so
that Vulture's output can be checked against the standard **offline**: nothing
fetches a schema from the network.

- The three CycloneDX schemas are used by the CBOM agent's tests. The tests
  load them into a `referencing.Registry` under their canonical `$id` URIs
  with no retrieve function, so a `$ref` that does not resolve locally fails
  instead of downloading anything.
- The SARIF schema is kept for checking Vulture's SARIF output. No automated
  test loads it today; the Go tests in `backend/pkg/report` check the SARIF
  structure directly. To validate a file by hand, use any JSON Schema tool
  with this file.

None of these files is changed by Vulture. Do not edit them; to update one,
replace it with the new upstream file and update its row below, `NOTICE` and
`THIRD_PARTY_LICENSES.md` (section 7).

| File | What it is | Upstream | Version | Licence | sha256 |
|---|---|---|---|---|---|
| `bom-1.6.schema.json` | CycloneDX Bill of Materials schema. The CBOM agent's document (`cbom_agent/core/cyclonedx.py`) is validated against it | CycloneDX specification, https://github.com/CycloneDX/specification (`schema/`); `$id` `http://cyclonedx.org/schema/bom-1.6.schema.json` | CycloneDX 1.6 | Apache-2.0 (stated in its `$comment`) | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` |
| `jsf-0.82.schema.json` | JSON Signature Format schema, referenced by `bom-1.6.schema.json` | CycloneDX specification, same repository; `$id` `http://cyclonedx.org/schema/jsf-0.82.schema.json`. JSF was developed by Anders Rundgren as part of the OpenKeyStore project | JSF 0.82 | Apache-2.0 (stated in its `$comment`) | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `spdx.schema.json` | SPDX licence id list, referenced by `bom-1.6.schema.json` | CycloneDX specification, same repository; `$id` `http://cyclonedx.org/schema/spdx.schema.json` | SPDX licence list v1.0-3.23 (its `$comment`) | Apache-2.0 (the repository's licence; the file has no header) | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` |
| `sarif-2.1.0.schema.json` | OASIS SARIF 2.1.0 schema, for checking the SARIF that `vulture check --output sarif` and `vulture scan --output sarif` write (`backend/pkg/report`) | OASIS SARIF 2.1.0 errata 01, https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json | SARIF 2.1.0 (errata 01) | OASIS copyright notice and IPR Policy (https://www.oasis-open.org/policies-guidelines/ipr/); the file has no header, so `THIRD_PARTY_LICENSES.md` section 7 carries the attribution | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` |

Check the hashes with:

```sh
sha256sum agents/cbom/cbom_agent/data/schemas/*.schema.json
```
