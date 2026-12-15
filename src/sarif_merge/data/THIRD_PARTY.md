# Third-party components and data

Checked on 2026-12-15. The same file is stored at `src/sarif_merge/data/THIRD_PARTY.md` so the wheel and sdist ship it beside the vendored schema. The OASIS permission text and the CWE terms are in `NOTICE`.

## In this repository

### OASIS SARIF Version 2.1.0 JSON schema (Errata 01)

Unmodified copy at `src/sarif_merge/data/sarif-schema-2.1.0.json`, from https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json. Copyright © OASIS Open 2023. All Rights Reserved. Distributed under the OASIS notice in `NOTICE`. Not covered by this project's Apache-2.0 licence.

### CWE names and identifiers

Finding tags and the hand-written fixtures use CWE names and identifiers. No CWE catalog is copied. CWE™ is used under the CWE Terms of Use, https://cwe.mitre.org/about/termsofuse.html. The designation on that page on 2026-12-15 is: Copyright © 2006–2026, The MITRE Corporation. The licence text is in `NOTICE`.

## Installed by pip, not copied here

### ijson

Runtime dependency. Licence: BSD-3-Clause AND ISC. https://pypi.org/project/ijson/

### jsonschema

Runtime dependency. Licence: MIT. https://pypi.org/project/jsonschema/

## Downloaded by the lab, not committed

PyGoat (MIT) and DVPWA (MIT, Copyright 2017 Oleksandr Kovalchuk) are cloned at the commits in `docs/lab-setup.md` into `.lab/`, which git ignores. Their copyright and permission notices stay with those trees. The Semgrep `p/python` ruleset is fetched into `.lab/` at lab time. Semgrep Rules License v1.0 does not allow distributing those rules. Do not publish the lab Semgrep output. Publishing a lab log that still contains training-tree snippets would also require the MIT notices for those trees.
