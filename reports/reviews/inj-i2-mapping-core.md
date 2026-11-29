# Review: inj-i2-mapping-core

Plan sections / phase ids: memdiver-inject-development I2 (pure mapping core
in the safe crate; ported pure tests from grimoire manual_map.rs; PE32+
decision).

Diff: reports/reviews/inj-i2-mapping-core.diff
Diff SHA-256: 588f83fe053f73fe7f015c85f5bfd55469c3b5c9960ea32816ca0e6e0abf53d9

Attestation: the committed diff equals the reviewed snapshot; only this record
and the snapshot were added after approval.

Reviewer: extraction-reviewer (read-only subagent, no shell, did not write the
code).

Verdict: APPROVED

Review history: four snapshots.
- Round 1 (sha 2a973d9d...): CHANGES_REQUIRED — 1 MAJOR, 6 MINOR.
- Round 2 (sha 000bc3ae...): CHANGES_REQUIRED — 2 MAJOR, 1 MINOR.
- Round 3 (sha 9ac7727a...): APPROVED with 2 MINOR.
- Round 4 (sha 588f83fe..., the reviewed snapshot above): APPROVED with 1
  MINOR (bookkeeping; waived below).

Findings and dispositions:
Round 1:
- MAJOR mapping.rs tls() - unchecked `at + N` offsets can overflow `usize` on
  32-bit hosts (panic in debug / wrong reads in release) - fixed: checked_add
  with the preserved `TLS RVA overflow` error; regression test
  `tls_rva_near_the_address_ceiling_errors_instead_of_panicking`.
- MINORs - IAT range validation deferred past the source's write-time check
  (fixed: validated up front in `import_plan` with the source's messages);
  misnamed budget/header test (fixed: real `invalid PE header extent` case
  added); unrecorded fixture-content adaptation (fixed: recorded);
  MappingError/ImageInfo unnameable (fixed: re-exported); review record
  absent (expected pre-approval); command results unverifiable offline (no
  change; gate re-run and recorded).
Round 2:
- MAJOR verification.txt - stale test totals contradicting the tree - fixed:
  counts corrected and re-recorded at each later revision.
- MAJOR import_plan - PE32-only thunk walk silently misparsed valid PE32+
  import tables - fixed: bitness-correct walk (PE32 verbatim; PE32+ u64
  stride, bit-63 ordinal flag, 8-byte IAT slots) per new DL-006, with test
  `import_plan_handles_pe32_plus_thunks`.
- MINOR machine/magic coherence - fixed: magic-derived bitness with a
  coherence check (defence in depth under memdiver-image's parse check),
  tested both directions.
Round 3:
- MINOR read_u64 `expect("8 bytes")` in library code - fixed: non-panicking
  `try_into().map_err(...)`.
- MINOR stale ImportEntry::iat_offset doc - fixed: bitness-dependent stride
  documented.
Round 4:
- MINOR verification.txt revision line says "third snapshot" and omits the
  round-3 fixes - **waived in writing**: any post-approval edit to a file of
  the reviewed diff invalidates the attestation (gate step 9) and a fifth
  cycle would only move the same bookkeeping line one revision forward. This
  record is the authoritative round history; the committed snapshot is the
  one named above (fourth snapshot, containing both round-3 fixes as verified
  by round 4).

Verification: reports/inj-i2-mapping-core/verification.txt (21 memdiver-inject
tests: 17 mapping + 2 entry + 2 error, matching the tree; just check with 17 +
43 unit, 22 integration, 21 memdiver-inject, 2 doc, 0 failures; windows-check
and windows-clippy for both Windows targets; wine-test green on x86_64 and
i686; cargo package --list 10 files). Not run: MSRV 1.85 toolchain (CI job;
clippy's incompatible_msrv lint used as a proxy), the opt-in wine32 suite
(unchanged code).

Ported sources and tests: grimoire_injector/manual_map.rs pure half ->
memdiver-inject/src/mapping.rs (all rejection messages verbatim; i686 entry
stub byte-identical in src/entry.rs including the ESP+0x10 comment); tests
`maps_headers_sections_and_zero_fill`,
`relocates_highlow_entries_and_rejects_unknown_types`,
`rejects_unsupported_pe_features_before_mapping`,
`rejects_invalid_tls_and_missing_relocations`,
`entry_stub_is_bounded_i686_machine_code` ported with identical inputs and
assertions (adaptations: owned `pe: ImageInfo` view, lossy section names,
ImageSpec offsets reproduced without the RT_VERSION resource tree - all
recorded in verification.txt). 14 new tests for the generalisation (PE32+
mapping/TLS/imports, wrong-bitness relocations, budget/headers, protection
table, malformed tables, error-code stability, x64 stub).

No-degradation check: pass. No existing crate, test or lint touched beyond
the recorded workspace.dependencies addition (`memdiver-image = "0.4"`);
memdiver-inject keeps `#![forbid(unsafe_code)]`; no unsafe delta; no logging;
checked arithmetic on untrusted offsets; MSRV 1.85 compatible; published
registry dependencies only.

Waivers: the round-4 MINOR above.
