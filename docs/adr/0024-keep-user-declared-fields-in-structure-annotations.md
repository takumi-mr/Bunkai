# ADR-0024: Keep user-declared fields in structure annotations

- Status: Accepted
- Date: 2026-12-13

## Context

Structure recovery only declares fields supported by observed accesses. Users can know a layout before every field has been accessed. Their declarations should follow the same shared structure across rendering sessions and remain separate from recovered evidence.

## Decision

Add an optional `added` marker to the existing per-offset field annotations and use the type to derive the field's width in the target data model. Older annotations without the marker remain overrides for recovered fields. The existing structure endpoint accepts an explicit `add` request with offset, name, and type. Clearing the type removes an added field.

Reject overlaps when adding a field. When recovery changes, the recovered layout takes precedence. An added field with the same offset and width can supply its name and type; other incompatible declarations remain saved but are omitted from rendering. A declaration alone supplies no evidence to the structure solver. This avoids treating the field as an observed memory access or reinterpreting an older override as a declaration.

## Consequences

Existing sidecars load without a migration. The rendered layout can include unobserved fields and uses packed layout if a new unaligned field requires it. The validity of a user-declared field depends on the current layout and data model.
