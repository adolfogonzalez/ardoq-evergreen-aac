# C4 design kit for Lucidchart

`c4-design-kit.lucid` is a Lucid Standard Import package of ready-made shapes
for drawing a C4 design the sync can compare with what runs
([ADR 0065](../../docs/adr/0065-lucidchart-designs-in-a-workspace-of-their-own.md)).
Each shape already carries the custom data fields the Lucidchart connector
reads: `c4_level` and `design_kind` are set, and `dog_tag`, `technology`,
`provider` and `resource_id` are there, empty, to fill in. Its three pages
hold the C4 model's shapes, the networking shapes and the cloud integration
shapes. Each page carries the marker `ardoq_sync_design_kit`, with the value
`1`, in its own custom data: the connector leaves a document with such a page out of its
read, so the kit itself is never taken for a design, while a shape copied
out of it carries no marker and is read normally. That Lucid returns the
page's marker after an import is not confirmed against a live account. If it
does not, a kit shared with the sync's integration user is read as design
elements without a dog-tag, so do not share the kit with that user.

How to import and use it is in
[the architect operating guide](../../docs/architect_operating_guide.md#start-here-the-c4-design-kit).

The package is generated from
`src/ardoq_sync/architecture/design_kit.json`, never edited:

```bash
python -m ardoq_sync.architecture.diagrams --design-kit --out examples/lucid-design-kit
python -m ardoq_sync.architecture.diagrams --design-kit --out examples/lucid-design-kit --check
```

The first writes it and the second, which CI runs, fails when it is out of
date. A kit of your own is the same command with your file's path before the
options. `tests/test_lucid_design_kit.py` reads every shape of the kit through
the connector, so a shape the connector would find fault with fails the build.

It has not been imported into a Lucid account: that Lucid accepts a custom
data field with an empty value on import, and returns the fields unchanged
through its API, is unverified (`docs/testing.md`).
