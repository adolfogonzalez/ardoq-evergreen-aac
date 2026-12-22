# Contract: the generated Standard Import package

A `.lucid` file is a ZIP archive whose only member is `document.json` at its root. It is imported with Lucid's Create from Standard Import File request:

```text
POST https://api.lucid.co/documents
Lucid-Api-Version: 1
Content-Type: multipart/form-data

file=@workspace.lucid;type=x-application/vnd.lucid.standardImport
product=lucidchart
title=<document title>
```

Lucid answers `201` with the new document (`documentId`), `400` when the package does not conform to the Standard Import schema, and `415` for another media type. The key needs the `DocumentEdit` grant. `POST /documents/{documentId}/trash` moves a document to the trash and answers `204`.

`document.json` (keys sorted, compact, ASCII):

```json
{"documentSettings":{"units":"px"},"pages":[{"id":"p1","lines":[{"endpoint1":{"shapeId":"s2","style":"none","type":"shapeEndpoint"},"endpoint2":{"shapeId":"s3","style":"arrow","type":"shapeEndpoint"},"id":"l1","lineType":"straight","stroke":{"color":"#707070","style":"solid","width":1},"text":[{"position":0.5,"side":"middle","text":"Uses"}],"zIndex":102}],"shapes":[{"boundingBox":{"h":280,"w":320,"x":40,"y":40},"containerTitle":{"text":"Customer Platform"},"customData":[{"key":"elementId","value":"customer-platform"}],"id":"s1","magnetize":true,"style":{"fill":{"color":"#ffffff","type":"color"},"stroke":{"color":"#444444","style":"dashed","width":2},"textColor":"#444444"},"type":"rectangleContainer","zIndex":0},{"boundingBox":{"h":120,"w":240,"x":80,"y":120},"customData":[{"key":"elementId","value":"customer-api"}],"id":"s2","style":{"fill":{"color":"#438dd5","type":"color"},"rounding":10,"stroke":{"color":"#3c7fc0","style":"solid","width":1},"textColor":"#ffffff"},"text":"<b>Customer API</b>","type":"rectangle","zIndex":101},{"boundingBox":{"h":120,"w":240,"x":40,"y":360},"customData":[{"key":"elementId","value":"payment-provider"}],"id":"s3","style":{"fill":{"color":"#999999","type":"color"},"rounding":10,"stroke":{"color":"#8a8a8a","style":"solid","width":1},"textColor":"#ffffff"},"text":"<b>Payment Provider</b>","type":"rectangle","zIndex":101}],"title":"Container view"}],"version":1}
```

Guarantees: item IDs match `^[A-Za-z0-9._~-]{1,36}$` and are unique in the document; every line's two endpoints name shapes on its page; `document.json` is at most 1,572,864 bytes; the same model yields the same bytes.

## Schema

[lucid-standard-import.schema.json](lucid-standard-import.schema.json) is the machine-readable form of this contract: JSON Schema Draft 2020-12, closed (`additionalProperties: false`) on every object. It lists the keys the generators write, each one taken from Lucid's Standard Import reference, and requires what that reference requires. `tests/test_diagrams.py` and `tests/test_product_diagrams.py` hold every generated package, and the checked-in `workspace.lucid`, to it. A generator may write a new key only once the key is in the schema, with its place in Lucid's reference.

| Object | Keys | Lucid's reference |
|---|---|---|
| Document | `version` (required), `pages` (required, at least one), `documentSettings.units` | Overview: Basic Document Format, Document Settings |
| Page | `id`, `title` (required by Lucid); `shapes`, `lines` (always written); `customData` (`key`, `value`; written only by the design kit (ADR 0065), never with `global`, so no shape carries it) | Pages; Reference: Custom Page Data |
| `rectangle` | `id`, `type`, `boundingBox`, `style`, `text`, `customData`, `zIndex` | Shapes: Common Properties |
| `rectangleContainer` | `id`, `type`, `boundingBox`, `style`, `magnetize`, `containerTitle.text`, `customData`, `zIndex` | Container Library: Rectangle Container, Container Title |
| Style | `fill` (`type` `color`, `color`), `stroke` (`color`, `width`, `style`), `rounding`, `textColor` | Reference: Style, Fill, Stroke |
| Line | `id`, `lineType`, `endpoint1`, `endpoint2` (required); `stroke`, `text`, `zIndex` | Lines: Line Format |
| Shape endpoint | `type`, `style`, `shapeId` (required); `position` (`x`, `y`, each 0 to 1) | Lines: Shape Endpoint; Reference: Relative Position |
| Line text | `text`, `position` (0 to 1), `side` | Lines: Line Text |

Three choices within what Lucid documents, read from its reference on 2026-12-01:

- **Endpoints name no `position`.** Lucid marks `position` on a shape endpoint optional: "If neither endpoint on a line has a relative position provided, the line will be a 'smart line', where the attachment points automatically adjust based on the relative placements of the shapes connected by the line." The generators leave it out, so a line re-attaches when an architect moves a shape. The schema accepts a position within 0 to 1 and refuses one outside it.
- **Text colour is `style.textColor`.** Lucid's Style lists `textColor` beside `fill`, `stroke` and `rounding`. Checked again on 2026-12-02, after a review claimed that Lucid documents text colour only inline: the Style section of the reference (its page dated 2026-03-24) still lists `textColor`, as a colour whose default contrasts with the fill. The reference also allows `color` in an HTML style string inside `text`, and its markup table lists no `span`, so the generators keep the style key and add no element.
- **A container takes no `rounding` and writes `magnetize` out.** Lucid draws a rounded boundary as `roundedRectangleContainer`, so `rounding` is left off a `rectangleContainer` and its schema refuses it. `magnetize` defaults to true; it is written so that what a boundary holds moves with it whatever the default becomes.

The schema and this page are this repository's reading of Lucid's reference. `tests/test_contract_lucid.py` sends a generated package to Lucid's own validator and reads it back; see [docs/testing.md](../../../docs/testing.md).
