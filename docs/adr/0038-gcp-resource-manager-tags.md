# 0038. Read GCP Resource Manager tags from the search already made

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

Google Cloud has three things called a tag. Labels are free text on a resource,
and the GCP source reads the dog-tag from them. Resource Manager tags are keys
and values an organisation defines once, grants with IAM and binds to an
organisation, a folder, a project or a resource; everything below a binding
inherits it. Network tags are firewall targets on a virtual machine.

An estate that binds its dog-tag to a project has labelled nothing, so the
source shows that project's resources without an application. Cloud Asset
search, which the source already calls once a run, can return the tags in
force on each result. A live search on 2026-12-17 returned a resource's own
bindings in `tags` and every tag in force, inherited ones with the resource
they are attached to, in `effective_tags`, with keys as `<parent>/<key>` and
values as `<parent>/<key>/<value>`.

## Decision

Behind `feature.gcp_resource_manager_tags.enabled`, off by default:

1. The GCP source adds `tags` and `effective_tags` to the read mask of the
   search it already makes. It makes no other request and needs no other
   permission.
2. A node carries every tag in force under `resource_manager_tags`, short key
   to short value, and the keys not bound to the resource itself under
   `resource_manager_tags_inherited`. At most 100 tags for one resource, and a
   name of at most 256 characters.
3. The dog-tag is read from the resource's labels and its own tags together.
   Only when those hold no dog-tag value, valid or not, is it read from the
   inherited tags.
4. Network tags are not read.

`src/ardoq_sync/connectors/gcp_tags.py` holds the reading; it is pure and
raises nothing for a result of an unexpected shape.

## Consequences

- A project's or a folder's dog-tag names the application of every resource
  below it that states none. In the live project 139 resources gained one.
- A labelled resource keeps its application: an inherited tag neither replaces
  nor adds to it. An invalid label is reported as before and is not replaced.
- A tag value can hold upper case and a comma, so one tag can name an
  application and a product, `APM10003,TRMP20002`.
- Turning the flag on changes the application of unlabelled resources in a
  tagged project, which is why it is a flag.
- Only a project's tag was seen live. A folder's and an organisation's tag
  are read by the same code from the same field, and are not yet confirmed.

## Alternatives considered

- **List tag bindings through Resource Manager.** One request for each
  resource and each of its ancestors, and a second API to grant, for what the
  search returns in the page already read.
- **Tags over labels.** IAM governs tags, so they are the stronger statement,
  but it would change the application of resources labelled today.
- **Read inherited tags beside labels.** The dog-tag reader joins every source
  it is given, so a labelled resource in a tagged project would name two
  applications.
