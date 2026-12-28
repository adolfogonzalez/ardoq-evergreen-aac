"""How an application is built, as Gold views (ADR 0075).

Six views, built from the rules of ``ardoq_sync.application_build.rules``:

- the components: the systems, containers and components of each application,
  with the pattern each is bound to and whether it conforms;
- the technologies: one row for each technology found on an entity, by where
  it was found: declared in an architecture file, read from a repository, the
  image a workload runs, or what a cloud service reports that it runs. A
  library has the version and the place its repository's report gives. A
  declared version and a discovered one stand side by side, and where they
  disagree both rows say so; neither is taken for the right one. The tag of a
  container image is shown as a tag and is no version;
- the installed software: the same rows for what a machine or a configuration
  item reports as installed. It says what may be vulnerable where, so it is
  for the readers of the exposure views alone;
- the interfaces: each declared interface with its protocol and how a caller
  authenticates;
- the repositories: the link from an element to its repository, the
  repositories of an application no element of it declares, and whether the
  dependencies of each were read (ADR 0082);
- the coverage: each application once for each area of its build and each
  source the area is read from, saying whether anything was found and, if
  not, whether the source was read at all, so that nothing found is told from
  nothing reported and from a source that was not read.

Every row names the application by its enterprise entity ID and its key, its
basis, its source and the batch it was read in. The views read what the model
already holds and are refreshed with the other Gold views whatever the sync's
feature flags say. They hold no vulnerability, no exploitation state, no risk
score and no date of end of support.
"""

from typing import Dict, Mapping, Sequence, Tuple

from ardoq_sync.application_build import rules as build_rules
from ardoq_sync.application_build.libraries import (
    DIRECT,
    NOT_AVAILABLE,
    NOT_PERMITTED,
    NPM,
    PARTLY_READ,
    READ,
    TRANSITIVE,
    UNPLACED,
)
from ardoq_sync.application_build.rules import (
    BASIS_DECLARED,
    BASIS_DISCOVERED,
    CLOUD_SERVICE,
    CONTAINER_IMAGE,
    DECLARED,
    INSTALLED_SOFTWARE,
    NOT_REPORTED,
    REPOSITORY,
    TECHNOLOGY_KINDS,
    WHERE_FOUND,
    BuildRules,
)
from ardoq_sync.canonical import application_build_sql as sql
from ardoq_sync.canonical.application_build_sql import (
    AGREES,
    AREA_LIBRARIES,
    DECLARED_ONLY,
    DIFFERS,
    DISCOVERED_ONLY,
    FOUND,
    LINKED,
    NONE_FOUND,
    NOT_COMPARED,
    NOT_DECLARED,
    NOT_FOUND,
    NOT_READ,
    NOT_TOLD,
    SIDE_NOT_READ,
    UNCATALOGUED,
)
from ardoq_sync.canonical.data_flow_views import AMBIGUOUS, ATTRIBUTED, NOT_ATTRIBUTED
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

VIEW_APPLICATION_COMPONENTS_CURRENT = "vw_application_components_current"
VIEW_APPLICATION_TECHNOLOGIES_CURRENT = "vw_application_technologies_current"
VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT = "vw_application_installed_software_current"
VIEW_APPLICATION_INTERFACES_CURRENT = "vw_application_interfaces_current"
VIEW_APPLICATION_REPOSITORIES_CURRENT = "vw_application_repositories_current"
VIEW_APPLICATION_BUILD_COVERAGE_CURRENT = "vw_application_build_coverage_current"
APPLICATION_BUILD_VIEWS: Tuple[str, ...] = (
    VIEW_APPLICATION_COMPONENTS_CURRENT,
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
    VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT,
    VIEW_APPLICATION_INTERFACES_CURRENT,
    VIEW_APPLICATION_REPOSITORIES_CURRENT,
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
)
# The view that says what is installed on which machine: for the exposure readers.
APPLICATION_BUILD_DETAIL_VIEWS: Tuple[str, ...] = (VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT,)
APPLICATION_BUILD_SHARED_VIEWS: Tuple[str, ...] = tuple(
    name for name in APPLICATION_BUILD_VIEWS if name not in APPLICATION_BUILD_DETAIL_VIEWS
)

_APPLICATION: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "application_attribution",
)
_ELEMENT = "element_enterprise_entity_id"
_READ: Tuple[str, ...] = ("basis", "source_system", "batch_id")
_IMAGE: Tuple[str, ...] = ("image", "image_tag", "image_digest")
_LIBRARY: Tuple[str, ...] = ("library_ecosystem", "library_relationship")
COMPONENTS_COLUMNS: Tuple[str, ...] = (
    *_APPLICATION,
    _ELEMENT,
    "parent_enterprise_entity_id",
    "c4_level",
    "entity_type",
    "containment_depth",
    "pattern_id",
    "pattern_role",
    "pattern_conformance",
    "technology_catalog_status",
    "basis",
    "contributing_sources",
    "last_seen_batch_id",
)
TECHNOLOGIES_COLUMNS: Tuple[str, ...] = (
    *_APPLICATION,
    _ELEMENT,
    "technology",
    "technology_kind",
    "technology_version",
    "where_found",
    "basis",
    "source_system",
    *_IMAGE,
    *_LIBRARY,
    "version_comparison",
    "differs_from",
    "catalogue_status",
    "catalogue_replacement",
    "batch_id",
)
# Nothing installed is an image or a library of a repository.
INSTALLED_SOFTWARE_COLUMNS: Tuple[str, ...] = tuple(
    name for name in TECHNOLOGIES_COLUMNS if name not in (*_IMAGE, *_LIBRARY)
)
INTERFACES_COLUMNS: Tuple[str, ...] = (
    *_APPLICATION,
    _ELEMENT,
    "interface_id",
    "interface_kind",
    "interface_protocol",
    "interface_authentication",
    "interface_specification",
    *_READ,
)
REPOSITORIES_COLUMNS: Tuple[str, ...] = (
    *_APPLICATION,
    _ELEMENT,
    "repository",
    "repository_enterprise_entity_id",
    "repository_url",
    "link_status",
    *_READ,
    "code_host_batch_id",
    "dependency_status",
    "dependency_status_reason",
    "dependencies_reported",
    "dependencies_listed",
)
BUILD_COVERAGE_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "application_key",
    "build_area",
    "source_system",
    "build_status",
    "facts_found",
    "things_read",
    "things_not_read",
    "last_read_batch_id",
)
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_APPLICATION_COMPONENTS_CURRENT: COMPONENTS_COLUMNS,
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT: TECHNOLOGIES_COLUMNS,
    VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT: INSTALLED_SOFTWARE_COLUMNS,
    VIEW_APPLICATION_INTERFACES_CURRENT: INTERFACES_COLUMNS,
    VIEW_APPLICATION_REPOSITORIES_CURRENT: REPOSITORIES_COLUMNS,
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT: BUILD_COVERAGE_COLUMNS,
}


def _listed(values: Sequence[str]) -> str:
    return ", ".join(values)


def _comments(rules: BuildRules) -> Dict[str, str]:
    links = _listed(rules.application_links)
    areas = _listed(list(sql.area_sources(rules)))
    return {
        "application_enterprise_entity_id": (
            "The Business Application the row is about: the application itself, what it "
            f"contains down to {rules.containment_depth} steps, or what it is linked to by "
            f"one of {links}. Null when the entity is of no application. Join to "
            "vw_canonical_entity_current on enterprise_entity_id."
        ),
        "application_key": (
            "The application key (APMnnnnn) of that application, or null where it has none."
        ),
        "application_attribution": (
            f"{ATTRIBUTED} when the entity is of one application; {AMBIGUOUS} when it is of "
            "several, and then there is a row for each and none of them is certain; "
            f"{NOT_ATTRIBUTED} when it is of none."
        ),
        _ELEMENT: (
            "The entity the row is about: the system, container or component, or the "
            "repository, workload, machine or cloud resource a technology was found on. "
            "Null in the view of repositories for one no element of the application declares. Join "
            "to vw_canonical_entity_current on enterprise_entity_id."
        ),
        "parent_enterprise_entity_id": (
            "The entity that contains the element; where several do, the first by ID, and "
            "vw_fact_entity_relationships_current holds them all. Null at the top."
        ),
        "c4_level": f"The C4 level of the element, one of {_listed(rules.component_levels)}.",
        "entity_type": "The type of the element as its source gives it.",
        "containment_depth": (
            "How many steps below its application the element is: 0 for the application "
            "itself. Null for an element that is linked to the application and not "
            "contained in it, and for one of no application."
        ),
        "pattern_id": "The reference pattern the element is bound to, or null.",
        "pattern_role": "The building block of that pattern the element is, or null.",
        "pattern_conformance": (
            "Whether the element conforms to its pattern: Compliant, Non-Compliant or "
            f"Exempt, as the pattern check found; {NOT_REPORTED} for an element bound to "
            "no pattern, which is no finding of conformance."
        ),
        "technology_catalog_status": (
            "The worst catalogue status among the technologies the element declares: "
            f"approved, {UNCATALOGUED}, deprecated or prohibited; {NOT_REPORTED} where it "
            f"declares none or the files hold no catalogue; {NOT_READ} where the "
            "architecture files were not read in the newest run, whatever an older "
            "reading said and whichever source still holds the entity."
        ),
        "basis": (
            f"What the row rests on: {BASIS_DECLARED}, when an architecture file says so; "
            f"{BASIS_DISCOVERED}, when a source found it. The source is named beside it. "
            "A system, container or component is always declared: its level is stated "
            "in a file or a design and no source discovers one."
        ),
        "contributing_sources": "The sources that hold a record of the element.",
        "last_seen_batch_id": "The newest run a source asserted the element in.",
        "technology": (
            "The technology as its source names it. For a container image the last part "
            "of the image path; for installed software the text the machine reports, "
            "which may end in a version. Two names are one technology when they are equal "
            "without regard to case or the rules give one for the other."
        ),
        "technology_kind": f"What the technology is, one of {_listed(TECHNOLOGY_KINDS)}.",
        "technology_version": (
            f"The version, as its source states it, whole: a suffix, a range or a word "
            f"is shown as read and nothing is cut from it; {NOT_REPORTED} where the "
            "source states none. Never a container tag, which is in image_tag: a tag is "
            "a label its publisher may move and is no version. The version of a library is "
            "the one its repository resolved, or the range it asks for where it pins none."
        ),
        "where_found": (
            f"Where the technology was found, one of {_listed(WHERE_FOUND)}: {DECLARED} in "
            f"an architecture file; {REPOSITORY} as a language or a library of a repository; "
            f"{CONTAINER_IMAGE} as an image a workload runs; {INSTALLED_SOFTWARE} as "
            f"reported by a machine or the CMDB; {CLOUD_SERVICE} as the engine, runtime or "
            "platform a cloud service or a cluster reports that it runs."
        ),
        "source_system": "The source the row was read from.",
        "batch_id": (
            "The run the row was read in: the newest batch of its source, which is "
            "older than the newest run where the source was not read in it."
        ),
        "library_ecosystem": (
            f"For a library, the kind of package it is, as its package URL names it: {NPM}, "
            "pypi, maven, nuget, golang and others. Null for anything else."
        ),
        "library_relationship": (
            f"For a library, how it stands to the repository. {TRANSITIVE}: only another "
            f"library depends on it. {DIRECT}: the package.json of the repository names it. "
            f"{UNPLACED}: the report hangs it on the repository itself, which GitHub does "
            "for a direct dependency and for one it cannot place, such as a line of a "
            "pinned list; it is not told which. Null for anything else."
        ),
        "image": "The image as the workload names it, with its registry, path and tag.",
        "image_tag": (
            "The tag of the image, or null where it has none. A tag is whatever its "
            "publisher wrote: it is shown as a tag, is no version and is compared with none."
        ),
        "image_digest": "The digest the image is pinned to, or null.",
        "version_comparison": (
            "How the version stands to those of the other basis for the technology in the "
            "application, among rows of the newest run. Compared are the dotted numbers "
            "(16.04 is 16.4, a leading v dropped), an epoch such as 1: and the text after a "
            f"hyphen, and not what follows a plus. {AGREES}: every comparable version of the "
            "other basis has the same numbers or the first of them, as 16 and 16.4, and the "
            f"same epoch and text after a hyphen. {DIFFERS}: a number or an epoch is another; "
            f"neither row is taken for right. {NOT_COMPARED}: a side has no version or no "
            "dotted number, as a range or an image; the numbers fit and one alone has an "
            "epoch or another text after a hyphen; or a side is a library another one brings "
            f"or that may be a client of what it is named after. {DECLARED_ONLY}: no source "
            "read in the newest run names it; vw_application_build_coverage_current says "
            f"which was not read. {DISCOVERED_ONLY}: the files were read and declare none. "
            f"{SIDE_NOT_READ}: the row or all it would stand beside is of an older run."
        ),
        "differs_from": (
            "The versions the row differs from, each with where it was found and its "
            f"source; null unless the comparison is {DIFFERS}."
        ),
        "catalogue_status": (
            "The status of the technology in the catalogue of the architecture files: "
            f"approved, deprecated or prohibited; {UNCATALOGUED} when the catalogue does "
            f"not list it; {NOT_TOLD} for a library with the name of an entry that may be of "
            "the product it is a client of, as redis of PyPI is of the server Redis: it is "
            f"not approved by it; {NOT_REPORTED} when the files hold no catalogue; {NOT_READ} "
            "when the architecture files were not read in the newest run."
        ),
        "catalogue_replacement": "What the catalogue says to use instead, or null.",
        "interface_id": "The identifier the architecture file gives the interface.",
        "interface_kind": f"What the interface is, as declared; {NOT_REPORTED} otherwise.",
        "interface_protocol": f"The protocol, as declared; {NOT_REPORTED} otherwise.",
        "interface_authentication": (
            f"How a caller authenticates, as declared; {NOT_REPORTED} where the file does "
            "not say, which is not the same as none. Never a credential."
        ),
        "interface_specification": (
            "The path of the specification of the interface in the architecture files, or null."
        ),
        "repository": "The full name of the repository, as its code host gives it.",
        "repository_enterprise_entity_id": (
            "The entity of the repository, where the code host was read and shows it. "
            "Where identity resolution joins a declared repository and its element into one "
            "entity, on a linked row this is the ID of the element itself. Null otherwise."
        ),
        "repository_url": "The address of the repository on its code host, where read.",
        "link_status": (
            "Stated only where the architecture files and the code host were both read "
            f"in the newest run: {LINKED} when an element declares the repository and "
            f"the code host holds it, the name compared without regard to case or to a "
            f"trailing .git; {NOT_FOUND} when the organisation that was read on the code "
            "host shows no repository of that name, which may be in another organisation; "
            f"{NOT_DECLARED} for a repository of the application that no element of it "
            "declares, though the design of another application may. "
            f"{NOT_READ} when either was not read in the newest run or never: "
            "the row then shows what the older reading held, with its batch, and is no "
            "answer about today."
        ),
        "code_host_batch_id": (
            "The newest batch of the code host, the reading the link was looked for in; "
            "null where the code host was never read."
        ),
        "dependency_status": (
            "What the dependencies of the repository were read as in the newest run. "
            f"{READ}: the whole of the report GitHub makes of them; GitHub itself "
            "leaves out what its dependency graph does not support, and a repository read "
            f"with no library is not one without any. {PARTLY_READ}: more were reported "
            f"than are listed. {NOT_AVAILABLE}: no report could be had. {NOT_PERMITTED}: "
            f"GitHub refused it to the reader. {NOT_READ}: it was not asked for, as where "
            "the reading is switched off, or the code host was not read in the newest run "
            "or shows no such repository. The last three say nothing of what it depends on."
        ),
        "dependency_status_reason": (
            f"Why, for {PARTLY_READ}, {NOT_AVAILABLE} and {NOT_PERMITTED}, in the words of "
            f"the sync. For {READ} and {PARTLY_READ} also what a report may leave out without "
            f"saying so, and whether versions could not be resolved. Null for {NOT_READ}."
        ),
        "dependencies_reported": (
            "How many libraries the report of the repository names, each version counted; "
            "null where no report was read, which is not 0."
        ),
        "dependencies_listed": (
            "How many of those the view of technologies lists; null where no report was read."
        ),
        "build_area": (
            f"The area of the build the row is about, one of {areas}. The area "
            f"{AREA_LIBRARIES} has a row only where the newest reading of the code host asked "
            "for the reports of the repositories; the libraries a package.json names are "
            f"counted under {REPOSITORY} whether it did or not."
        ),
        "build_status": (
            f"{NOT_READ} when the source gave no batch in the newest run of any source: "
            "what an older reading found is counted beside it and is no answer about "
            f"today; {FOUND} when the source holds something of the area for the "
            f"application; {NOT_REPORTED} when it was read and holds the application or a "
            f"part of it, and says nothing of this; {NONE_FOUND} when it was read and "
            f"holds nothing of the application. The areas {REPOSITORY} and "
            f"{AREA_LIBRARIES} are {NOT_READ} too when nothing was found and "
            "things_not_read is above 0. A repository is of the application whose key it "
            "carries and of the one whose design declares it. A key that several "
            "applications share ties a repository to none of them, or only to the one a "
            "design or the CMDB tells it is of: for each other that carries the key it "
            "counts as not read, since nothing tells whether it is of that one too."
        ),
        "facts_found": (
            "How many things of the area the source holds of the application: components "
            "below it, technologies by where they were found, interfaces, or the libraries "
            "of its repositories, each version counted, as the view of technologies lists them."
        ),
        "things_read": (
            "How many entities of the application the source holds a record of. For "
            "installed software the record of the application itself is not one."
        ),
        "things_not_read": (
            f"For the area {AREA_LIBRARIES}, how many repositories of the application whose "
            "dependencies were not read whole, one its design declares and the code host "
            f"does not show among them. For the area {REPOSITORY}, how many its design "
            "declares by a link that was not read. For both also each repository that "
            "carries the key of the application and is tied to it by nothing, as where "
            "another application has the same key: it was read, and whose it is cannot be "
            f"told. Above 0 beside {FOUND}, what was found is not all there is. Null for "
            "every other area, and where the source was not read in the newest run."
        ),
        "last_read_batch_id": (
            "The newest run the source was read in; null when it never was. Older than "
            "the newest run of the other sources, it says how old the reading is."
        ),
    }


def view_semantics(rules: BuildRules) -> Mapping[str, Semantics]:
    """Each view's comment and those of its columns, from the rules."""
    comments = _comments(rules)
    return {
        VIEW_APPLICATION_COMPONENTS_CURRENT: semantics_for(
            "The systems, containers and components of each Business Application: every "
            "current entity of those C4 levels, once for each application it is a part "
            "of, with what contains it, the pattern it is bound to and whether it "
            "conforms. An element of no application is kept, marked Not attributed. An "
            "application without a row below it is not one without parts: "
            "vw_application_build_coverage_current says whether any were declared.",
            COMPONENTS_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_TECHNOLOGIES_CURRENT: semantics_for(
            "Each technology found on an entity of an application, one row for each "
            "entity, technology and place it was found: declared in an architecture "
            "file, read from a repository, an image a workload runs, or what a cloud "
            "service reports that it runs. Declared and discovered values stand side by "
            "side; version_comparison says whether they agree and never which is right, "
            "and compares only versions that are dotted numbers. "
            "A container tag is in image_tag and is no version. A library carries the "
            "version the dependency report of its repository gives, and none where that is "
            "not read: dependency_status in vw_application_repositories_current says which. "
            "What a repository holds is of the application whose key it carries and of the "
            "one whose design declares it. "
            "What is installed on a machine is in "
            "vw_application_installed_software_current. An application without a row is "
            "not one without technology: read vw_application_build_coverage_current.",
            TECHNOLOGIES_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT: semantics_for(
            "The software a machine or a configuration item of an application reports as "
            "installed, each row compared with what the architecture files declare for "
            "the same technology. A machine reports a name and its version as one text, "
            "so those rows carry no version and are not compared. The view says what may "
            "be vulnerable where, so it is for the exposure readers; it holds no "
            "vulnerability itself.",
            INSTALLED_SOFTWARE_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_INTERFACES_CURRENT: semantics_for(
            "Each interface an architecture file declares on an element, with its "
            "protocol and how a caller authenticates, once for each application of the "
            "element. Declared only: no source observes an interface. Not reported is "
            "not none.",
            INTERFACES_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_REPOSITORIES_CURRENT: semantics_for(
            "The link from an element to its repository, as the architecture files "
            "declare it, with whether the code host holds that repository; and the "
            "repositories of an application that no element of it declares. Where the match "
            "rules of a site merge an element and its repository into one entity, the "
            "link reads the same, so this view is where the link itself is read. A "
            "link is stated between two readings of the newest run only. Each row says "
            "whether the dependencies of the repository were read.",
            REPOSITORIES_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_BUILD_COVERAGE_CURRENT: semantics_for(
            "Each Business Application once for each area of its build and each source "
            "the area is read from, saying whether anything was found and, if not, why: "
            "None found, Not reported and Not read are three different answers. Read it "
            "before taking an application without a row in another view of the build "
            "for one that has nothing there. Not read means the source gave no batch in "
            "the newest run of any source, so sources that are read by separate runs "
            "show each other as Not read between their runs, each with the batch of its "
            "last reading.",
            BUILD_COVERAGE_COLUMNS,
            comments,
        ),
    }


VIEW_SEMANTICS: Mapping[str, Semantics] = view_semantics(build_rules.load_rules())


def view_bodies(
    catalog: str, schemas: CanonicalSchemas, rules: BuildRules | None = None
) -> Mapping[str, str]:
    """The six views' bodies, from ``rules`` or the rules that ship."""
    catalog, schemas = validated_names(catalog, schemas)
    known = rules or build_rules.load_rules()
    return {
        VIEW_APPLICATION_COMPONENTS_CURRENT: sql.components(
            catalog, schemas, known, COMPONENTS_COLUMNS
        ),
        VIEW_APPLICATION_TECHNOLOGIES_CURRENT: sql.technologies(
            catalog, schemas, known, TECHNOLOGIES_COLUMNS, installed=False
        ),
        VIEW_APPLICATION_INSTALLED_SOFTWARE_CURRENT: sql.technologies(
            catalog, schemas, known, INSTALLED_SOFTWARE_COLUMNS, installed=True
        ),
        VIEW_APPLICATION_INTERFACES_CURRENT: sql.interfaces(
            catalog, schemas, known, INTERFACES_COLUMNS
        ),
        VIEW_APPLICATION_REPOSITORIES_CURRENT: sql.repositories(
            catalog, schemas, known, REPOSITORIES_COLUMNS
        ),
        VIEW_APPLICATION_BUILD_COVERAGE_CURRENT: sql.coverage(
            catalog, schemas, known, BUILD_COVERAGE_COLUMNS
        ),
    }


class ApplicationBuildViews:
    """The views as a set of derived views the Gold task refreshes, after the
    VMware guest views one of them reads. They own no table and record nothing
    of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in APPLICATION_BUILD_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the current entities, records and views as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
