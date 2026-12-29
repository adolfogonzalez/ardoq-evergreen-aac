"""The libraries of repositories in the Gold views, run on the five tasks (ADR 0082).

The repositories carry what the reader of GitHub's reports writes on them, for
the documents of five languages (``_library_records``) and for repositories
that were read in part, refused, not available, or never asked about. The views
are read back through their own SQL. ``data/coverage_before_dependency_reports``
holds both coverages of one estate as the code before the reports gave them.
"""

import json
import unittest
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional, Sequence, Tuple

import _build_records as records
from _library_records import not_read, read
from test_canonical_application_build_views import BuildScenario, element, one, some
from test_canonical_impact_coverage_views import ImpactScenario, every
from test_canonical_resolution_scenarios import run_id

from ardoq_sync.application_build.libraries import (
    DIRECT,
    NOT_AVAILABLE,
    NOT_PERMITTED,
    PARTLY_READ,
    READ,
    REPORT_LIMIT,
    TRANSITIVE,
    UNPLACED,
)
from ardoq_sync.application_build.rules import (
    KIND_LANGUAGE,
    KIND_LIBRARY,
    NOT_REPORTED,
    REPOSITORY,
)
from ardoq_sync.canonical import application_build_views as views
from ardoq_sync.canonical.application_build_sql import (
    AGREES,
    AREA_LIBRARIES,
    DISCOVERED_ONLY,
    FOUND,
    LINKED,
    NONE_FOUND,
    NOT_COMPARED,
    NOT_DECLARED,
    NOT_READ,
    NOT_TOLD,
    UNCATALOGUED,
)
from ardoq_sync.canonical.data_flow_views import AMBIGUOUS, ATTRIBUTED, NOT_ATTRIBUTED
from ardoq_sync.canonical.impact_coverage_views import VIEW_REVIEW_COVERAGE_CURRENT
from ardoq_sync.impact_coverage.rules import AREA_CAPABILITIES, AREA_DECISIONS, AREA_SCORECARD
from ardoq_sync.models import ResourceNode

Row = Dict[str, Any]
# The key of an application only a design holds.
SOLO = "APM00897"
BEFORE = Path(__file__).parent / "data" / "coverage_before_dependency_reports.json"


def repository(
    name: str, fields: Dict[str, Any], *connected: str, key: Optional[str] = records.SHOP
) -> ResourceNode:
    return records.repository(f"example-org/{name}", key, *connected, **fields)


def code(*repositories: ResourceNode) -> List[object]:
    return [
        *repositories,
        records.resource("GitHub", "github-tech-typescript", "TypeScript", "ProgrammingLanguage"),
        *(
            records.resource("GitHub", f"github-tech-dep-{name}", name, "SoftwareLibrary")
            for name in ("axios", "left-pad", "pydantic")
        ),
    ]


def estate(*repositories: ResourceNode, design: Optional[List[object]] = None) -> BuildScenario:
    return BuildScenario().load(
        {
            "ArchitectureAsCode": records.architecture() if design is None else design,
            "ServiceNow": records.cmdb(),
            "GitHub": code(*repositories),
        }
    )


def declaring(*names: str, more: Sequence[str] = ()) -> List[object]:
    """The design of Shop, whose web container declares the repositories of those
    names, and whose worker declares ``more``."""
    return [
        records.element(
            "arch-shop", "Shop", "Software System", "Context", dog_tag_apm=records.SHOP
        ),
        records.element("arch-web", "Shop Web", parent="arch-shop", repositories=names),
        records.element("arch-worker", "Shop Worker", parent="arch-shop", repositories=more),
    ]


class TestTheLibrariesOfAnApplication(unittest.TestCase):
    scenario: ClassVar[BuildScenario]
    rows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = estate(
            repository(
                "shop-web",
                read("javascript", "axios"),
                "github-tech-typescript",
                "github-tech-dep-axios",
                "github-tech-dep-left-pad",
            ),
            # Its package.json and a Python library have one name.
            repository("orders", read("python"), "github-tech-dep-pydantic"),
            repository("claims", read("java")),
            repository("Ledger", read("dotnet")),
            repository("router", read("go")),
            repository("empty", not_read(READ, "")),
            repository("closed", not_read(NOT_PERMITTED, "refused"), "github-tech-dep-axios"),
            repository("loose", read("go"), key=None),
        )
        cls.rows = cls.scenario.technologies()

    def libraries(self, name: str) -> List[Tuple[Any, ...]]:
        return sorted(
            (
                row["library_ecosystem"],
                row["technology"],
                row["technology_version"],
                row["library_relationship"],
            )
            for row in some(self.rows, technology_kind=KIND_LIBRARY)
            if element(row) == name
        )

    def test_each_language_shows_its_libraries_with_their_versions(self) -> None:
        self.assertEqual(
            self.libraries("orders"),
            [
                ("npm", "pydantic", NOT_REPORTED, DIRECT),
                ("pypi", "anyio", "4.16.0", UNPLACED),
                ("pypi", "pydantic", "2.14.4", UNPLACED),
                ("pypi", "pydantic-core", "2.50.5", TRANSITIVE),
                ("pypi", "starlette", "1.7.0", UNPLACED),
            ],
        )
        self.assertEqual(
            self.libraries("claims"),
            [
                ("maven", "com.puppycrawl.tools:checkstyle", "12.3.1", UNPLACED),
                ("maven", "org.postgresql:postgresql", NOT_REPORTED, UNPLACED),
                ("maven", "org.webjars.npm:bootstrap", "5.3.9", UNPLACED),
            ],
        )
        self.assertIn(("nuget", "Pgvector", ">= 0", UNPLACED), self.libraries("Ledger"))
        self.assertEqual(len(self.libraries("Ledger")), 3)
        self.assertIn(
            ("golang", "golang.org/x/crypto", "v0.60.0", TRANSITIVE), self.libraries("router")
        )
        self.assertEqual(len(self.libraries("router")), 4)

    def test_the_report_takes_the_place_of_the_name_in_package_json(self) -> None:
        web = self.libraries("shop-web")
        self.assertEqual(
            [row for row in web if row[1] in ("axios", "left-pad")],
            [
                ("npm", "axios", "1.16.0", DIRECT),
                # The report does not name it, so all that is known is its name.
                ("npm", "left-pad", NOT_REPORTED, DIRECT),
            ],
        )
        self.assertEqual(len(web), 11)

    def test_a_repository_that_was_refused_keeps_what_its_package_json_names(self) -> None:
        self.assertEqual(self.libraries("closed"), [("npm", "axios", NOT_REPORTED, DIRECT)])

    def test_a_language_is_no_library(self) -> None:
        row = one(self.rows, technology_kind=KIND_LANGUAGE)
        self.assertEqual(
            (row["technology"], row["library_ecosystem"], row["library_relationship"]),
            ("TypeScript", None, None),
        )

    def test_a_library_is_the_applications_and_says_where_it_is_from(self) -> None:
        row = one(self.rows, technology="starlette")
        self.assertEqual(
            (
                row["application_enterprise_entity_id"],
                row["application_key"],
                row["where_found"],
                row["source_system"],
                row["batch_id"],
            ),
            ("Shop", records.SHOP, REPOSITORY, "GitHub", run_id(0)),
        )
        loose = [row for row in self.rows if element(row) == "loose"]
        self.assertEqual(len(loose), 4)
        self.assertEqual({row["application_key"] for row in loose}, {None})

    def test_each_repository_says_what_was_read_of_it(self) -> None:
        rows = {
            row["repository"]: (
                row["dependency_status"],
                row["dependency_status_reason"],
                row["dependencies_reported"],
                row["dependencies_listed"],
            )
            for row in self.scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        }
        self.assertEqual(rows["example-org/shop-web"], (READ, REPORT_LIMIT, 10, 10))
        self.assertEqual(rows["example-org/orders"], (READ, REPORT_LIMIT, 4, 4))
        self.assertEqual(rows["example-org/Ledger"], (READ, REPORT_LIMIT, 3, 3))
        self.assertEqual(rows["example-org/empty"], (READ, REPORT_LIMIT, 0, 0))
        self.assertEqual(rows["example-org/closed"], (NOT_PERMITTED, "refused", None, None))
        # Declared, and not held by the code host.
        self.assertEqual(rows["example-org/shop-legacy"], (NOT_READ, None, None, None))

    def test_the_coverage_counts_the_libraries_and_the_repositories_not_read(self) -> None:
        row = self.scenario.coverage()[("Shop", AREA_LIBRARIES, "GitHub")]
        # Those of five reports, and three only a package.json names. The one that
        # was refused was not read, nor the one declared that GitHub does not hold.
        self.assertEqual(
            (row["build_status"], row["facts_found"], row["things_read"], row["things_not_read"]),
            (FOUND, 10 + 4 + 3 + 3 + 4 + 3, 7, 2),
        )
        listed = some(
            self.rows, application_enterprise_entity_id="Shop", technology_kind=KIND_LIBRARY
        )
        self.assertEqual(len(listed), row["facts_found"])
        for key, other in self.scenario.coverage().items():
            if key[1] != AREA_LIBRARIES:
                self.assertEqual(other["things_not_read"], 0 if key[1] == REPOSITORY else None)

    def test_an_application_with_no_repository_has_none_found(self) -> None:
        row = self.scenario.coverage()[("Billing", AREA_LIBRARIES, "GitHub")]
        self.assertEqual(
            (row["build_status"], row["facts_found"], row["things_not_read"]), (NONE_FOUND, 0, 0)
        )


class TestWhatIsNotKnown(unittest.TestCase):
    def area(self, *repositories: ResourceNode) -> Tuple[Any, ...]:
        scenario = estate(*repositories, design=declaring())
        row = scenario.coverage()[("Shop", AREA_LIBRARIES, "GitHub")]
        return row["build_status"], row["facts_found"], row["things_not_read"]

    def test_no_library_is_told_from_no_answer(self) -> None:
        empty = repository("empty", not_read(READ, ""))
        for repositories, expected in (
            ((empty,), (NOT_REPORTED, 0, 0)),
            ((empty, repository("off", {})), (NOT_READ, 0, 1)),
            ((empty, repository("gone", not_read(NOT_AVAILABLE, "gone"))), (NOT_READ, 0, 1)),
            ((repository("cut", read("go", room=0)),), (NOT_READ, 0, 1)),
            ((repository("cut", read("go", room=60)),), (FOUND, 1, 1)),
            # A word that is none of the reader's is no answer.
            ((empty, repository("odd", {"dependency_status": "Fine"})), (NOT_READ, 0, 1)),
            # The libraries package.json names are listed, so they are counted.
            (
                (repository("web", not_read(NOT_PERMITTED, "no"), "github-tech-dep-axios"),),
                (FOUND, 1, 1),
            ),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(self.area(*repositories), expected)

    def test_a_list_that_was_cut_says_how_many_there_were(self) -> None:
        rows = estate(repository("cut", read("go", room=60))).named(
            views.VIEW_APPLICATION_REPOSITORIES_CURRENT
        )
        row = one(rows, repository="example-org/cut")
        self.assertEqual(row["dependency_status"], PARTLY_READ)
        self.assertIn("1 of 4 libraries are listed", row["dependency_status_reason"])
        self.assertEqual((row["dependencies_reported"], row["dependencies_listed"]), (4, 1))

    def test_a_refusal_of_one_repository_does_not_empty_another(self) -> None:
        scenario = estate(
            repository("shop-web", read("javascript")), repository("orders", read("python"))
        )
        scenario.sync(
            1,
            {
                "ArchitectureAsCode": records.architecture(),
                "ServiceNow": records.cmdb(),
                "GitHub": code(
                    repository("shop-web", not_read(NOT_AVAILABLE, "gone")),
                    repository("orders", read("python")),
                ),
            },
        )
        listed = [element(row) for row in some(scenario.technologies(), where_found=REPOSITORY)]
        self.assertEqual(sorted(listed), ["orders"] * 4)
        row = scenario.coverage()[("Shop", AREA_LIBRARIES, "GitHub")]
        # The one that is gone now, and the one GitHub never held.
        self.assertEqual((row["build_status"], row["things_not_read"]), (FOUND, 2))
        repositories = scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(
            one(repositories, repository="example-org/shop-web")["dependency_status"],
            NOT_AVAILABLE,
        )

    def test_a_reading_of_an_older_run_is_not_todays(self) -> None:
        scenario = estate(repository("shop-web", read("javascript", room=60)))
        scenario.sync(1, {"ArchitectureAsCode": records.architecture()})
        row = one(
            scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT),
            repository="example-org/shop-web",
        )
        self.assertEqual(
            (
                row["dependency_status"],
                row["dependency_status_reason"],
                row["dependencies_reported"],
                row["dependencies_listed"],
            ),
            (NOT_READ, None, None, None),
        )
        area = scenario.coverage()[("Shop", AREA_LIBRARIES, "GitHub")]
        self.assertEqual((area["build_status"], area["things_not_read"]), (NOT_READ, None))

    def test_a_word_that_is_none_of_the_readers_does_not_say_it_was_asked(self) -> None:
        scenario = estate(repository("shop-web", {"dependency_status": "Fine"}))
        self.assertNotIn(AREA_LIBRARIES, {area for _, area, _ in scenario.coverage()})


class TestARepositoryOnlyTheDesignLinks(unittest.TestCase):
    """The repository carries no key of an application: the design of Shop
    declares it, and that link is all that leads to it."""

    def areas(self, scenario: BuildScenario, name: str = "Shop") -> Dict[str, Tuple[Any, ...]]:
        return {
            area: (
                row["build_status"],
                row["facts_found"],
                row["things_read"],
                row["things_not_read"],
            )
            for (application, area, _), row in scenario.coverage().items()
            if application == name and area in (AREA_LIBRARIES, REPOSITORY)
        }

    def linked(self, fields: Dict[str, Any], *connected: str) -> BuildScenario:
        return estate(
            repository("shop-web", fields, *connected, key=None),
            design=declaring("example-org/shop-web"),
        )

    def test_one_that_was_refused_is_not_read_and_never_none_found(self) -> None:
        self.assertEqual(
            self.areas(self.linked(not_read(NOT_PERMITTED, "refused"))),
            {AREA_LIBRARIES: (NOT_READ, 0, 1, 1), REPOSITORY: (NOT_REPORTED, 0, 1, 0)},
        )

    def test_one_that_was_read_gives_its_libraries_to_the_application(self) -> None:
        scenario = self.linked(read("python"))
        self.assertEqual(
            self.areas(scenario),
            {AREA_LIBRARIES: (FOUND, 4, 1, 0), REPOSITORY: (FOUND, 4, 1, 0)},
        )
        rows = some(scenario.technologies(), where_found=REPOSITORY)
        self.assertEqual(len(rows), 4)
        self.assertEqual(
            {
                (row["application_enterprise_entity_id"], row["application_attribution"])
                for row in rows
            },
            {("Shop", ATTRIBUTED)},
        )

    def test_with_the_switch_off_its_language_is_the_applications_all_the_same(self) -> None:
        self.assertEqual(
            self.areas(self.linked({}, "github-tech-typescript")), {REPOSITORY: (FOUND, 1, 1, 0)}
        )

    def test_a_declared_version_of_its_language_is_no_longer_declared_alone(self) -> None:
        design = declaring("example-org/shop-web")
        design[1] = records.element(
            "arch-web",
            "Shop Web",
            parent="arch-shop",
            repositories=["example-org/shop-web"],
            technologies=[{"name": "TypeScript", "version": "5.4"}],
        )
        web = repository("shop-web", {}, "github-tech-typescript", key=None)
        declared = one(estate(web, design=design).technologies(), technology_version="5.4")
        self.assertEqual(declared["version_comparison"], NOT_COMPARED)

    def test_one_the_code_host_does_not_hold_was_read_by_nobody(self) -> None:
        # Named by two elements, once with the end some write after it.
        scenario = estate(
            repository("other", read("go"), key=records.BILLING),
            design=declaring("example-org/lost", more=("Example-Org/Lost.git",)),
        )
        self.assertEqual(
            self.areas(scenario),
            # The code host was read and holds nothing of the application.
            {AREA_LIBRARIES: (NOT_READ, 0, 0, 1), REPOSITORY: (NONE_FOUND, 0, 0, 0)},
        )

    def test_one_with_the_key_of_another_application_is_of_both(self) -> None:
        scenario = estate(
            repository("shared", read("go"), key=records.BILLING),
            design=declaring("example-org/shared"),
        )
        for name in ("Shop", "Billing"):
            self.assertEqual(self.areas(scenario, name)[AREA_LIBRARIES], (FOUND, 4, 1, 0))
        rows = some(scenario.technologies(), where_found=REPOSITORY)
        self.assertEqual(len(rows), 8)
        self.assertEqual({row["application_attribution"] for row in rows}, {AMBIGUOUS})

    def repositories(self, scenario: BuildScenario) -> List[Tuple[Any, ...]]:
        return sorted(
            (
                row["application_enterprise_entity_id"] or "",
                row["element_enterprise_entity_id"] or "",
                row["repository"],
                row["link_status"],
                row["basis"],
                row["source_system"],
                row["batch_id"],
                row["dependency_status"],
                row["dependency_status_reason"],
            )
            for row in scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        )

    def test_the_owner_of_the_key_is_told_why_it_was_not_read(self) -> None:
        shared = repository("shared", not_read(NOT_PERMITTED, "refused"), key=records.BILLING)
        # Two elements of Shop declare it: Billing has one row all the same.
        design = declaring("example-org/shared", more=("Example-Org/Shared.git",))
        scenario = estate(shared, design=design)
        self.assertEqual(self.areas(scenario, "Billing")[AREA_LIBRARIES], (NOT_READ, 0, 1, 1))
        why = (NOT_PERMITTED, "refused")
        today, files = run_id(0), "ArchitectureAsCode"
        name = "example-org/shared"
        self.assertEqual(
            self.repositories(scenario),
            [
                ("Billing", "", name, NOT_DECLARED, "discovered", "GitHub", today, *why),
                ("Shop", "Shop Web", name, LINKED, "declared", files, today, *why),
                ("Shop", "Shop Worker", name, LINKED, "declared", files, today, *why),
            ],
        )
        # Of a design that was not read today, nothing is said of the link.
        scenario.sync(1, {"ServiceNow": records.cmdb(), "GitHub": code(shared)})
        self.assertEqual(
            self.repositories(scenario)[0],
            ("Billing", "", name, NOT_READ, "discovered", "GitHub", run_id(1), *why),
        )

    def test_each_owner_of_two_keys_is_marked_as_one_of_two(self) -> None:
        both = {
            **not_read(NOT_PERMITTED, "refused"),
            "dog_tag_apm_all": [records.BILLING, records.IDLE],
        }
        shared = repository("shared", both, key=records.BILLING)
        scenario = estate(shared, design=declaring("example-org/shared"))
        self.assertEqual(
            sorted(
                (
                    row["application_enterprise_entity_id"],
                    row["link_status"],
                    row["application_attribution"],
                )
                for row in scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
            ),
            [
                ("Billing", NOT_DECLARED, AMBIGUOUS),
                ("Idle", NOT_DECLARED, AMBIGUOUS),
                ("Shop", LINKED, ATTRIBUTED),
            ],
        )

    def test_the_owner_that_declares_it_has_one_row(self) -> None:
        own = repository("shop-web", not_read(NOT_PERMITTED, "refused"))
        rows = self.repositories(estate(own, design=declaring("example-org/shop-web")))
        self.assertEqual(
            [row[:4] for row in rows], [("Shop", "Shop Web", "example-org/shop-web", LINKED)]
        )

    def test_a_link_of_an_older_design_leaves_what_it_led_to_unread(self) -> None:
        design = declaring("example-org/shop-web", more=("example-org/tools",))
        repositories = (
            repository("shop-web", read("python"), key=None),
            # Its own key leads to it, whatever the design says.
            repository("tools", read("go")),
        )
        scenario = estate(*repositories, design=design)
        scenario.sync(1, {"ServiceNow": records.cmdb(), "GitHub": code(*repositories)})
        self.assertEqual(
            self.areas(scenario),
            {AREA_LIBRARIES: (FOUND, 4, 1, 1), REPOSITORY: (FOUND, 4, 1, 1)},
        )
        alone = self.linked(read("python"))
        alone.sync(1, {"ServiceNow": records.cmdb(), "GitHub": code(repositories[0])})
        self.assertEqual(
            self.areas(alone),
            {AREA_LIBRARIES: (NOT_READ, 0, 0, 1), REPOSITORY: (NOT_READ, 0, 0, 1)},
        )

    def test_the_key_of_another_application_does_not_stand_for_an_older_link(self) -> None:
        shared = repository("shared", read("go"), key=records.BILLING)
        scenario = estate(shared, design=declaring("example-org/shared"))
        scenario.sync(1, {"ServiceNow": records.cmdb(), "GitHub": code(shared)})
        self.assertEqual(self.areas(scenario, "Billing")[AREA_LIBRARIES], (FOUND, 4, 1, 0))
        self.assertEqual(
            self.areas(scenario),
            {AREA_LIBRARIES: (NOT_READ, 0, 0, 1), REPOSITORY: (NOT_READ, 0, 0, 1)},
        )


class TestAKeyTwoApplicationsShare(unittest.TestCase):
    """A shared key ties a repository to neither application. The code host
    answered, and whose the repository is cannot be told."""

    def scenario(
        self,
        fields: Dict[str, Any],
        *names: str,
        design: Optional[List[object]] = None,
        key: str = records.BILLING,
    ) -> ImpactScenario:
        code_host = [
            repository("ours", fields, "github-tech-typescript", key=key),
            repository("shop-web", read("go"), key=records.SHOP),
        ]
        return ImpactScenario().load(
            every(
                {
                    "ArchitectureAsCode": declaring(*names) if design is None else design,
                    "ServiceNow": [
                        *records.cmdb(),
                        records.application("ledger", records.BILLING, "Ledger"),
                    ],
                    "GitHub": code(*(code_host if fields else code_host[:1])),
                }
            ),
            finops={"ServiceNow": []},
        )

    def areas(self, scenario: ImpactScenario, name: str) -> Dict[str, Tuple[Any, ...]]:
        return {
            row["build_area"]: (
                row["application_key"],
                row["build_status"],
                row["facts_found"],
                row["things_read"],
                row["things_not_read"],
            )
            for row in scenario.named(views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
            if row["application_enterprise_entity_id"] == name
            and row["build_area"] in (AREA_LIBRARIES, REPOSITORY)
        }

    def review(self, scenario: ImpactScenario, name: str) -> Dict[str, List[str]]:
        return {
            row["review_area"]: row["not_read"]
            for row in scenario.named(VIEW_REVIEW_COVERAGE_CURRENT)
            if row["application_enterprise_entity_id"] == name
            and row["review_area"] in ("composition", "technology")
        }

    def test_neither_is_told_that_there_is_none(self) -> None:
        gap = (records.BILLING, NOT_READ, 0, 0, 1)
        for fields in (not_read(NOT_PERMITTED, "refused"), read("python")):
            scenario = self.scenario(fields)
            for name in ("Billing", "Ledger"):
                with self.subTest(name=name, status=fields["dependency_status"]):
                    self.assertEqual(
                        self.areas(scenario, name), {AREA_LIBRARIES: gap, REPOSITORY: gap}
                    )
                    review = self.review(scenario, name)
                    self.assertIn(REPOSITORY, review["composition"])
                    self.assertIn(AREA_LIBRARIES, review["technology"])
            # It takes nothing from an application of another key.
            self.assertEqual(
                self.areas(scenario, "Shop")[AREA_LIBRARIES], (records.SHOP, FOUND, 4, 1, 0)
            )

    def test_with_the_switch_off_the_older_area_says_it(self) -> None:
        scenario = self.scenario({})
        for name in ("Billing", "Ledger"):
            self.assertEqual(
                self.areas(scenario, name), {REPOSITORY: (records.BILLING, NOT_READ, 0, 0, 1)}
            )
            self.assertIn(REPOSITORY, self.review(scenario, name)["composition"])

    def test_no_row_says_whose_it_is(self) -> None:
        rows = self.scenario(read("python")).named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        ours = one(rows, repository="example-org/ours")
        self.assertEqual(
            (ours["application_enterprise_entity_id"], ours["application_attribution"]),
            (None, NOT_ATTRIBUTED),
        )

    def test_the_design_of_one_of_the_two_tells_whose_it_is(self) -> None:
        """The design is of one of the two by the rules of identity; the other
        still carries the key of a repository no link gives it."""
        for fields in (read("python"), {}):
            scenario = self.scenario(
                fields,
                design=[
                    records.element(
                        "arch-bill",
                        "Billing Design",
                        "Software System",
                        "Context",
                        dog_tag_apm=records.BILLING,
                    ),
                    records.element(
                        "arch-pay",
                        "Payments",
                        parent="arch-bill",
                        repositories=["example-org/ours"],
                    ),
                ],
            )
            told = self.areas(scenario, "Billing Design")
            self.assertEqual((told[REPOSITORY][1], told[REPOSITORY][4]), (FOUND, 0))
            self.assertEqual(
                self.areas(scenario, "Ledger")[REPOSITORY], (records.BILLING, NOT_READ, 0, 0, 1)
            )

    def test_only_the_repositories_of_today_that_carry_the_key_are_counted(self) -> None:
        two = {"dog_tag_apm_all": [records.SHOP, records.BILLING]}
        cmdb = [*records.cmdb(), records.application("ledger", records.BILLING, "Ledger")]
        held = {"ArchitectureAsCode": declaring(), "ServiceNow": cmdb}
        gone = repository("gone", {}, key=records.BILLING)
        team = records.resource("GitHub", "github-team-1", "Pay", "GitHubTeam", records.BILLING)
        scenario = ImpactScenario().load(
            every({**held, "GitHub": code(gone)}), finops={"ServiceNow": []}
        )
        # The key two share is its second one.
        code_host = [*code(repository("ours", two)), team]
        scenario.sync(1, every({**held, "GitHub": code_host}))
        self.assertEqual(
            self.areas(scenario, "Ledger"), {REPOSITORY: (records.BILLING, NOT_READ, 0, 0, 1)}
        )
        self.assertEqual(self.areas(scenario, "Shop")[REPOSITORY][2:], (0, 1, 0))

    def test_the_key_of_an_application_the_cmdb_does_not_hold_ties_nothing_either(self) -> None:
        design: List[object] = [
            records.element("arch-solo", "Solo", "Software System", "Context", dog_tag_apm=SOLO)
        ]
        scenario = self.scenario({}, design=design, key=SOLO)
        self.assertEqual(self.areas(scenario, "Solo"), {REPOSITORY: (SOLO, NOT_READ, 0, 0, 1)})

    def test_a_design_that_links_it_tells_whose_it_is_of_that_one_alone(self) -> None:
        for fields in (not_read(NOT_PERMITTED, "refused"), read("python"), {}):
            scenario = self.scenario(fields, "example-org/ours")
            for name in ("Billing", "Ledger"):
                self.assertEqual(
                    self.areas(scenario, name)[REPOSITORY], (records.BILLING, NOT_READ, 0, 0, 1)
                )
            shop = self.areas(scenario, "Shop")
            self.assertEqual((shop[REPOSITORY][1], shop[REPOSITORY][4]), (FOUND, 0))


class TestTheSwitchOff(unittest.TestCase):
    """No repository says anything of its dependencies, as where the switch is off."""

    scenario: ClassVar[ImpactScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = ImpactScenario().load(
            every(records.estate_with_code_alone()), finops={"ServiceNow": []}
        )

    def test_both_coverages_are_what_they_were_before_the_reports(self) -> None:
        before: Dict[str, List[Row]] = json.loads(BEFORE.read_text("ascii"))
        self.assertEqual(
            set(before),
            {views.VIEW_APPLICATION_BUILD_COVERAGE_CURRENT, VIEW_REVIEW_COVERAGE_CURRENT},
        )
        for name, rows in before.items():
            now = json.loads(json.dumps(self.scenario.named(name), default=str))
            # These areas came after what was recorded.
            later = (AREA_DECISIONS, AREA_SCORECARD, AREA_CAPABILITIES)
            now = [row for row in now if row.get("review_area") not in later]
            for row in now:
                left = row.pop("things_not_read", None)
                self.assertEqual(left, 0 if row.get("build_area") == REPOSITORY else None)
                if "data_age_days" in row:
                    # Counted from today, so the answer kept holds none.
                    aged = row.pop("data_age_days") is not None
                    self.assertEqual(aged, row["oldest_read_at"] is not None)
            with self.subTest(view=name):
                self.assertGreater(len(rows), 30)
                self.assertCountEqual(now, rows)

    def test_the_libraries_of_package_json_are_listed_and_the_repositories_not_read(self) -> None:
        libraries = some(
            self.scenario.named(views.VIEW_APPLICATION_TECHNOLOGIES_CURRENT),
            technology_kind=KIND_LIBRARY,
        )
        self.assertEqual(
            {(element(row), row["technology"], row["library_relationship"]) for row in libraries},
            {("shop-web", "express", DIRECT), ("kiosk", "express", DIRECT)},
        )
        repositories = self.scenario.named(views.VIEW_APPLICATION_REPOSITORIES_CURRENT)
        self.assertEqual(
            {(row["dependency_status"], row["dependency_status_reason"]) for row in repositories},
            {(NOT_READ, None)},
        )

    def test_what_was_read_while_it_was_on_does_not_keep_the_area(self) -> None:
        scenario = estate(repository("shop-web", read("go")), repository("gone", read("go")))
        self.assertIn(("Shop", AREA_LIBRARIES, "GitHub"), scenario.coverage())
        scenario.sync(
            1,
            {
                "ArchitectureAsCode": records.architecture(),
                "ServiceNow": records.cmdb(),
                "GitHub": code(repository("shop-web", {})),
            },
        )
        self.assertNotIn(AREA_LIBRARIES, {area for _, area, _ in scenario.coverage()})


class TestALanguageWithTheNameOfALibrary(unittest.TestCase):
    def test_it_stays_beside_the_library_of_the_report(self) -> None:
        web = repository("shop-web", read("javascript"), "github-tech-lang-axios")
        language = records.resource(
            "GitHub", "github-tech-lang-axios", "axios", "ProgrammingLanguage"
        )
        rows = (
            BuildScenario()
            .load(
                {
                    "ArchitectureAsCode": records.architecture(),
                    "ServiceNow": records.cmdb(),
                    "GitHub": [web, language],
                }
            )
            .technologies()
        )
        self.assertEqual(one(rows, technology_kind=KIND_LANGUAGE)["technology"], "axios")
        self.assertEqual(
            one(rows, technology_kind=KIND_LIBRARY, technology="axios")["technology_version"],
            "1.16.0",
        )


class TestALibraryAndAProductOfOneName(unittest.TestCase):
    """The files declare Redis 7.4 and FastAPI 0.115 and catalogue both."""

    rows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        design = [
            *records.architecture(),
            records.element(
                "arch-api",
                "Shop API",
                parent="arch-shop",
                technologies=[
                    records.technology("FastAPI", "0.115"),
                    records.technology("Spring Boot", "3.4"),
                ],
            ),
            records.standard("Spring Boot", "approved"),
            records.standard("Redis", "approved"),
            records.standard("FastAPI", "approved"),
            records.standard("Express", "prohibited", "FastAPI"),
            records.standard("Kafka", "prohibited", "Redis"),
        ]
        libraries = [
            "npm d redis 4.6.7",
            "npm t express 4.21.0",
            "npm d only-here 1.2.3",
            "npm d postgres 3.4.5",
            "npm d kafka 1.0.0",
            "npm d fastapi 9.9.9",
            "pypi u fastapi 0.115.2",
            "maven d org.springframework.boot:spring-boot 3.4.1",
        ]
        fields = {
            "dependency_status": READ,
            "dependencies_reported": len(libraries),
            "dependency_libraries": libraries,
        }
        cls.rows = estate(repository("shop-web", fields), design=design).technologies()

    def said(self, technology: str, ecosystem: Optional[str] = "npm") -> Tuple[Any, ...]:
        row = one(self.rows, technology=technology, library_ecosystem=ecosystem)
        return tuple(
            row[column]
            for column in (
                "catalogue_status",
                "catalogue_replacement",
                "version_comparison",
                "differs_from",
            )
        )

    def test_a_client_takes_no_approval_and_no_version_from_the_product(self) -> None:
        self.assertEqual(self.said("redis"), (NOT_TOLD, None, NOT_COMPARED, None))
        self.assertEqual(self.said("Redis", None), ("approved", None, NOT_COMPARED, None))
        # postgres is another name of PostgreSQL, and of a client of it.
        self.assertEqual(self.said("postgres")[0], NOT_TOLD)
        # Nor is a client told to be replaced because the product is. No design
        # declares a thing of that name, so there is nothing to compare it with.
        self.assertEqual(self.said("kafka"), (NOT_TOLD, None, DISCOVERED_ONLY, None))

    def test_a_library_the_rules_list_is_the_technology(self) -> None:
        self.assertEqual(self.said("fastapi", "pypi"), ("approved", None, AGREES, None))
        self.assertEqual(self.said("FastAPI", None)[2], AGREES)

    def test_a_listed_library_is_the_technology_whatever_its_own_name(self) -> None:
        library = "org.springframework.boot:spring-boot"
        self.assertEqual(self.said(library, "maven"), ("approved", None, AGREES, None))
        self.assertEqual(self.said("Spring Boot", None)[2], AGREES)

    def test_a_package_of_another_ecosystem_is_not_the_one_listed(self) -> None:
        self.assertEqual(self.said("fastapi")[0], NOT_TOLD)
        self.assertEqual(self.said("fastapi")[2], NOT_COMPARED)

    def test_what_another_library_brings_has_the_status_and_no_comparison(self) -> None:
        row = one(self.rows, technology="express")
        self.assertEqual(
            (row["catalogue_status"], row["catalogue_replacement"]), ("prohibited", "FastAPI")
        )
        self.assertEqual(row["version_comparison"], DISCOVERED_ONLY)

    def test_a_library_no_entry_is_named_like_is_uncatalogued(self) -> None:
        self.assertEqual(self.said("only-here"), (UNCATALOGUED, None, DISCOVERED_ONLY, None))


class TestALibraryOfAnother(unittest.TestCase):
    def test_a_copy_another_library_brings_differs_from_nothing_declared(self) -> None:
        fields = {
            "dependency_status": READ,
            "dependencies_reported": 2,
            "dependency_libraries": ["npm d react 19.2.0", "npm t react 17.0.2"],
        }
        design = [
            *records.architecture(),
            records.element(
                "arch-ui",
                "Shop UI",
                parent="arch-shop",
                technologies=[records.technology("React", "19")],
            ),
        ]
        rows = estate(repository("shop-web", fields), design=design).technologies()
        self.assertEqual(
            {
                row["library_relationship"]: row["version_comparison"]
                for row in rows
                if row["technology"] == "react"
            },
            {DIRECT: AGREES, TRANSITIVE: NOT_COMPARED},
        )
        self.assertEqual(one(rows, technology="React")["version_comparison"], AGREES)


if __name__ == "__main__":
    unittest.main()
