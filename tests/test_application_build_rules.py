"""The rules of how an application is built, and the file they are read from (ADR 0075)."""

import json
import unittest
from importlib import resources
from typing import Any, Dict, List

from ardoq_sync.application_build import rules
from ardoq_sync.application_build.rules import (
    BuildRulesError,
    CloudService,
    kept_version,
    load_rules,
    parse_rules,
)
from ardoq_sync.canonical.cleanse_tables import TOKEN_SOURCES
from ardoq_sync.canonical.relationships import REALIZED_BY, SUPPORTED_BY


def shipped() -> Dict[str, Any]:
    text = resources.files("ardoq_sync.application_build").joinpath(rules.RULES_FILE)
    held: Dict[str, Any] = json.loads(text.read_text(encoding="utf-8"))
    return held


def changed(**values: Any) -> str:
    return json.dumps({**shipped(), **values})


def service(**values: Any) -> List[Dict[str, Any]]:
    """The cloud services of the file with the first one changed."""
    listed: List[Dict[str, Any]] = [dict(item) for item in shipped()["cloudServices"]]
    for key, value in values.items():
        if value is None:
            listed[0].pop(key, None)
        else:
            listed[0][key] = value
    return listed


class TestTheShippedRules(unittest.TestCase):
    def test_where_a_technology_is_found_is_the_closed_vocabulary_in_order(self) -> None:
        self.assertEqual(
            rules.WHERE_FOUND,
            ("declared", "repository", "container image", "installed software", "cloud service"),
        )
        self.assertEqual(tuple(shipped()["whereFound"]), rules.WHERE_FOUND)
        self.assertEqual((rules.BASIS_DECLARED, rules.BASIS_DISCOVERED), ("declared", "discovered"))
        self.assertEqual(len(set(rules.TECHNOLOGY_KINDS)), len(rules.TECHNOLOGY_KINDS))
        self.assertLess(set(rules.CLOUD_KINDS), set(rules.TECHNOLOGY_KINDS))

    def test_the_parts_of_an_application_are_systems_containers_and_components(self) -> None:
        held = load_rules()
        self.assertEqual(held.component_levels, ("Context", "Container", "Component"))
        self.assertEqual(held.containment_depth, 3)
        self.assertEqual(held.application_links, (REALIZED_BY, SUPPORTED_BY, "RUNS_ON"))

    def test_a_technology_two_sources_name_differently_is_compared_under_one_name(self) -> None:
        aliases = dict(load_rules().aliases)
        self.assertEqual(aliases["postgres"], "postgresql")
        self.assertEqual(aliases["aurora-postgresql"], "postgresql")
        self.assertEqual(aliases["k8s"], "kubernetes")
        # In the order of the names, whatever order the file has them in.
        self.assertEqual(list(aliases), sorted(aliases))
        self.assertFalse(set(aliases) & set(aliases.values()))

    def test_a_library_is_a_technology_only_where_the_file_lists_it(self) -> None:
        libraries = dict(load_rules().libraries)
        self.assertEqual(libraries["pypi/fastapi"], "fastapi")
        # Clients of a server, whatever they are called.
        for client in ("pypi/redis", "npm/redis", "npm/postgres", "maven/redis.clients:jedis"):
            with self.subTest(client=client):
                self.assertNotIn(client, libraries)

    def test_each_cloud_service_is_of_a_source_the_model_holds(self) -> None:
        held = load_rules()
        self.assertEqual(held.cloud_sources, ("Azure", "AWS", "Kubernetes"))
        for item in held.cloud_services:
            with self.subTest(resource_type=item.resource_type):
                self.assertIn(item.source, TOKEN_SOURCES.values())
                self.assertEqual(item.resource_type, item.resource_type.lower())
                self.assertIn(item.kind, rules.CLOUD_KINDS)
                self.assertEqual(item.technology is None, item.technology_field is not None)
                # Only Azure drops the properties of a resource: only it keeps a field.
                self.assertEqual(bool(item.keep), item.source == "Azure")

    def test_the_azure_services_keep_the_version_under_one_field(self) -> None:
        azure = {s.resource_type: s for s in load_rules().cloud_services if s.source == "Azure"}
        self.assertEqual(
            azure["microsoft.dbforpostgresql/flexibleservers"],
            CloudService(
                source="Azure",
                resource_type="microsoft.dbforpostgresql/flexibleservers",
                kind=rules.KIND_DATABASE_ENGINE,
                technology="PostgreSQL",
                technology_field=None,
                version_fields=(rules.SERVICE_VERSION_FIELD,),
                keep=("version",),
            ),
        )
        self.assertEqual(
            azure["microsoft.containerservice/managedclusters"].keep,
            ("currentKubernetesVersion", "kubernetesVersion"),
        )

    def test_the_rules_are_read_once(self) -> None:
        self.assertIs(load_rules(), load_rules())
        self.assertEqual(parse_rules(json.dumps(shipped())), load_rules())


REFUSED = [
    ("{", "The build rules are not valid JSON."),
    ("[]", "The build rules must hold exactly "),
    (json.dumps({**shipped(), "extra": 1}), "The build rules must hold exactly "),
    (changed(whereFound=["declared"]), "whereFound must be declared, repository, "),
    (
        changed(whereFound=list(reversed(shipped()["whereFound"]))),
        "whereFound must be declared, repository, ",
    ),
    (changed(componentLevels=[]), "componentLevels must be a list that is not empty."),
    (changed(componentLevels="Context"), "componentLevels must be a list that is not empty."),
    (changed(componentLevels=["Context", "Context"]), "componentLevels names a value twice."),
    (changed(componentLevels=["Con'text"]), "componentLevels must be letters, digits, "),
    (changed(applicationLinks=["RUNS_ON; DROP"]), "applicationLinks must be letters, digits, "),
    (changed(applicationLinks=[7]), "applicationLinks must be letters, digits, "),
    (changed(containmentDepth=0), "containmentDepth must be 1 to 5."),
    (changed(containmentDepth=6), "containmentDepth must be 1 to 5."),
    (changed(containmentDepth=True), "containmentDepth must be 1 to 5."),
    (changed(containmentDepth="3"), "containmentDepth must be 1 to 5."),
    (changed(aliases=[]), "aliases must be an object of at most 500 names."),
    (changed(aliases={"Postgres": "postgresql"}), "aliases['Postgres'] must be a lower-case "),
    (changed(aliases={"pg": "postgre'sql"}), "aliases['pg'] must be a lower-case "),
    (changed(aliases={"pg": 5}), "aliases['pg'] must be a lower-case "),
    (
        changed(aliases={"pg": "postgres", "postgres": "postgresql"}),
        "aliases names postgres as a name and as an alias.",
    ),
    (changed(libraries=[]), "libraries must be an object of 1 to 500 names."),
    (changed(libraries={}), "libraries must be an object of 1 to 500 names."),
    (changed(libraries={"PyPI/fastapi": "fastapi"}), "libraries['PyPI/fastapi'] must be an "),
    (changed(libraries={"fastapi": "fastapi"}), "libraries['fastapi'] must be an ecosystem, "),
    (changed(libraries={"pypi/fast'api": "fastapi"}), 'libraries["pypi/fast\'api"] must be an '),
    (changed(libraries={"pypi/fastapi": "FastAPI"}), "libraries['pypi/fastapi'] must be the "),
    (
        changed(libraries={"npm/node": "node"}),
        "libraries['npm/node'] is an alias; name what it is compared under.",
    ),
    (changed(cloudServices={}), "cloudServices must be a list of at most 200."),
    (changed(cloudServices=["Azure"]), "cloudServices[0] must be an object."),
    (changed(cloudServices=service(extra=1)), "cloudServices[0] must hold kind, resourceType, "),
    (
        changed(cloudServices=service(technology=None)),
        "cloudServices[0] must hold kind, resourceType, ",
    ),
    (
        changed(cloudServices=service(technologyField="properties.Engine")),
        "cloudServices[0] must hold kind, resourceType, ",
    ),
    (changed(cloudServices=service(kind="library")), "cloudServices[0].kind must be one of "),
    (changed(cloudServices=service(source="Az'ure")), "cloudServices[0].source must be letters, "),
    (
        changed(cloudServices=service(resourceType="Microsoft.Sql/servers")),
        "cloudServices[0].resourceType must be a resource type in lower case.",
    ),
    (
        changed(cloudServices=service(technology="Postgre'SQL")),
        "cloudServices[0].technology must be the name of a technology.",
    ),
    (
        changed(cloudServices=service(versionFields=["a.b.c.d.e"])),
        "cloudServices[0].versionFields must be the name of a field.",
    ),
    (
        changed(cloudServices=service(versionFields=["x') OR ('1"])),
        "cloudServices[0].versionFields must be the name of a field.",
    ),
    (
        changed(cloudServices=service(versionFields=["a", "b", "c", "d", "e", "f"])),
        "cloudServices[0].versionFields must be a list of at most 5 names.",
    ),
    (
        changed(cloudServices=service(keep=["properties.version"])),
        "cloudServices[0].keep must be the name of a field.",
    ),
    (
        changed(cloudServices=service(versionFields=["properties.version"])),
        "cloudServices[0]: what keep names is kept as service_version, which ",
    ),
    (
        changed(cloudServices=[*shipped()["cloudServices"], shipped()["cloudServices"][0]]),
        "cloudServices names a resource type of a source twice.",
    ),
]


class TestAFileThatIsRefused(unittest.TestCase):
    def test_a_file_that_does_not_say_what_it_must_is_refused_and_says_why(self) -> None:
        for text, reason in REFUSED:
            with self.subTest(reason=reason):
                with self.assertRaises(BuildRulesError) as raised:
                    parse_rules(text)
                self.assertTrue(str(raised.exception).startswith(reason), str(raised.exception))

    def test_a_file_that_is_too_large_is_refused_before_it_is_parsed(self) -> None:
        with self.assertRaises(BuildRulesError) as raised:
            parse_rules(" " * (rules.MAX_RULES_BYTES + 1))
        self.assertEqual(
            str(raised.exception), f"The build rules are larger than {rules.MAX_RULES_BYTES} bytes."
        )

    def test_a_technology_field_takes_the_place_of_a_name(self) -> None:
        held = parse_rules(
            changed(
                cloudServices=[
                    {
                        "source": "AWS",
                        "resourceType": "aws-rds-dbinstance",
                        "technologyField": "properties.Engine",
                        "kind": "database engine",
                        "versionFields": ["properties.EngineVersion", "properties.Version"],
                    }
                ]
            )
        )
        self.assertEqual(
            held.cloud_services,
            (
                CloudService(
                    source="AWS",
                    resource_type="aws-rds-dbinstance",
                    kind=rules.KIND_DATABASE_ENGINE,
                    technology=None,
                    technology_field="properties.Engine",
                    version_fields=("properties.EngineVersion", "properties.Version"),
                    keep=(),
                ),
            ),
        )
        self.assertEqual(held.cloud_sources, ("AWS",))


class TestTheVersionASourceKeeps(unittest.TestCase):
    SERVER = "microsoft.dbforpostgresql/flexibleservers"
    CLUSTER = "Microsoft.ContainerService/managedClusters"

    def test_the_first_property_of_the_rule_that_holds_a_version_is_kept(self) -> None:
        self.assertEqual(kept_version("Azure", self.SERVER, {"version": "16"}), "16")
        self.assertEqual(
            kept_version(
                "Azure",
                self.CLUSTER,
                {"kubernetesVersion": "1.33", "currentKubernetesVersion": "1.33.2"},
            ),
            "1.33.2",
        )
        self.assertEqual(
            kept_version(
                "Azure", self.CLUSTER, {"kubernetesVersion": "1.33", "currentKubernetesVersion": ""}
            ),
            "1.33",
        )

    def test_a_value_that_is_no_short_line_of_text_is_not_kept(self) -> None:
        for value in (16, 16.4, True, None, "", " ", "x" * 51, "1\t2", ["16"], {"v": "16"}):
            with self.subTest(value=value):
                self.assertIsNone(kept_version("Azure", self.SERVER, {"version": value}))
        self.assertEqual(kept_version("Azure", self.SERVER, {"version": "x" * 50}), "x" * 50)
        self.assertEqual(kept_version("Azure", self.SERVER, {"version": " 16 "}), "16")

    def test_a_type_or_a_source_no_rule_names_keeps_nothing(self) -> None:
        self.assertIsNone(kept_version("Azure", "microsoft.sql/servers", {"version": "12"}))
        self.assertIsNone(kept_version("AWS", self.SERVER, {"version": "16"}))
        self.assertIsNone(kept_version("Azure", None, {"version": "16"}))
        self.assertIsNone(kept_version("Azure", 7, {"version": "16"}))
        self.assertIsNone(kept_version("Azure", self.SERVER, {}))

    def test_the_rules_handed_in_are_the_ones_followed(self) -> None:
        held = parse_rules(changed(cloudServices=service(keep=["engineVersion"])))
        self.assertEqual(
            kept_version("Azure", self.SERVER, {"engineVersion": "17", "version": "16"}, held),
            "17",
        )


if __name__ == "__main__":
    unittest.main()
