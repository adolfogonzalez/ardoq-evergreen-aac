import copy
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

from _testsupport import parse_reference_pattern

from ardoq_sync.architecture import c4
from ardoq_sync.architecture import patterns as patterns_module
from ardoq_sync.architecture.patterns import (
    MAX_BUILDING_BLOCKS,
    MAX_INHERITANCE_DEPTH,
    MAX_PATTERN_FILE_BYTES,
    RESILIENCY_INTEGER_RANGES,
    ConformanceResult,
    ConformanceViolation,
    PatternDefinition,
    PatternError,
    ResiliencyProfile,
    load_pattern_library,
    parse_pattern_definition,
    parse_resiliency_profile,
    resolve_patterns,
    stricter,
)


def profile(**overrides: Any):
    value = {
        "tier": 1,
        "multiZone": True,
        "encryptionAtRest": True,
        "encryptionInTransit": True,
        "monitored": True,
        "minBackupRetentionDays": 14,
        "maxRtoMinutes": 60,
        "maxRpoMinutes": 15,
    }
    value.update(overrides)
    return value


def pattern(**overrides: Any) -> Dict[str, Any]:
    value = {
        "id": "three-tier-web",
        "name": "Three-tier web application",
        "version": "1.2.0",
        "category": "Web",
        "description": "Gateway, application tier and managed database.",
        "buildingBlocks": [
            {"role": "api_gateway", "allowedC4Levels": ["Container"], "cardinality": "1"},
            {
                "role": "application",
                "allowedC4Levels": ["Container", "Component"],
                "cardinality": "1..*",
            },
            {
                "role": "database",
                "allowedC4Levels": ["Container"],
                "allowedTechnologies": ["PostgreSQL"],
                "cardinality": "0..1",
                "resiliencyProfile": profile(maxRtoMinutes=30),
            },
        ],
        "relationships": [
            {
                "sourceRole": "api_gateway",
                "targetRole": "application",
                "relationshipType": "Connects",
            },
            {
                "sourceRole": "application",
                "targetRole": "database",
                "relationshipType": "Connects",
                "required": False,
            },
        ],
        "minimumResiliency": profile(),
    }
    value.update(overrides)
    return value


class TestParseReferencePattern(unittest.TestCase):
    def test_parses_every_field(self):
        parsed = parse_reference_pattern(pattern(), "web.json")
        self.assertEqual(parsed.id, "three-tier-web")
        self.assertEqual(parsed.version, "1.2.0")
        self.assertEqual(list(parsed.building_blocks), ["api_gateway", "application", "database"])
        database = parsed.building_blocks["database"]
        self.assertEqual(database.allowed_technologies, ["PostgreSQL"])
        assert database.resiliency_profile is not None
        self.assertEqual(database.resiliency_profile.max_rto_minutes, 30)
        self.assertIsNone(parsed.building_blocks["api_gateway"].resiliency_profile)
        self.assertEqual(parsed.building_blocks["api_gateway"].allowed_technologies, [])
        self.assertTrue(parsed.relationships[0].required)
        self.assertFalse(parsed.relationships[1].required)
        self.assertEqual(
            parsed.minimum_resiliency,
            ResiliencyProfile(
                tier=1,
                multi_zone=True,
                encryption_at_rest=True,
                encryption_in_transit=True,
                monitored=True,
                min_backup_retention_days=14,
                max_rto_minutes=60,
                max_rpo_minutes=15,
            ),
        )

    def test_cardinality_bounds(self):
        blocks = parse_reference_pattern(pattern(), "web.json").building_blocks
        self.assertEqual((blocks["api_gateway"].min_count, blocks["api_gateway"].max_count), (1, 1))
        self.assertEqual(
            (blocks["application"].min_count, blocks["application"].max_count), (1, None)
        )
        self.assertEqual((blocks["database"].min_count, blocks["database"].max_count), (0, 1))

    def test_description_and_relationships_are_optional(self):
        raw = pattern()
        del raw["description"], raw["relationships"]
        parsed = parse_reference_pattern(raw, "web.json")
        self.assertEqual((parsed.description, parsed.relationships), ("", []))

    def test_profile_ranges_match_the_element_nfr_contract(self):
        nfr_ranges = c4._NFR_INTEGER_RANGES
        self.assertEqual(RESILIENCY_INTEGER_RANGES["tier"], nfr_ranges["tier"])
        self.assertEqual(RESILIENCY_INTEGER_RANGES["maxRtoMinutes"], nfr_ranges["rtoMinutes"])
        self.assertEqual(RESILIENCY_INTEGER_RANGES["maxRpoMinutes"], nfr_ranges["rpoMinutes"])
        self.assertEqual(
            RESILIENCY_INTEGER_RANGES["minBackupRetentionDays"], nfr_ranges["backupRetentionDays"]
        )

    def test_rejects_invalid_patterns(self):
        cases = {
            "unknown key": (pattern(owner="board"), "unsupported keys"),
            "unknown status": (pattern(status="active"), "status"),
            "extends itself": (pattern(extends="three-tier-web"), "names the pattern itself"),
            "extends a missing parent": (pattern(extends="base"), "not in the library"),
            "missing key": ({k: v for k, v in pattern().items() if k != "category"}, "missing"),
            "bad id": (pattern(id="../web"), "not a valid pattern identifier"),
            "numeric version": (pattern(version=1), "version"),
            "bad version": (pattern(version="v1"), "version"),
            "bad category": (pattern(category="Web\n"), "category"),
            "control char in name": (pattern(name="Web\x00"), "name"),
            "blank name": (pattern(name="   "), "blank"),
            "no blocks": (pattern(buildingBlocks=[]), "buildingBlocks"),
            "too many blocks": (
                pattern(
                    buildingBlocks=[
                        {"role": f"r{i}", "allowedC4Levels": ["Container"], "cardinality": "1"}
                        for i in range(MAX_BUILDING_BLOCKS + 1)
                    ]
                ),
                "buildingBlocks",
            ),
            "relationships not a list": (pattern(relationships={}), "relationships"),
        }
        for name, (raw, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(PatternError, message):
                parse_reference_pattern(raw, "web.json")

    def test_rejects_invalid_building_blocks(self):
        def with_block(**block: Any):
            base = {"role": "edge", "allowedC4Levels": ["Container"], "cardinality": "1"}
            base.update(block)
            return pattern(buildingBlocks=[base], relationships=[])

        cases = {
            "camel role": (with_block(role="apiGateway"), "snake_case"),
            "unknown level": (with_block(allowedC4Levels=["Service"]), "allowedC4Levels"),
            "no levels": (with_block(allowedC4Levels=[]), "allowedC4Levels"),
            "duplicate level": (
                with_block(allowedC4Levels=["Container", "Container"]),
                "duplicates",
            ),
            "unsafe technology": (with_block(allowedTechnologies=["x) OR (y"]), "invalid name"),
            "range cardinality": (with_block(cardinality="0..*"), "cardinality"),
            "expression": (with_block(cardinality={"min": 1}), "cardinality"),
            "unknown key": (with_block(critical=True), "unsupported keys"),
            "partial profile": (with_block(resiliencyProfile={"tier": 1}), "missing"),
        }
        for name, (raw, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(PatternError, message):
                parse_reference_pattern(raw, "web.json")

    def test_rejects_duplicate_roles_and_relationships(self):
        raw = pattern()
        raw["buildingBlocks"].append(copy.deepcopy(raw["buildingBlocks"][0]))
        with self.assertRaisesRegex(PatternError, "twice"):
            parse_reference_pattern(raw, "web.json")
        raw = pattern()
        raw["relationships"].append(dict(raw["relationships"][0], required=False))
        with self.assertRaisesRegex(PatternError, "repeats"):
            parse_reference_pattern(raw, "web.json")

    def test_rejects_invalid_relationships(self):
        edge = {
            "sourceRole": "api_gateway",
            "targetRole": "application",
            "relationshipType": "Connects",
        }
        cases = {
            "unknown role": (dict(edge, targetRole="queue"), "does not declare"),
            "unhashable role": (dict(edge, sourceRole=["api_gateway"]), "does not declare"),
            "blank type": (dict(edge, relationshipType=" "), "non-blank"),
            "control char type": (dict(edge, relationshipType="Con\nnects"), "printable"),
            "string required": (dict(edge, required="yes"), "true or false"),
        }
        for name, (relationship, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(PatternError, message):
                parse_reference_pattern(pattern(relationships=[relationship]), "web.json")

    def test_rejects_invalid_profiles(self):
        cases = {
            "tier zero": (profile(tier=0), "tier"),
            "tier as bool": (profile(tier=True), "tier"),
            "negative rto": (profile(maxRtoMinutes=-1), "maxRtoMinutes"),
            "retention too long": (profile(minBackupRetentionDays=3651), "minBackupRetentionDays"),
            "string boolean": (profile(multiZone="true"), "multiZone"),
            "integer boolean": (profile(monitored=1), "monitored"),
            "unknown key": (profile(tierName="gold"), "unsupported keys"),
        }
        for name, (raw, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(PatternError, message):
                parse_reference_pattern(pattern(minimumResiliency=raw), "web.json")


class TestPatternFiles(unittest.TestCase):
    """What load_pattern_library accepts as one pattern file."""

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    def library(self, name: str, content: Any) -> Path:
        """A fresh library holding one file, ``name``."""
        directory = Path(tempfile.mkdtemp(dir=self.root))
        data = content if isinstance(content, (str, bytes)) else json.dumps(content)
        if isinstance(data, str):
            data = data.encode("utf-8")
        (directory / name).write_bytes(data)
        return directory

    def test_loads_a_schema_version_2_file(self):
        directory = self.library("web.json", {"schemaVersion": 2, "pattern": pattern()})
        self.assertEqual(list(load_pattern_library(directory)), ["three-tier-web"])

    def test_errors_name_the_file(self):
        directory = self.library("web.json", {"schemaVersion": 2, "pattern": pattern(version="v1")})
        with self.assertRaisesRegex(PatternError, "web.json"):
            load_pattern_library(directory)

    def test_rejects_wrong_envelopes(self) -> None:
        cases: Dict[str, Any] = {
            "version 1": {"schemaVersion": 1, "pattern": pattern()},
            "string version": {"schemaVersion": "2", "pattern": pattern()},
            "no pattern": {"schemaVersion": 2},
            "extra key": {"schemaVersion": 2, "pattern": pattern(), "patterns": []},
            "list": [pattern()],
        }
        for name, document in cases.items():
            with self.subTest(name), self.assertRaises(PatternError):
                load_pattern_library(self.library("web.json", document))

    def test_rejects_duplicate_keys(self):
        directory = self.library(
            "web.json", '{"schemaVersion": 2, "schemaVersion": 2, "pattern": {}}'
        )
        with self.assertRaisesRegex(PatternError, "Duplicate JSON object key"):
            load_pattern_library(directory)

    def test_rejects_malformed_content(self):
        for name, content, message in (
            ("bad.json", "{", "not valid JSON"),
            ("latin.json", b"\xff\xfe", "not UTF-8"),
        ):
            with self.subTest(name), self.assertRaisesRegex(PatternError, message):
                load_pattern_library(self.library(name, content))

    def test_rejects_files_over_the_size_limit(self):
        directory = self.library("big.json", b" " * (MAX_PATTERN_FILE_BYTES + 1))
        with self.assertRaisesRegex(PatternError, "size limit"):
            load_pattern_library(directory)

    def test_a_file_that_cannot_be_opened_is_an_error(self):
        directory = self.library("web.json", {"schemaVersion": 2, "pattern": pattern()})
        with (
            patch("os.open", side_effect=PermissionError("denied")),
            self.assertRaisesRegex(PatternError, "Could not open"),
        ):
            load_pattern_library(directory)

    def test_rejects_symlinks_other_suffixes_and_a_missing_library(self):
        directory = self.library("web.json", {"schemaVersion": 2, "pattern": pattern()})
        os.symlink(directory / "web.json", directory / "link.json")
        with self.assertRaisesRegex(PatternError, "symlink"):
            load_pattern_library(directory)
        with self.assertRaisesRegex(PatternError, "not a .json pattern file"):
            load_pattern_library(self.library("web.yaml", "id: web"))
        with self.assertRaisesRegex(PatternError, "is not a directory"):
            load_pattern_library(self.root / "missing")


class TestStricter(unittest.TestCase):
    def test_takes_the_stricter_value_per_key(self):
        a = parse_resiliency_profile(
            profile(tier=2, multiZone=False, maxRtoMinutes=30, minBackupRetentionDays=7), "a"
        )
        b = parse_resiliency_profile(
            profile(tier=3, monitored=False, maxRpoMinutes=5, minBackupRetentionDays=35), "b"
        )
        self.assertEqual(
            stricter(a, b),
            ResiliencyProfile(
                tier=2,
                multi_zone=True,
                encryption_at_rest=True,
                encryption_in_transit=True,
                monitored=True,
                min_backup_retention_days=35,
                max_rto_minutes=30,
                max_rpo_minutes=5,
            ),
        )

    def test_a_role_profile_tightens_the_pattern_minimum(self):
        parsed = parse_reference_pattern(pattern(), "web.json")
        self.assertEqual(parsed.profile_for("api_gateway"), parsed.minimum_resiliency)
        database = parsed.profile_for("database")
        self.assertEqual((database.max_rto_minutes, database.max_rpo_minutes), (30, 15))


class TestLoadPatternLibrary(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    def write(self, name: str, **overrides: Any):
        path = self.root / name
        path.write_text(
            json.dumps({"schemaVersion": 2, "pattern": pattern(**overrides)}), encoding="utf-8"
        )
        return path

    def test_loads_files_and_pattern_folders_and_skips_readme_and_dotfiles(self):
        self.write("web.json")
        self.write("event.json", id="event-driven")
        (self.root / "README.md").write_text("# Patterns", encoding="utf-8")
        (self.root / ".gitkeep").write_text("", encoding="utf-8")
        folder = self.root / "resilient-api"
        folder.mkdir()
        (folder / "README.md").write_text("# Resilient API", encoding="utf-8")
        (folder / "pattern.json").write_text(
            json.dumps({"schemaVersion": 2, "pattern": pattern(id="resilient-api")}),
            encoding="utf-8",
        )
        self.assertEqual(
            sorted(load_pattern_library(self.root)),
            ["event-driven", "resilient-api", "three-tier-web"],
        )

    def test_pattern_folders_hold_only_pattern_json_and_a_readme(self):
        folder = self.root / "drafts"
        folder.mkdir()
        with self.assertRaisesRegex(PatternError, "has no pattern.json"):
            load_pattern_library(self.root)
        (folder / "pattern.json").write_text(
            json.dumps({"schemaVersion": 2, "pattern": pattern()}), encoding="utf-8"
        )
        (folder / "notes.json").write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(PatternError, "not expected in a pattern folder"):
            load_pattern_library(self.root)
        (folder / "notes.json").unlink()
        (folder / "nested").mkdir()
        with self.assertRaisesRegex(PatternError, "not expected in a pattern folder"):
            load_pattern_library(self.root)
        (folder / "nested").rmdir()
        self.write("copy.json")
        with self.assertRaisesRegex(PatternError, "both copy.json and drafts/pattern.json"):
            load_pattern_library(self.root)

    def test_rejects_duplicates_other_files_symlinks_and_non_directories(self):
        self.write("a.json")
        self.write("b.json")
        with self.assertRaisesRegex(PatternError, "declared in both a.json"):
            load_pattern_library(self.root)
        (self.root / "b.json").unlink()
        (self.root / "notes.txt").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(PatternError, "not a .json pattern file"):
            load_pattern_library(self.root)
        (self.root / "notes.txt").unlink()
        os.symlink(self.root / "a.json", self.root / "c.json")
        with self.assertRaisesRegex(PatternError, "symlink"):
            load_pattern_library(self.root)
        with self.assertRaisesRegex(PatternError, "not a directory"):
            load_pattern_library(self.root / "a.json")

    def test_caps_the_number_and_total_size_of_patterns(self):
        self.write("a.json")
        self.write("b.json", id="second")
        with patch.object(patterns_module, "MAX_PATTERNS", 1):
            with self.assertRaisesRegex(PatternError, "more than 1 patterns"):
                load_pattern_library(self.root)
        with patch.object(patterns_module, "MAX_LIBRARY_BYTES", 10):
            with self.assertRaisesRegex(PatternError, "size limit"):
                load_pattern_library(self.root)


def child(pattern_id: str = "regulated", extends: str = "three-tier-web", **overrides: Any):
    value = {
        "id": pattern_id,
        "name": pattern_id.title(),
        "version": "1",
        "category": "Web",
        "extends": extends,
    }
    value.update(overrides)
    return value


def resolve(*raw_patterns: Dict[str, Any]):
    definitions: Dict[str, PatternDefinition] = {}
    for raw in raw_patterns:
        definition = parse_pattern_definition(raw, f"{raw['id']}.json")
        definitions[definition.id] = definition
    return resolve_patterns(definitions)


class TestInheritance(unittest.TestCase):
    """spec.md US1: resolution, tightening, loosening, cycles and depth."""

    def test_a_child_inherits_everything_it_does_not_redeclare(self):
        resolved = resolve(pattern(), child())["regulated"]
        parent = parse_reference_pattern(pattern(), "web.json")
        self.assertEqual(resolved.lineage, ("three-tier-web", "regulated"))
        self.assertEqual(resolved.extends, "three-tier-web")
        self.assertEqual(resolved.building_blocks, parent.building_blocks)
        self.assertEqual(resolved.relationships, parent.relationships)
        self.assertEqual(resolved.minimum_resiliency, parent.minimum_resiliency)
        self.assertEqual((resolved.name, resolved.version), ("Regulated", "1"))

    def test_a_child_may_tighten_the_profile_add_roles_and_narrow_a_role(self):
        resolved = resolve(
            pattern(),
            child(
                minimumResiliency=profile(maxRtoMinutes=30, minBackupRetentionDays=35),
                buildingBlocks=[
                    {
                        "role": "application",
                        "allowedC4Levels": ["Container"],
                        "allowedTechnologies": ["Python"],
                        "cardinality": "1",
                    },
                    {"role": "audit_log", "allowedC4Levels": ["Container"], "cardinality": "1"},
                ],
                relationships=[
                    {
                        "sourceRole": "application",
                        "targetRole": "audit_log",
                        "relationshipType": "Connects",
                    },
                    {
                        "sourceRole": "application",
                        "targetRole": "database",
                        "relationshipType": "Connects",
                        "required": True,
                    },
                ],
            ),
        )["regulated"]
        self.assertEqual(resolved.minimum_resiliency.max_rto_minutes, 30)
        self.assertEqual(resolved.building_blocks["application"].cardinality, "1")
        self.assertIn("audit_log", resolved.building_blocks)
        self.assertEqual(len(resolved.relationships), 3)
        self.assertTrue(all(r.required for r in resolved.relationships))
        # The database block keeps its own, stricter profile.
        self.assertEqual(resolved.profile_for("database").max_rto_minutes, 30)

    def test_loosening_is_rejected_with_the_key_and_both_values(self):
        cases = {
            "longer rto": (
                child(minimumResiliency=profile(maxRtoMinutes=120)),
                "maxRtoMinutes 120 is looser than 60",
            ),
            "multi-zone off": (
                child(minimumResiliency=profile(multiZone=False)),
                "multiZone False is looser than True",
            ),
            "lower tier": (child(minimumResiliency=profile(tier=2)), "tier 2 is looser than 1"),
            "shorter retention": (
                child(minimumResiliency=profile(minBackupRetentionDays=7)),
                "minBackupRetentionDays 7 is looser than 14",
            ),
            "wider levels": (
                child(
                    buildingBlocks=[
                        {
                            "role": "api_gateway",
                            "allowedC4Levels": ["Container", "Component"],
                            "cardinality": "1",
                        }
                    ]
                ),
                "allowedC4Levels adds ['Component']",
            ),
            "wider cardinality": (
                child(
                    buildingBlocks=[
                        {
                            "role": "api_gateway",
                            "allowedC4Levels": ["Container"],
                            "cardinality": "1..*",
                        }
                    ]
                ),
                "cardinality '1..*' is wider than '1'",
            ),
            "any technology": (
                child(
                    buildingBlocks=[
                        {
                            "role": "database",
                            "allowedC4Levels": ["Container"],
                            "cardinality": "0..1",
                        }
                    ]
                ),
                "allows any technology",
            ),
            "new technology": (
                child(
                    buildingBlocks=[
                        {
                            "role": "database",
                            "allowedC4Levels": ["Container"],
                            "allowedTechnologies": ["MySQL"],
                            "cardinality": "0..1",
                        }
                    ]
                ),
                "adds ['MySQL']",
            ),
            "looser block profile": (
                child(
                    buildingBlocks=[
                        {
                            "role": "database",
                            "allowedC4Levels": ["Container"],
                            "allowedTechnologies": ["PostgreSQL"],
                            "cardinality": "0..1",
                            "resiliencyProfile": profile(maxRtoMinutes=45),
                        }
                    ]
                ),
                "maxRtoMinutes 45 is looser",
            ),
            "optional relationship": (
                child(
                    relationships=[
                        {
                            "sourceRole": "api_gateway",
                            "targetRole": "application",
                            "relationshipType": "Connects",
                            "required": False,
                        }
                    ]
                ),
                "cannot be made optional",
            ),
        }
        for name, (raw, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(PatternError, re.escape(message)):
                resolve(pattern(), raw)

    def test_relationships_must_name_resolved_roles(self):
        with self.assertRaisesRegex(PatternError, "role 'queue'"):
            resolve(
                pattern(),
                child(
                    relationships=[
                        {
                            "sourceRole": "application",
                            "targetRole": "queue",
                            "relationshipType": "Connects",
                        }
                    ]
                ),
            )

    def test_cycles_unknown_parents_and_retired_parents_fail(self):
        with self.assertRaisesRegex(PatternError, "cycle: a -> b -> a"):
            resolve(child("a", extends="b"), child("b", extends="a"))
        with self.assertRaisesRegex(PatternError, "extends 'missing', which is not in"):
            resolve(child(extends="missing"))
        with self.assertRaisesRegex(PatternError, "which is retired"):
            resolve(pattern(status="retired"), child())

    def test_chains_deeper_than_the_limit_fail(self):
        chain = [pattern(id="p0")] + [
            child(f"p{n}", extends=f"p{n - 1}") for n in range(1, MAX_INHERITANCE_DEPTH + 1)
        ]
        self.assertEqual(
            len(resolve(*chain)[f"p{MAX_INHERITANCE_DEPTH}"].lineage), MAX_INHERITANCE_DEPTH + 1
        )
        deeper = chain + [child("p99", extends=f"p{MAX_INHERITANCE_DEPTH}")]
        with self.assertRaisesRegex(PatternError, "more than 5 extends links"):
            resolve(*deeper)

    def test_a_root_needs_blocks_and_a_profile_but_a_child_does_not(self):
        raw = pattern()
        del raw["minimumResiliency"]
        with self.assertRaisesRegex(PatternError, "missing \\['minimumResiliency'\\]"):
            parse_pattern_definition(raw, "web.json")
        definition = parse_pattern_definition(child(), "child.json")
        self.assertIsNone(definition.minimum_resiliency)
        self.assertEqual(definition.building_blocks, {})

    def test_the_example_library_resolves_regulated_web(self):
        examples = Path(__file__).resolve().parents[1] / "examples" / "reference-architectures"
        library = load_pattern_library(examples)
        regulated = library["regulated-web"]
        self.assertEqual(regulated.lineage, ("three-tier-web", "regulated-web"))
        self.assertEqual(
            sorted(regulated.building_blocks), ["application", "database", "web_frontend"]
        )
        self.assertEqual(
            (
                regulated.minimum_resiliency.max_rto_minutes,
                regulated.minimum_resiliency.max_rpo_minutes,
                regulated.minimum_resiliency.min_backup_retention_days,
            ),
            (30, 5, 35),
        )

    def test_library_errors_name_the_child_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "web.json").write_text(
                json.dumps({"schemaVersion": 2, "pattern": pattern()}), encoding="utf-8"
            )
            (root / "loose.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": 2,
                        "pattern": child(minimumResiliency=profile(maxRtoMinutes=999)),
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(PatternError, "loose.json \\(regulated\\)"):
                load_pattern_library(root)


class TestConformanceTypes(unittest.TestCase):
    def violation(self, severity: str = "error"):
        return ConformanceViolation(
            pattern_id="three-tier-web",
            element_id="shop-db",
            rule="cardinality",
            severity=severity,
            message="Role database is bound twice.",
        )

    def test_serialises_in_camel_case(self):
        result = ConformanceResult("three-tier-web", "shop", False, [self.violation()])
        self.assertEqual(
            result.to_dict(),
            {
                "patternId": "three-tier-web",
                "solutionId": "shop",
                "isConformant": False,
                "violations": [
                    {
                        "patternId": "three-tier-web",
                        "elementId": "shop-db",
                        "rule": "cardinality",
                        "severity": "error",
                        "message": "Role database is bound twice.",
                    }
                ],
                "resiliencyScore": None,
                "effectiveRtoMinutes": None,
            },
        )

    def test_rejects_unknown_severity(self):
        with self.assertRaises(ValueError):
            self.violation("critical")

    def test_conformant_results_may_carry_warnings_but_not_errors(self):
        ConformanceResult("three-tier-web", "shop", True, [self.violation("warning")])
        with self.assertRaises(ValueError):
            ConformanceResult("three-tier-web", "shop", True, [self.violation()])


if __name__ == "__main__":
    unittest.main()
