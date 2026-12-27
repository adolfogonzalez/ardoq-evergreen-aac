"""Invented records of a small estate whose build is read from five places (ADR 0075).

Three applications the CMDB holds: Shop, Billing and Idle. Shop is declared
in architecture files with a web container, a module inside it, a database and
a platform; its repositories, the images of its workload, the software on its
machines and the cloud services under its key are what the sources report.
Billing declares a database an AWS service agrees with. Idle has a record in
the CMDB and nothing else. The records are the nodes a source hands the run,
built by hand so that each test says what it adds.
"""

import dataclasses
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.application_build.rules import SERVICE_VERSION_FIELD
from ardoq_sync.models import TECHNOLOGY_STANDARD_TYPE, ResourceNode

SHOP, BILLING, IDLE = "APM00881", "APM00882", "APM00883"
BUSINESS_APPLICATION = {"csdm_class": "Business Application"}
REGISTRY = "registry.example.com:5000"
WEB_IMAGE = f"{REGISTRY}/shop/shop-web:3.1.0"
PINNED_IMAGE = f"{REGISTRY}/shop/sidecar@sha256:0123abcd"
PINNED_TAGGED_IMAGE = "registry.example.com/library/redis:7.2.5@sha256:4567ef01"
BARE_IMAGE = "nginx"
REPOSITORY_URL = "https://github.example.com/example-org/shop-web"

Record = Dict[str, Any]


def snow(sys_id: str, kind: str, name: str, **extra: Any) -> ResourceNode:
    technologies: List[Dict[str, str]] = extra.pop("technologies", [])
    return ResourceNode(
        id=f"servicenow-{sys_id}",
        name=name,
        depth=2,
        source="ServiceNow",
        parent_id="servicenow-group",
        resource_type=kind,
        extra_fields=dict(extra),
        technologies=technologies,
    )


def application(sys_id: str, key: str, name: str, **extra: Any) -> ResourceNode:
    return snow(
        sys_id, "BusinessApplication", name, dog_tag_apm=key, **BUSINESS_APPLICATION, **extra
    )


def element(
    record: str,
    name: str,
    kind: str = "Service",
    level: Optional[str] = "Container",
    parent: Optional[str] = None,
    technologies: Sequence[Dict[str, str]] = (),
    interfaces: Sequence[Dict[str, Any]] = (),
    repositories: Sequence[str] = (),
    catalogue: Optional[str] = None,
    pattern: Optional[Sequence[str]] = None,
    **extra: Any,
) -> Record:
    """An architecture element as the source stages it: the node, and beside
    its fields the repositories the file declares for it."""
    node = ResourceNode(
        id=record,
        name=name,
        depth=2 if parent else 1,
        source="ArchitectureAsCode",
        parent_id=parent,
        resource_type=kind,
        c4_level=level,
        extra_fields=dict(extra),
        technologies=[dict(stated) for stated in technologies],
        security_interfaces=[dict(stated) for stated in interfaces],
        technology_catalog_status=catalogue,
    )
    if pattern is not None:
        node.pattern_id, node.pattern_role, node.pattern_conformance = pattern
    staged: Record = dataclasses.asdict(node)
    if repositories:
        staged["repositories"] = list(repositories)
    return staged


def standard(name: str, status: str, replacement: Optional[str] = None) -> Record:
    """An entry of the technology catalogue."""
    fields: Dict[str, Any] = {"technology_status": status}
    if replacement:
        fields["technology_replacement"] = replacement
    return element(
        f"arch-standard-{name.lower()}", name, kind=TECHNOLOGY_STANDARD_TYPE, level=None, **fields
    )


def technology(name: str, version: Optional[str] = None) -> Dict[str, str]:
    return {"name": name} if version is None else {"name": name, "version": version}


def resource(
    source: str, record: str, name: str, kind: str, key: Optional[str] = None, **extra: Any
) -> ResourceNode:
    """A record of an operational source, under an application's key or none."""
    fields: Dict[str, Any] = dict(extra)
    if key is not None:
        fields["dog_tag_apm"] = key
    return ResourceNode(
        id=record, name=name, depth=2, source=source, resource_type=kind, extra_fields=fields
    )


def repository(full_name: str, key: Optional[str], *connected: str, **extra: Any) -> ResourceNode:
    node = resource(
        "GitHub",
        f"github-repo-{full_name}",
        full_name.rsplit("/", 1)[-1],
        "GitHubRepository",
        key,
        **extra,
    )
    node.connections = list(connected)
    return node


def architecture(catalogue: bool = True) -> List[object]:
    """The elements, and with ``catalogue`` the entries of the technology catalogue."""
    standards: List[object] = [
        standard("nginx", "deprecated", "Envoy"),
        standard("PostgreSQL", "approved"),
        standard("Kubernetes", "approved"),
    ]
    return [
        element("arch-shop", "Shop", "Software System", "Context", dog_tag_apm=SHOP),
        element(
            "arch-web",
            "Shop Web",
            parent="arch-shop",
            technologies=[technology("nginx", "1.26"), technology("Node", "20.11")],
            interfaces=[
                {
                    "id": "web-https",
                    "elementId": "arch-web",
                    "kind": "api",
                    "protocol": "HTTPS",
                    "authentication": "OAuth2",
                    "specPath": "specs/shop.openapi.yaml",
                    "exposure": "internet",
                    "tlp": "AMBER",
                }
            ],
            repositories=["Example-Org/Shop-Web", "example-org/shop-legacy"],
            catalogue="deprecated",
            pattern=("resilient-web-api", "app_service", "Compliant"),
        ),
        element("arch-checkout", "Checkout", "Module", "Component", parent="arch-web"),
        element(
            "arch-db",
            "Shop Database",
            "Database",
            parent="arch-shop",
            technologies=[technology("Postgres", "16.4")],
            interfaces=[{"id": "db-tcp", "elementId": "arch-db", "kind": "protocol"}],
            catalogue="approved",
        ),
        element(
            "arch-platform",
            "Shop Platform",
            "Cluster",
            parent="arch-shop",
            technologies=[technology("Kubernetes", "1.33"), technology("Redis", "7.4")],
        ),
        # A deployment node is no system, container or component.
        element("arch-node", "Shop Node", "Deployment Node", "DeploymentNode", parent="arch-shop"),
        element("arch-billing", "Billing", "Software System", "Context", dog_tag_apm=BILLING),
        element(
            "arch-ledger",
            "Ledger Store",
            "Database",
            parent="arch-billing",
            technologies=[technology("PostgreSQL", "16"), technology("Kafka")],
        ),
        *(standards if catalogue else []),
    ]


def cmdb() -> List[object]:
    shared = [["servicenow-shared", "RUNS_ON"]]
    return [
        application("shop", SHOP, "Shop", cmdb_relationships=shared),
        application("bill", BILLING, "Billing", cmdb_relationships=shared),
        application("idle", IDLE, "Idle"),
        snow(
            "srv",
            "cmdb_ci_server",
            "shop-app-01",
            dog_tag_apm=SHOP,
            technologies=[
                {"name": "nginx", "version": "1.24.0", "cpe": "cpe:2.3:a:f5:nginx:1.24.0"},
                technology("Node", "20.11.1"),
            ],
        ),
        # A server of two applications: what is on it is certain of neither.
        snow("shared", "cmdb_ci_server", "shared-host-01", technologies=[technology("OpenSSL")]),
        # A product of the catalogue is installed on nothing.
        snow("prod", "TechnologyProduct", "nginx", technologies=[technology("nginx", "9.9")]),
    ]


def code() -> List[object]:
    return [
        repository(
            "example-org/shop-web",
            SHOP,
            "github-tech-typescript",
            "github-tech-dep-express",
            "github-user-1",
            html_url=REPOSITORY_URL,
        ),
        repository("example-org/shop-tools", SHOP, "github-tech-typescript"),
        resource("GitHub", "github-tech-typescript", "TypeScript", "ProgrammingLanguage"),
        resource("GitHub", "github-tech-dep-express", "express", "SoftwareLibrary"),
        # A person a repository is connected to is no technology.
        resource("GitHub", "github-user-1", "a-developer", "GitHubUser"),
    ]


def cluster() -> List[object]:
    return [
        resource(
            "Kubernetes",
            "k8s-shop",
            "shop-cluster",
            "KubernetesCluster",
            SHOP,
            kubernetes_version="v1.33.2",
        ),
        resource(
            "Kubernetes",
            "k8s-shop/web",
            "shop-cluster/shop/web (Deployment)",
            "KubernetesDeployment",
            SHOP,
            images=[WEB_IMAGE, PINNED_IMAGE, PINNED_TAGGED_IMAGE, BARE_IMAGE, " "],
        ),
        # A workload that reports no image.
        resource("Kubernetes", "k8s-shop/job", "shop-cluster/shop/job", "KubernetesCronJob", SHOP),
    ]


def machines() -> List[object]:
    return [
        resource(
            "VMware",
            "vm-shop",
            "shop-vm-01",
            "VMwareVirtualMachine",
            SHOP,
            **{names.INSTALLED_SOFTWARE_FIELD: ["nginx 1.24.0 (F5)", "Contoso Agent 2.1"]},
        ),
    ]


def clouds() -> Dict[str, List[object]]:
    return {
        "Azure": [
            resource(
                "Azure",
                "az-psql",
                "psql-shop-prod",
                "microsoft.dbforpostgresql/flexibleservers",
                SHOP,
                **{SERVICE_VERSION_FIELD: "15"},
            ),
            # A cluster whose version was not kept.
            resource(
                "Azure",
                "az-aks",
                "aks-shop-prod",
                "Microsoft.ContainerService/managedClusters",
                SHOP,
            ),
            # A type no rule names says nothing of what it runs.
            resource(
                "Azure",
                "az-vnet",
                "vnet-shop",
                "microsoft.network/virtualnetworks",
                SHOP,
                **{SERVICE_VERSION_FIELD: "9"},
            ),
        ],
        "AWS": [
            resource(
                "AWS",
                "aws-rds",
                "ledger-db",
                "aws-rds-dbinstance",
                BILLING,
                properties={"Engine": "postgres", "EngineVersion": "16.4"},
            ),
            resource(
                "AWS",
                "aws-fn",
                "ledger-export",
                "aws-lambda-function",
                BILLING,
                properties={"Runtime": "python3.13"},
            ),
            # An untagged cluster: found, and of no application.
            resource("AWS", "aws-eks", "spare", "aws-eks-cluster", properties={"Version": "1.32"}),
        ],
    }


def estate() -> Dict[str, List[object]]:
    """The whole estate, by source."""
    return {
        "ArchitectureAsCode": architecture(),
        "ServiceNow": cmdb(),
        "GitHub": code(),
        "Kubernetes": cluster(),
        "VMware": machines(),
        **clouds(),
    }


KIOSK = "APM00891"


def estate_with_code_alone() -> Dict[str, List[object]]:
    """The whole estate, and Kiosk beside it: an application of which every source
    is silent but the code host, which holds one repository of it in JavaScript."""
    held = estate()
    held["ServiceNow"].append(application("kiosk", KIOSK, "Kiosk"))
    held["GitHub"].append(
        repository("example-org/kiosk", KIOSK, "github-tech-typescript", "github-tech-dep-express")
    )
    return held


LAB = "APM00890"
# A technology, the version declared for it, the versions a service reports,
# what the declared row says and what each discovered row says, in order.
VERSION_CASES: Sequence[Tuple[str, Optional[str], Sequence[Optional[str]], str, Sequence[str]]] = (
    ("shorter", "16", ["16.4"], "AGREES", ["AGREES"]),
    ("longer", "16.4", ["16"], "AGREES", ["AGREES"]),
    ("equal", "16.4", ["16.4"], "AGREES", ["AGREES"]),
    # 1.3 is no 1.33, and 16.4 no 16.40: a version is cut at a dot alone.
    ("digits", "1.3", ["1.33.2"], "DIFFERS", ["DIFFERS"]),
    ("zeroes", "16.4", ["16.40"], "DIFFERS", ["DIFFERS"]),
    ("other", "16", ["17"], "DIFFERS", ["DIFFERS"]),
    ("lettered", "V16", ["16"], "AGREES", ["AGREES"]),
    ("spaced", " 16 ", ["16"], "AGREES", ["AGREES"]),
    ("unreported", "16", [None], "NOT COMPARED", ["NOT COMPARED"]),
    ("undeclared", None, ["16"], "NOT COMPARED", ["NOT COMPARED"]),
    # One of two discoveries differs: the declared row differs, from that one.
    ("mixed", "2", ["2.1", "3.0"], "DIFFERS", ["AGREES", "DIFFERS"]),
    ("both", "3", ["5", "4"], "DIFFERS", ["DIFFERS", "DIFFERS"]),
    # A discovery without a version beside one with: the one with is compared.
    ("partly", "7", [None, "7.2"], "AGREES", ["NOT COMPARED", "AGREES"]),
    # What follows a plus is build metadata and is not compared. What follows
    # a hyphen is: the same numbers agree only with the same text after it,
    # and with another they are not compared, for neither is read as earlier.
    ("cluster", "1.29.4", ["v1.29.4+k3s1"], "AGREES", ["AGREES"]),
    ("managed", "1.29.4", ["v1.29.4-eks-036c24b"], "NOT COMPARED", ["NOT COMPARED"]),
    ("packaged", "8.0.36", ["8.0.36-0ubuntu0.22.04.1"], "NOT COMPARED", ["NOT COMPARED"]),
    ("built", "2.3", ["2.3+build1"], "AGREES", ["AGREES"]),
    ("builds", "2.3-rc1+a", ["2.3-RC1+b", "2.3-rc1"], "AGREES", ["AGREES", "AGREES"]),
    ("prerelease", "16.4", ["16.4-beta"], "NOT COMPARED", ["NOT COMPARED"]),
    ("released", "16.4-beta", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("early", "16", ["16.4-beta"], "NOT COMPARED", ["NOT COMPARED"]),
    ("candidate", "16.4-RC1", ["16.4-rc2"], "NOT COMPARED", ["NOT COMPARED"]),
    ("same", "16.4-RC1", ["16.4-rc1", "16-rc1"], "AGREES", ["AGREES", "AGREES"]),
    ("suffixed", "16.5", ["16.4-beta"], "DIFFERS", ["DIFFERS"]),
    ("staged", "16.5-beta", ["16.4-beta"], "DIFFERS", ["DIFFERS"]),
    # One that agrees beside one that is unsettled: the row is not settled.
    ("unsettled", "16.4", ["16.4", "16.4-beta"], "NOT COMPARED", ["AGREES", "NOT COMPARED"]),
    ("settled", "16.4", ["16.4-beta", "17"], "DIFFERS", ["NOT COMPARED", "DIFFERS"]),
    # An epoch is part of the version: another one is a difference whatever
    # follows, and one on one side alone is compared with nothing.
    ("epoch", "1:2.3", ["1:2.3", "01:2.3.1"], "AGREES", ["AGREES", "AGREES"]),
    ("epochs", "1:2.3", ["2:2.3"], "DIFFERS", ["DIFFERS"]),
    ("epochzero", "1:02.3", ["1:2.3"], "AGREES", ["AGREES"]),
    ("epochal", "1:2.3", ["1:2.3", "2:2.3"], "DIFFERS", ["AGREES", "DIFFERS"]),
    ("epoched", "1:2.3", ["1:2.4"], "DIFFERS", ["DIFFERS"]),
    ("onesided", "2.3", ["1:2.3"], "NOT COMPARED", ["NOT COMPARED"]),
    ("lopsided", "2.4", ["1:2.3"], "NOT COMPARED", ["NOT COMPARED"]),
    ("nulled", "0:2.3", ["2.3"], "NOT COMPARED", ["NOT COMPARED"]),
    ("hyphened", "16", ["16-4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("prefixed", "v1.29.4", ["1.29"], "AGREES", ["AGREES"]),
    # A number is a number however many zeros are written before it.
    ("padded", "16.04", ["16.4"], "AGREES", ["AGREES"]),
    ("zero", "16.0", ["16"], "AGREES", ["AGREES"]),
    ("noughts", "1.0.0", ["1.00.000.5"], "AGREES", ["AGREES"]),
    ("nought", "0.9", ["0.10"], "DIFFERS", ["DIFFERS"]),
    ("ten", "10.0", ["1.0"], "DIFFERS", ["DIFFERS"]),
    # A range, a wildcard, a word and a form of a vendor alone are no dotted
    # numbers: they are shown as read and compared with nothing.
    ("vendor", "8.0.36", ["8.0.mysql_aurora.3.05.2"], "NOT COMPARED", ["NOT COMPARED"]),
    ("vendors", "8.0", ["8.0.mysql_aurora.3.05.2"], "NOT COMPARED", ["NOT COMPARED"]),
    ("series", "16.x", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("starred", "16.*", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("atleast", ">=16", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("caret", "^16.0", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("tilde", "~16", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("newest", "latest", ["16"], "NOT COMPARED", ["NOT COMPARED"]),
    ("worded", "Version 16", ["16"], "NOT COMPARED", ["NOT COMPARED"]),
    ("dotted", "16.", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("gapped", "16 .4", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    # A v is set aside only before a number.
    ("vista", "vista", ["ista"], "NOT COMPARED", ["NOT COMPARED"]),
    ("letter", "v", ["16"], "NOT COMPARED", ["NOT COMPARED"]),
    ("doubled", "vv16", ["16"], "NOT COMPARED", ["NOT COMPARED"]),
    # The text after a hyphen is all of it, from the first hyphen on.
    ("hyphens", "1.2-rc-1", ["1.2-beta-1"], "NOT COMPARED", ["NOT COMPARED"]),
    ("dashes", "1.2-beta-1", ["1.2-rc-1"], "NOT COMPARED", ["NOT COMPARED"]),
    ("dashed", "1.2-rc-1", ["1.2-RC-1"], "AGREES", ["AGREES"]),
    # A line end, a space that is no ASCII space and a letter that is no ASCII
    # letter are read alike by no two engines: such a version is not compared.
    ("lineend", "16.4\n", ["16.4"], "NOT COMPARED", ["NOT COMPARED"]),
    ("lineends", "16.4", ["16.4\n", "16.4\r\n", "16.4\r"], "NOT COMPARED", ["NOT COMPARED"] * 3),
    ("nextline", "16", ["16\u0085", "16\u2028", "17\n"], "NOT COMPARED", ["NOT COMPARED"] * 3),
    ("nobreak", "16.4\u00a0", ["16.4", "\u300016.4"], "NOT COMPARED", ["NOT COMPARED"] * 2),
    ("tabbed", "16.4", ["16.4\t", "16 4"], "NOT COMPARED", ["NOT COMPARED"] * 2),
    ("carried", "16.4-rc\r1", ["16.4-rc\r1"], "NOT COMPARED", ["NOT COMPARED"]),
    ("foreign", "16.4-\u0130", ["16.4-i", "16.4-\u0130"], "NOT COMPARED", ["NOT COMPARED"] * 2),
    ("signed", "16.4-rc_1~a", ["16.4-RC_1~A+x"], "AGREES", ["AGREES"]),
    # Two versions written as one, and a space within one, are no version.
    ("joined", "16v4", ["16", "16.4v16.4"], "NOT COMPARED", ["NOT COMPARED"] * 2),
    ("parted", "16.4-rc 1", ["16.4-rc 1"], "NOT COMPARED", ["NOT COMPARED"]),
    # One that cannot be compared beside one that can: the one that can is.
    ("ranged", "16", ["latest", "16.4", "17.1"], "DIFFERS", ["NOT COMPARED", "AGREES", "DIFFERS"]),
)


def lab() -> Dict[str, List[object]]:
    """An application whose one container declares each technology of
    ``VERSION_CASES``, with a database service for each version reported."""
    declared = [technology(name.title(), version) for name, version, _, _, _ in VERSION_CASES]
    services: List[object] = [
        resource(
            "AWS",
            f"aws-{name}-{number}",
            f"{name}-{number}",
            "aws-rds-dbinstance",
            LAB,
            properties={"Engine": name}
            if version is None
            else {"Engine": name, "EngineVersion": version},
        )
        for name, _, versions, _, _ in VERSION_CASES
        for number, version in enumerate(versions)
    ]
    return {
        "ServiceNow": [application("lab", LAB, "Lab")],
        "ArchitectureAsCode": [
            element("arch-lab", "Lab", "Software System", "Context", dog_tag_apm=LAB),
            element("arch-bench", "Bench", parent="arch-lab", technologies=declared),
        ],
        "AWS": services,
    }
