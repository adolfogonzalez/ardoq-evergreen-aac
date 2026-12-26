"""Trees built by the connectors from records that hold recognisable sensitive
values (ADR 0061): a host name, an address, a person, a mail address, an
account, tenant or subscription identifier and a cost, wherever the source can
report one. ``tests/test_masked_connector_payloads.py`` pushes each to a masked
environment and looks for every one of them in what was sent.

Each builder gives its connector the records its own tests give it, with these
values in the fields a real source fills. A person is seeded where a source
has a field for one, and never in free text alone: free text keeps its words,
and a person's name has no shape to find it by, so one that no field of the
tree holds is the limit the decision record states.
"""

import json
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping
from unittest.mock import MagicMock

import test_architecture_scorecard as scorecard_tests
import test_connector_databricks as databricks
import test_connector_jira as jira
import test_connector_lucidchart as lucidchart
import test_connector_servicenow as servicenow
import test_declared_sources as declared
import test_product_reference as product_tests
from _fake_entrio import API_KEY as ENTRIO_KEY
from _fake_entrio import BASE_URL as ENTRIO_URL
from _fake_entrio import FakeEntrio
from _testsupport import FakeFlags, FakeResponse

from ardoq_sync.collibra_relation_rules import CONTAINS, RelationRule
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.architecture_scorecard import ArchitectureScorecardConnector
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.azure import AzureConnector
from ardoq_sync.connectors.b2bi import (  # pyright: ignore[reportPrivateUsage]
    _EXTRACTIONS,
    B2BiConnector,
)
from ardoq_sync.connectors.collibra import CollibraConnector
from ardoq_sync.connectors.entrio import EntrioConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.iriusrisk import IriusRiskConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.connectors.product_reference import ProductReferenceConnector
from ardoq_sync.models import ResourceNode

HOST = "sqlprod-07.corp.example.com"
ADDRESS = "172.31.44.17"
PERSON = "Jane Q. Doe"
EMAIL = "jane.doe@corp.example.com"
ACCOUNT = "123456789012"
TENANT = "4f2c1d9e-8a7b-4c6d-9e0f-1a2b3c4d5e6f"
SUBSCRIPTION = "9b1d7c3e-2f4a-4b6c-8d0e-5a6b7c8d9e0f"
COST = 98765.43
# Every value a builder may seed, by what it is.
SEEDS: Mapping[str, str] = {
    "host name": HOST,
    "address": ADDRESS,
    "person": PERSON,
    "mail address": EMAIL,
    "account": ACCOUNT,
    "tenant": TENANT,
    "subscription": SUBSCRIPTION,
    "cost": json.dumps(COST),
}
ARN = f"arn:aws:rds:eu-west-1:{ACCOUNT}:db:{HOST}"
ARM = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-pay/providers/Microsoft.Sql/servers/{HOST}"
_TAGS = {"Owner": EMAIL, "owner_name": PERSON, "CostCenter": "CC-100", "tenant": TENANT}


def _fed(connector: Any, records: List[Any]) -> List[ResourceNode]:
    connector.fetch_data = lambda: records
    nodes: List[ResourceNode] = connector.fetch_resource_tree()
    return nodes


def aws() -> List[ResourceNode]:
    records = [
        {
            "TypeName": "AWS::RDS::DBInstance",
            "Identifier": HOST,
            "Properties": {
                "Arn": ARN,
                "DBInstanceIdentifier": HOST,
                "Endpoint": {"Address": HOST, "Port": "5432"},
                "MultiAZ": True,
                "Engine": "postgres",
                "MasterUsername": PERSON,
                "Tags": [{"Key": key, "Value": value} for key, value in _TAGS.items()],
            },
        },
        {
            "TypeName": "AWS::EC2::Instance",
            "Identifier": "i-0abc12345def67890",
            "Properties": {
                "PrivateIp": ADDRESS,
                "PrivateIpAddress": ADDRESS,
                "PublicIp": ADDRESS,
                "PrivateDnsName": HOST,
                "Tags": [{"Key": "Name", "Value": HOST}, {"Key": "owner", "Value": EMAIL}],
            },
        },
    ]
    return _fed(AWSConnector(MagicMock(), "eu-west-1"), records)


def azure() -> List[ResourceNode]:
    records = [
        {
            "id": ARM,
            "name": HOST,
            "type": "Microsoft.Sql/servers",
            "location": "westeurope",
            "resourceGroup": "rg-pay",
            "subscriptionId": SUBSCRIPTION,
            "tenantId": TENANT,
            "tags": dict(_TAGS),
            "properties": {
                "fullyQualifiedDomainName": HOST,
                "administratorLogin": PERSON,
                "privateIPAddress": ADDRESS,
                "ipAddress": ADDRESS,
            },
        }
    ]
    return _fed(AzureConnector(MagicMock(), SUBSCRIPTION), records)


def gcp() -> List[ResourceNode]:
    project = "pay-prod-4411"
    records = [
        {
            "name": f"//compute.googleapis.com/projects/{project}/zones/z/instances/{HOST}",
            "displayName": HOST,
            "assetType": "compute.googleapis.com/Instance",
            "location": "europe-west1-b",
            "project": f"projects/{ACCOUNT}",
            "labels": {"owner": "jane-doe", "billing-account": ACCOUNT, "host": HOST.split(".")[0]},
            "description": f"Owned by {EMAIL}, reached at {ADDRESS}",
            "additionalAttributes": {
                "networkInterfaces": [{"networkIP": ADDRESS}],
                "internalIPs": [ADDRESS],
                "externalIPs": [ADDRESS],
                "dnsName": HOST,
            },
            "tags": {"owner": EMAIL},
        }
    ]
    return _fed(GCPConnector(MagicMock(), project), records)


def oci() -> List[ResourceNode]:
    tenancy = "ocid1.tenancy.oc1..aaaaaaaaseededtenancy4411"
    records = [
        {
            "identifier": "ocid1.instance.oc1.eu-frankfurt-1.aaaaseededinstance4411",
            "resource_type": "Instance",
            "display_name": HOST,
            "compartment_id": "ocid1.compartment.oc1..aaaaseededcompartment4411",
            "availability_domain": "AD-1",
            "defined_tags": {"Governance": {"Owner": EMAIL, "OwnerName": PERSON}},
            "freeform_tags": {"contact": PERSON, "ip": ADDRESS, "tenant": TENANT},
            "additional_details": {"privateIp": ADDRESS, "hostname": HOST},
        }
    ]
    return _fed(OCIConnector(MagicMock(), tenancy, region="eu-frankfurt-1"), records)


def github() -> List[ResourceNode]:
    session = MagicMock()
    connector: Any = GitHubConnector(session, "acme-payments")
    owner = "jane-q-doe"
    repository = {
        "name": "ledger",
        "full_name": "acme-payments/ledger",
        "html_url": "https://github.com/acme-payments/ledger",
        "description": (
            f"Ledger service, deployed to {HOST} ({ADDRESS}) in AWS account {ACCOUNT}; ask {EMAIL}"
        ),
        "homepage": f"https://{HOST}/ledger",
        "language": "Python",
        "topics": ["payments"],
        "owner": {"login": owner},
        "open_issues_count": 7,
        "contributors_url": "https://api.github.com/repos/acme-payments/ledger/contributors",
    }
    session.get.return_value = FakeResponse(payload=[{"login": owner, "email": EMAIL}])
    connector._fetch_repositories = lambda: [repository]

    def dependencies(full_name: str) -> List[str]:
        return ["requests"]

    connector._fetch_dependency_names = dependencies
    nodes: List[ResourceNode] = connector.fetch_resource_tree()
    return nodes


def collibra() -> List[ResourceNode]:
    connector: Any = CollibraConnector(
        MagicMock(),
        "https://collibra.example.com",
        relation_rules=[RelationRule("SystemContainsTable_C", CONTAINS)],
    )
    assets = [
        {
            "id": "s1",
            "name": f"CRM on {HOST}",
            "type": {"name": "System"},
            "description": f"Runs on {HOST} ({ADDRESS}); steward {EMAIL}",
            "createdBy": PERSON,
            "responsibilities": [{"owner": {"name": PERSON, "email": EMAIL}}],
        },
        {"id": "t1", "name": "customers", "type": {"name": "Table"}, "displayName": "customers"},
    ]
    # A relation as the Core API answers it: its type by ID, and no type name.
    contains = "00000000-0000-0000-0000-0000000000c1"
    relations = [
        {
            "id": "00000000-0000-0000-0000-0000000000f1",
            "source": {"id": "s1", "name": f"CRM on {HOST}"},
            "target": {"id": "t1", "name": "customers"},
            "type": {"id": contains, "resourceType": "RelationType"},
        }
    ]
    types = [{"id": contains, "publicId": "SystemContainsTable_C", "role": "contains"}]
    domains = [{"id": "d1", "name": "Customer data", "description": f"Owner {EMAIL}"}]

    def paged(endpoint: str, page_size: int, params: Any = None) -> List[Any]:
        held: Dict[str, List[Any]] = {"assets": assets, "domains": domains}
        return held.get(endpoint, [])

    def batches(endpoint: str, base: Any, page_size: int) -> Iterator[List[Any]]:
        yield relations

    def listed() -> List[object]:
        return [*types]

    connector._fetch_paged = paged
    connector._cursor_batches = batches
    connector._relation_types = listed
    nodes: List[ResourceNode] = connector.fetch_resource_tree()
    return nodes


def _iriusrisk(
    session: MagicMock,
) -> IriusRiskConnector:
    session.headers = {}
    return IriusRiskConnector("https://irius.example.com/", "tok", session=session)


def _hal(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"_embedded": {"items": rows}, "page": {"number": 0, "totalPages": 1}}


def iriusrisk() -> List[ResourceNode]:
    Config.IRIUSRISK_PROJECTS = ["ledger"]
    session = MagicMock()
    projects = [
        {
            "id": TENANT,
            "name": "Ledger",
            "referenceId": "ledger",
            "description": (
                f"Threat model of {HOST} ({ADDRESS}) in account {ACCOUNT}, owned by {EMAIL}"
            ),
            "owner": {"username": EMAIL, "name": PERSON},
        }
    ]
    pages: Dict[str, List[Dict[str, Any]]] = {
        "components": [
            {"id": "c1", "referenceId": "ledger-db", "name": HOST, "tags": [ADDRESS]},
        ],
        "threats": [
            {
                "id": "t1",
                "name": f"SQL injection on {HOST}",
                "state": "expose",
                "risk": 78,
                "referenceId": "T-SQLI",
                "owner": PERSON,
                "component": {"id": "c1", "name": HOST},
            }
        ],
        "countermeasures": [
            {
                "id": "m1",
                "name": "Use parameterized queries",
                "state": "recommended",
                "priority": {"calculated": "very-high"},
                "cost": COST,
                "assignee": EMAIL,
                "component": {"id": "c1"},
            }
        ],
    }
    session.get.return_value = FakeResponse(payload=_hal(projects))

    def page(url: str, **_: object) -> FakeResponse:
        return FakeResponse(payload=_hal(pages[url.rsplit("/", 2)[-2]]))

    session.post.side_effect = page
    return _iriusrisk(session).fetch_resource_tree()


def iriusrisk_library() -> List[ResourceNode]:
    libraries = [
        {
            "ref": "lib1",
            "name": f"Library of {PERSON}",
            "riskPatterns": [
                {
                    "name": "rp1",
                    "threats": [
                        {
                            "ref": "t1",
                            "name": "SQL injection",
                            "desc": f"Seen on {HOST} ({ADDRESS}); report to {EMAIL}",
                            "weaknesses": [{"ref": "w1", "name": "Weak input checks"}],
                            "countermeasures": [
                                {"ref": "c1", "name": "Parameterized queries", "cost": COST}
                            ],
                        }
                    ],
                }
            ],
        }
    ]
    return _iriusrisk(MagicMock()).parse_libraries(libraries)


def entrio_catalogue() -> List[Dict[str, Any]]:
    """The whole catalogue as Entrio answers it, through its sign-in and the
    calls it publishes: the items of the one source that pushes a flat
    catalogue and no tree."""
    entrio = FakeEntrio()
    entrio.catalogue = [
        {
            "entrioId": "e-1",
            "productName": "Ledgerworks",
            "type": "Vendor",
            "website": f"https://{HOST}",
            "contactName": PERSON,
            "contactEmail": EMAIL,
            "ipAddress": ADDRESS,
            "accountId": ACCOUNT,
            "annualSpend": COST,
        },
        {"entrioId": "e-2", "productName": "Paywise", "assetType": "Product"},
    ]
    connector = EntrioConnector(entrio, ENTRIO_URL, api_key=ENTRIO_KEY)
    return connector.fetch_full_catalog()


def b2bi() -> List[ResourceNode]:
    connector: Any = B2BiConnector(MagicMock())
    # What each table's two columns hold: the name of the thing, and its
    # protocol, version, identifier or description.
    rows = {
        "SERVICE_NAME": (f"SFTP adapter to {HOST}", "SFTP"),
        "NAME": (f"Settle with {ADDRESS}", "3"),
        "PROFILE_NAME": ("Ledgerworks", f"{ACCOUNT} {EMAIL}"),
        "MAP_NAME": ("Ledger to EDIFACT", f"Sent to {HOST} ({ADDRESS}); ask {EMAIL}"),
    }
    nodes: List[ResourceNode] = []
    for extraction in _EXTRACTIONS:
        name, extra = rows[extraction.name_column]
        row = MagicMock()
        setattr(row, extraction.name_column, name)
        if extraction.extra_column:
            setattr(row, extraction.extra_column, extra)
        session = MagicMock()
        session.execute.return_value.fetchmany.return_value = [row]
        connector._extract(session, extraction, nodes)
    return nodes


def servicenow_cmdb() -> List[ResourceNode]:
    rows = servicenow.table_rows()
    rows["cmdb_ci_business_app"] = [
        {
            **servicenow.APP,
            **servicenow.row(
                short_description=f"Orders, served from {HOST} ({ADDRESS})",
                owned_by=servicenow.field("u1", PERSON),
                managed_by=servicenow.field("u1", PERSON),
                **{"it_application_owner.email": EMAIL, "it_application_owner.name": PERSON},
            ),
        }
    ]
    server = {
        **servicenow.SERVER,
        **servicenow.row(
            name=HOST.split(".")[0],
            fqdn=HOST,
            ip_address=ADDRESS,
            host_name=HOST,
            assigned_to=servicenow.field("u1", PERSON),
            serial_number="SN-SEEDED-4411",
            asset_tag="AT-SEEDED-4411",
            object_id=f"arn:aws:ec2:eu-west-1:{ACCOUNT}:instance/i-0abc12345def67890",
        ),
    }
    rows["cmdb_ci_server"] = rows["cmdb_ci_linux_server"] = [server]
    rows["u_tbm"] = [
        servicenow.row(
            sys_id="f1",
            u_fiscal_period="2026-11",
            u_currency_code="USD",
            u_actual_cost=str(COST),
            u_budget_cost=str(COST),
            u_dog_tag_apm="APM00012",
        )
    ]
    snow = servicenow.connector(servicenow.session(servicenow.FakeTableApi(rows)))
    nodes: List[ResourceNode] = snow.resource_tree_from(snow.fetch_data())
    return nodes


def lucid() -> List[ResourceNode]:
    fake = lucidchart.FakeLucid()
    fake.documents(
        lucidchart.document(
            lucidchart.DOC_A,
            title="Payments platform",
            owner={"id": 7, "type": "user", "name": PERSON, "email": EMAIL},
            creatorId=7,
            lastModifiedUserId=7,
        )
    )
    shapes = [
        lucidchart.shape(
            "s1",
            HOST,
            data={"ip": ADDRESS, "owner": PERSON, "contact": EMAIL, "account": ACCOUNT},
        ),
        lucidchart.shape("s2", f"Ledger database at {ADDRESS}"),
    ]
    fake.serve(
        lucidchart.DOC_A,
        lucidchart.contents(
            lucidchart.DOC_A,
            lucidchart.page(
                "p1",
                title="Production",
                shapes=shapes,
                lines=[
                    lucidchart.line("l1", "s1", "s2"),
                ],
            ),
        ),
    )
    nodes: List[ResourceNode] = lucidchart.connector(fake).fetch_resource_tree()
    return nodes


def databricks_workspace() -> List[ResourceNode]:
    fake = databricks.FakeDatabricks()
    fake.serve(
        databricks.CATALOGS,
        {
            "catalogs": [
                {
                    "name": "payments",
                    "catalog_type": "MANAGED_CATALOG",
                    "owner": EMAIL,
                    "comment": f"Loaded from {HOST} ({ADDRESS}) by {EMAIL}",
                    "created_by": EMAIL,
                    "storage_root": f"abfss://data@{HOST}/payments",
                    "properties": {"owner_name": PERSON, "tenant": TENANT},
                }
            ]
        },
    )
    fake.serve(
        databricks.SCHEMAS,
        {"schemas": [{"name": "ledger", "owner": PERSON, "comment": f"Ledger of {HOST}"}]},
    )
    fake.serve(
        databricks.WAREHOUSES,
        {
            "warehouses": [
                {
                    "id": "wh1",
                    "name": f"{PERSON}'s warehouse",
                    "creator_name": EMAIL,
                    "cluster_size": "Small",
                    "odbc_params": {"hostname": HOST},
                    "jdbc_url": f"jdbc:spark://{HOST}:443",
                    "state": "RUNNING",
                }
            ]
        },
    )
    fake.serve(
        databricks.CLUSTERS,
        {
            "clusters": [
                {
                    "cluster_id": "c1",
                    "cluster_name": HOST,
                    "creator_user_name": EMAIL,
                    "single_user_name": EMAIL,
                    "cluster_source": "UI",
                    "driver": {"private_ip": ADDRESS, "host_private_ip": ADDRESS},
                    "aws_attributes": {"instance_profile_arn": f"arn:aws:iam::{ACCOUNT}:x/y"},
                }
            ]
        },
    )
    fake.serve(
        databricks.JOBS,
        {
            "jobs": [
                {
                    "job_id": 7,
                    "creator_user_name": EMAIL,
                    "run_as_user_name": EMAIL,
                    "settings": {"name": f"Load from {HOST}", "tags": {"owner": PERSON}},
                }
            ]
        },
    )
    fake.serve(
        databricks.PIPELINES,
        {"statuses": [{"pipeline_id": "p1", "name": "ledger", "creator_user_name": EMAIL}]},
    )
    fake.serve(
        databricks.ENDPOINTS,
        {
            "endpoints": [
                {"name": "scoring", "creator": EMAIL, "tags": [{"key": "ip", "value": ADDRESS}]}
            ]
        },
    )
    nodes: List[ResourceNode] = databricks.connector(fake).fetch_resource_tree()
    return nodes


def jira_epics() -> List[ResourceNode]:
    fake = jira.FakeJira()
    person = {"displayName": PERSON, "emailAddress": EMAIL, "accountId": TENANT}
    fake.project_pages = [
        jira.project_page(
            jira.project(
                "PAY", "Payments", lead=person, description=f"Runs on {HOST}, account {ACCOUNT}"
            )
        )
    ]
    fake.epic_pages = [
        jira.epic_page(
            jira.epic(
                "PAY-1",
                f"Move {HOST} ({ADDRESS}) to the new network",
                labels=["apm10001"],
                assignee=person,
                reporter=person,
                creator=person,
                description=f"Ask {EMAIL}; account {ACCOUNT}",
            )
        )
    ]
    nodes: List[ResourceNode] = jira.connector(fake).fetch_resource_tree()
    return nodes


def terraform_cloud() -> List[ResourceNode]:
    estate = declared.live_estate()
    estate["/api/v2/organizations"][0]["attributes"]["email"] = EMAIL
    estate["/api/v2/organizations/acme/workspaces"] = [
        {
            **declared.workspace("ws-b", "payments-azure", ["dog-tag-apm10003"], 1),
        }
    ]
    estate["/api/v2/organizations/acme/workspaces"][0]["attributes"].update(
        {
            "description": f"State of {HOST} ({ADDRESS}) in account {ACCOUNT}, owned by {EMAIL}",
            "working-directory": f"/home/{EMAIL}/infra",
            "vcs-repo-identifier": "acme/payments-infra",
        }
    )
    estate["/api/v2/workspaces/ws-b/resources"] = [
        declared.resource(
            "wsr-2",
            f'module.sql.azurerm_mssql_server.this["{HOST}"]',
            "sql",
            "hashicorp/azurerm",
            "azurerm_mssql_server",
        )
    ]
    built, _ = declared.connector(estate)
    return built.fetch_resource_tree()


def architecture_repository() -> List[ResourceNode]:
    manifest: Dict[str, Any] = {
        "schemaVersion": 2,
        "components": [
            {
                "id": "payments",
                "name": "Payments Platform",
                "type": "Application",
                "description": f"Runs on {HOST} ({ADDRESS}), account {ACCOUNT}; owner {EMAIL}",
                "fields": {
                    "owner_email": EMAIL,
                    "Risk Owner": PERSON,
                    "fqdn": HOST,
                    "ip_address": ADDRESS,
                    "tbm_actual_cost": COST,
                },
            },
            {
                "id": "prod",
                "name": "Production",
                "type": "Env",
                "c4Level": "DeploymentNode",
            },
            {
                "id": "ledger-db",
                "name": HOST,
                "type": "Infra",
                "parentId": "prod",
                "c4Level": "InfrastructureNode",
                "runtime": {"provider": "azure", "resourceId": ARM},
                "relationships": [{"target": "payments", "typeId": "ref-consumes"}],
            },
            {"id": "jane", "name": PERSON, "type": "Person", "fields": {"owner_email": EMAIL}},
        ],
    }
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "architecture.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return ArchitectureAsCodeConnector(str(path), "ws-architecture").fetch_resource_tree()


def product_reference() -> List[ResourceNode]:
    Config.PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID = "ws-reference"
    Config.PRODUCT_REFERENCE_PATH = product_tests.EXAMPLES
    made = ProductReferenceConnector.create(
        FakeFlags(**{"connector.product_reference.enabled": True})
    )
    assert isinstance(made, ProductReferenceConnector)
    seeded = product_tests.bucket(
        HOST,
        owner_email=EMAIL,
        ip_address=ADDRESS,
        tags={"owner": PERSON, "account": ACCOUNT},
        **{product_tests.CAPABILITIES_FIELD: ["versioning"]},
    )
    made.observe("AWS", product_tests.stamped(seeded))
    return made.fetch_resource_tree()


def architecture_scorecard() -> List[ResourceNode]:
    Config.ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID = "ws-scorecards"
    made = ArchitectureScorecardConnector.create(
        FakeFlags(**{"connector.architecture_scorecard.enabled": True})
    )
    assert isinstance(made, ArchitectureScorecardConnector)
    made.take_trees(
        {
            "AWS": [
                scorecard_tests.resource(
                    HOST,
                    "AWS",
                    "AWS-EC2-Instance",
                    **scorecard_tests.cloud_finding_fields("Critical"),
                    owner_email=EMAIL,
                    ip_address=ADDRESS,
                    fqdn=HOST,
                    tbm_actual_cost=COST,
                    tags={"owner": PERSON, "tenant": TENANT},
                )
            ],
            "ServiceNow": [scorecard_tests.application_record("Payments")],
        }
    )
    return made.fetch_resource_tree()


Builder = Callable[[], List[ResourceNode]]
SEEDED: Mapping[str, Builder] = {
    "AWS resources": aws,
    "Azure resources": azure,
    "Google Cloud resources": gcp,
    "Oracle Cloud resources": oci,
    "GitHub": github,
    "Collibra": collibra,
    "IriusRisk": iriusrisk,
    "IriusRisk library": iriusrisk_library,
    "IBM B2Bi": b2bi,
    "ServiceNow CMDB": servicenow_cmdb,
    "Lucidchart": lucid,
    "Databricks": databricks_workspace,
    "Jira": jira_epics,
    "Terraform Cloud": terraform_cloud,
    "Architecture repository": architecture_repository,
    "Product reference": product_reference,
    "Architecture scorecard": architecture_scorecard,
}
