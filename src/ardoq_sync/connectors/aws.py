import json
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from ardoq_sync.architecture.c4 import MAX_RUNTIME_PROPERTY_CHARS
from ardoq_sync.architecture.product_capabilities import CAPABILITIES_FIELD
from ardoq_sync.aws_iam_attributes import RUNS_AS_ATTRIBUTE
from ardoq_sync.config import Config
from ardoq_sync.connectors import (
    active_placement,
    aws_iam_identity,
    cloud_network,
    cloud_network_aws,
    network_exposure,
)
from ardoq_sync.connectors.aws_connections import CLIENT_SETTINGS, FlowLogReader
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.estate_reads import CapabilityReads, CloudEstateReads
from ardoq_sync.connectors.managed_clusters import CONTROL_PLANE_FIELD, aws_control_plane
from ardoq_sync.connectors.network_exposure_sources import (
    AWS_EXPOSURE_DETAIL_TYPES,
    AWS_EXPOSURE_TYPES,
    aws_leaves,
)
from ardoq_sync.data_flows.observed import not_read
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD, stated_hosts
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.identity_attributes import NOT_REPORTED
from ardoq_sync.messaging.aws_types import (
    DETAIL_GONE_KEY,
    DETAIL_UNREAD_KEY,
    MAX_DETAIL_READS,
    MAX_PARENT_FAILURES,
    MAX_PARENTS,
    AwsMessagingTypes,
    ReadBudget,
    node_type,
)
from ardoq_sync.messaging.rules import default_rules as messaging_rules
from ardoq_sync.messaging.rules import kept_properties as messaging_kept
from ardoq_sync.messaging.rules import name_cut_inside_a_word as messaging_name_before
from ardoq_sync.messaging.rules import resource_name as messaging_name
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings import readers as findings_readers
from ardoq_sync.security_findings.attach import FindingsReader, findings_on, with_findings
from ardoq_sync.utils.dog_tag import normalize_tags, stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AWS,
    FF_CONNECTOR_AWS_IAM,
    FF_FEATURE_AWS_AI_DISCOVERY,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import sanitize_for_log

boto3 = optional("boto3")

DEFAULT_AWS_REGION = "us-east-1"
# Cloud Control's largest page (MaxResults); its default is smaller.
CLOUD_CONTROL_PAGE_SIZE = 100

TARGET_RESOURCE_TYPES = (
    "AWS::EC2::Instance",
    "AWS::S3::Bucket",
    "AWS::RDS::DBInstance",
    "AWS::Lambda::Function",
    "AWS::ECS::Cluster",
    "AWS::ECS::Service",
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::DynamoDB::Table",
    "AWS::SQS::Queue",
    "AWS::ECR::Repository",
)
# Names the cluster a database instance is a member of. Its backups, its standby
# and its protection from deletion are settings of the cluster, so the document
# of the instance cannot say one is off (ADR 0090).
CLUSTER_OF_DATABASE = "DBClusterIdentifier"
# Listed only with their feature flag on (ADR 0030): a type Cloud Control does not
# support in the region fails the whole AWS source.
AI_RESOURCE_TYPES = (
    "AWS::Bedrock::Agent",
    "AWS::Bedrock::Guardrail",
    "AWS::Bedrock::KnowledgeBase",
)
# Listed only with the Kubernetes cloud links on (ADR 0052): the managed cluster
# the nodes of a Kubernetes cluster belong to. The reader then needs
# eks:ListClusters and eks:DescribeCluster: they are a prerequisite of the flag.
# Without them Cloud Control answers AccessDeniedException, as seen live, and
# the source fails as for any type it cannot list, since clusters that were not
# read would otherwise pass for clusters that were deleted.
MANAGED_KUBERNETES_TYPES = ("AWS::EKS::Cluster",)
# Bedrock, RDS, ECS services and load balancers name a resource's ARN after the
# resource. It is kept under Arn as well, where runtime links, drift, identity
# matching and cost allocation read it.
ARN_PROPERTIES = (
    "Arn",
    "AgentArn",
    "GuardrailArn",
    "KnowledgeBaseArn",
    "DBInstanceArn",
    "ServiceArn",
    "LoadBalancerArn",
)
# Cloud Control lists these types by the properties that identify them: a bucket,
# a table and a repository by name alone, a queue by its URL, a load balancer by
# its ARN, a function and a guardrail without their tags. Each resource of them is
# read again by identifier, for the tags, the ARN and the configuration the list
# leaves out. The Bedrock types are few, and all three are read.
DETAIL_READ_TYPES = frozenset(
    {
        "AWS::S3::Bucket",
        "AWS::Lambda::Function",
        "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "AWS::DynamoDB::Table",
        "AWS::SQS::Queue",
        "AWS::ECR::Repository",
        *AI_RESOURCE_TYPES,
        # A cluster's endpoint is not in its listing (ADR 0052).
        *MANAGED_KUBERNETES_TYPES,
    }
)
# With the IAM source on, each instance says the instance profile it runs as
# (ADR 0054). Cloud Control's listing is not known to return it, and its read
# of one instance needs eight permissions of EC2 and Systems Manager and one
# request an instance. EC2's own DescribeInstances names every instance's
# profile a page of a thousand at a time, with the one permission the listing
# already needs. An instance it does not answer for keeps the properties it
# was listed with and says its identity is not reported: a role is then never
# said to run nothing.
INSTANCE_TYPE = "AWS::EC2::Instance"
INSTANCE_RESOURCE_TYPE = "AWS-EC2-Instance"
# Where a listed instance holds the profile DescribeInstances named, beside
# its properties and not among them, so that they stay as Cloud Control gave them.
RUNS_AS_KEY = "RunsAs"
# DescribeInstances' largest page (MaxResults), and the pages read of one
# region: an instance beyond them says its identity is not reported.
INSTANCE_PAGE_SIZE = 1000
MAX_INSTANCE_PAGES = 100
# What a client this module gives explicit bounds waits for, and how often it
# asks again: the EC2 client above, and the IAM source's clients. The Cloud
# Control clients keep the SDK's own bounds: a minute to connect, a minute to
# read and five attempts in its legacy retry mode.
CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 60
MAX_ATTEMPTS = 4
RETRY_MODE = "standard"
# The properties a resource's display name is read from, in order. A queue's
# identifier is its URL and a service's is its ARN with its cluster, so each is
# named by its own name property; a type with none is named by its identifier.
NAME_PROPERTIES = ("Name", "InstanceId", "QueueName", "ServiceName")
# Reads of one type in flight at once; the SDK retries a throttled one.
DETAIL_READ_WORKERS = 4
# What Cloud Control answers for a resource deleted since it was listed.
RESOURCE_NOT_FOUND = "ResourceNotFoundException"
# What it answers for a type the role may not list or the region does not have.
# A type listed only to judge exposure is then left out, and what it would have
# said is unknown; any other failure fails the source as for every type (ADR 0049).
TYPE_NOT_READABLE = frozenset(
    {"AccessDeniedException", "UnsupportedActionException", "TypeNotFoundException"}
)
# A permission the type's own service refuses comes back from Cloud Control as
# this code, with the service's words in the message.
HANDLER_FAILED = "GeneralServiceException"
NOT_AUTHORIZED = "is not authorized to perform"
CLOUDFORMATION_STACK_TAG = "aws:cloudformation:stack-name"
CLOUDFORMATION_STACK_TYPE = "AWS-CloudFormation-Stack"

# Set on a resource read from a region other than the primary one.
REGION_KEY = "Region"
# A bucket's name is unique across every account and region of its partition, so a
# bucket two regions list is one bucket. Every other listed type is named within its
# region: the same name listed by two regions is two resources.
ACCOUNT_WIDE_TYPES = frozenset({"AWS::S3::Bucket"})

DEPTH_ACCOUNT = 0
DEPTH_TYPE = 1
DEPTH_RESOURCE = 2


# What reads a resource's properties once its node is built: drift compares the
# scalar properties a runtime binding declares, resiliency reads MultiAZ,
# StorageEncrypted and BackupRetentionPeriod, and runtime binding reads Arn. Nested
# documents (policies, configurations) and long text can be megabytes per resource
# and can match no expectation, so they are not kept on the node.
_ALWAYS_KEPT_PROPERTIES = frozenset(ARN_PROPERTIES)


def with_arn(properties: Dict[str, Any]) -> Dict[str, Any]:
    """``properties`` with the resource's ARN under ``Arn`` when only a property
    named after the resource holds it."""
    if isinstance(properties.get("Arn"), str) and properties["Arn"]:
        return properties
    for name in ARN_PROPERTIES[1:]:
        arn = properties.get(name)
        if isinstance(arn, str) and arn.lower().startswith("arn:aws"):
            return {**properties, "Arn": arn}
    return properties


def comparable_properties(properties: Mapping[str, Any]) -> Dict[str, Any]:
    """The properties a binding could expect, and those named above."""
    return {
        key: value
        for key, value in properties.items()
        if key in _ALWAYS_KEPT_PROPERTIES
        or value is None
        or isinstance(value, (bool, int, float))
        or (isinstance(value, str) and len(value) <= MAX_RUNTIME_PROPERTY_CHARS)
    }


def client_settings() -> Dict[str, Any]:
    """Explicit timeouts and bounded retries, as the arguments of the SDK's
    ``Config``."""
    return {
        "connect_timeout": CONNECT_TIMEOUT_SECONDS,
        "read_timeout": READ_TIMEOUT_SECONDS,
        "retries": {"max_attempts": MAX_ATTEMPTS, "mode": RETRY_MODE},
    }


def sdk_session(active: EngineSettings) -> Optional[Tuple[Any, str]]:
    """The SDK session every AWS source signs in with, and its region: the
    configured access key, in ``AWS_REGION`` or the default region. None when the
    SDK is not installed or no key is configured."""
    access_key = active.get("AWS_ACCESS_KEY_ID")
    secret_key = active.get("AWS_SECRET_ACCESS_KEY")
    if boto3 is None or not access_key or not secret_key:
        return None
    region = active.get("AWS_REGION", DEFAULT_AWS_REGION) or DEFAULT_AWS_REGION
    session = boto3.Session(
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
    )
    return session, region


def error_code(error: BaseException) -> str:
    """The AWS error code of an SDK client error; "" for any other exception."""
    response: object = getattr(error, "response", None)
    details = response.get("Error") if is_json_object(response) else None
    code = details.get("Code") if is_json_object(details) else None
    return code if isinstance(code, str) else ""


def _not_readable(error: BaseException) -> bool:
    """Whether ``error`` says the type cannot be listed at all, by this role or in
    this region, and not that this one listing failed."""
    code = error_code(error)
    return code in TYPE_NOT_READABLE or (code == HANDLER_FAILED and NOT_AUTHORIZED in str(error))


def _page_profiles(page: object) -> Dict[str, str]:
    """The instance profile of each instance on one page of DescribeInstances,
    by the instance's ID: the profile's ARN, empty for an instance without one."""
    profiles: Dict[str, str] = {}
    reservations: object = page.get("Reservations") if is_json_object(page) else None
    for reservation in reservations if is_json_array(reservations) else ():
        instances: object = reservation.get("Instances") if is_json_object(reservation) else None
        for instance in instances if is_json_array(instances) else ():
            identifier: object = instance.get("InstanceId") if is_json_object(instance) else None
            if not is_json_object(instance) or not isinstance(identifier, str):
                continue
            if "IamInstanceProfile" not in instance:
                profiles[identifier] = ""
                continue
            profile: object = instance["IamInstanceProfile"]
            named: object = profile.get("Arn") if is_json_object(profile) else None
            # A profile that names no ARN is one that could not be read.
            profiles[identifier] = (
                aws_iam_identity.runs_as(INSTANCE_RESOURCE_TYPE, {"IamInstanceProfile": named})
                or NOT_REPORTED
            )
    return profiles


def instance_runs_as(resource: Mapping[str, Any]) -> str:
    """What a listed instance runs as: the profile EC2 named for it, empty when
    EC2 says it has none; else the profile its listed properties name; else
    ``Not reported``, since nothing then says it has none."""
    read: object = resource.get(RUNS_AS_KEY)
    if isinstance(read, str):
        return read
    properties: object = resource.get("Properties")
    held = properties if is_json_object(properties) else {}
    return aws_iam_identity.runs_as(INSTANCE_RESOURCE_TYPE, held) or NOT_REPORTED


class AWSConnector(CloudEstateReads, CapabilityReads, FindingsReader):
    """Connector for AWS resources via the Cloud Control API."""

    # Bounds each type's listing against a paginator that never ends.
    MAX_PAGES_PER_TYPE = 1000

    def __init__(
        self,
        client: Any,
        region: str,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        additional_clients: Optional[Mapping[str, Any]] = None,
    ) -> None:
        super().__init__(source_name="AWS", flags=flags, settings=settings)
        self.client = client
        self.region = region
        # The regions read beside the primary one, each through a client of its own
        # (AWS_ADDITIONAL_REGIONS, ADR 0033). Empty, the connector reads one region.
        self._additional_clients: Dict[str, Any] = {
            name: extra for name, extra in (additional_clients or {}).items() if name != region
        }
        # EC2's own client of each region read, built only with the IAM source
        # on: it names the instance profile each instance runs as (ADR 0054).
        self.instance_clients: Dict[str, Any] = {}
        # The clients the network model reads each region through, by region and
        # service, built only with its flag on (ADR 0060); and what the last
        # fetch could not read of each region's network, for its tree.
        self.network_clients: Dict[str, Dict[str, Any]] = {}
        self._network_gaps: Dict[str, cloud_network_aws.Gaps] = {}
        # What asks each region's flow logs for connections, built only with its
        # flag on and a log group named (ADR 0080).
        self.flow_log_readers: Dict[str, FlowLogReader] = {}
        # The types listed for the messaging internals, with their flag on (ADR 0062).
        self._messaging: Optional[AwsMessagingTypes] = None
        # By messaging type, the regions it could not be listed in this run.
        self._messaging_unread: Dict[str, Set[str]] = {}
        # Whether the last tree holds a resource the product reference library
        # describes whose own read answered with no document (ADR 0050).
        self.capabilities_unread = False

    def unloaded_inputs(self) -> Tuple[str, ...]:
        unread = (CAPABILITIES_FIELD,) if self.capabilities_unread else ()
        return (*super().unloaded_inputs(), *unread)

    def close(self) -> None:
        try:
            for client in (
                self.client,
                *self._additional_clients.values(),
                *self.instance_clients.values(),
                *(c for held in self.network_clients.values() for c in held.values()),
                *self.flow_log_readers.values(),
            ):
                close_client = getattr(client, "close", None)
                if callable(close_client):
                    close_client()
        finally:
            super().close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_AWS, default=False):
            return None
        if not active.aws_ardoq_workspace_id:
            return None
        if boto3 is None:
            logging.getLogger(f"{__name__}.AWSConnector").warning(
                "The AWS connector is on but boto3 is not installed - skipping."
            )
            return None
        signed_in = sdk_session(active)
        if signed_in is None:
            return None
        boto_session, region = signed_in
        connector = cls(
            boto_session.client("cloudcontrol"),
            region,
            flags=flags,
            settings=settings,
            additional_clients={
                name: boto_session.client("cloudcontrol", region_name=name)
                for name in active.aws_additional_regions
                if name != region
            },
        )
        if connector.identities_on():
            config = boto3.session.Config(**client_settings())
            connector.instance_clients = {
                name: boto_session.client("ec2", region_name=name, config=config)
                for name in dict.fromkeys((region, *active.aws_additional_regions))
            }
        if connector.network_on():
            config = boto3.session.Config(**client_settings())
            connector.network_clients = {
                name: {
                    service: boto_session.client(service, region_name=name, config=config)
                    for service in cloud_network_aws.SERVICES
                }
                for name in dict.fromkeys((region, *active.aws_additional_regions))
            }
        if connector.connections_on():
            connector._name_flow_logs(boto_session, active)
        if findings_on(flags):
            # Security Hub answers for one region, as Cloud Control does (ADR 0048).
            connector.security_findings_client = {
                name: boto_session.client("securityhub", region_name=name)
                for name in dict.fromkeys((region, *active.aws_additional_regions))
            }
        return connector

    def _name_flow_logs(self, boto_session: Any, active: EngineSettings) -> None:
        """Builds the reader of each region a log group is named in (ADR 0080). A
        group of a region this source does not read has no instance to say
        anything of, and is left out with a warning."""
        groups: Dict[str, List[str]] = {}
        read = {self.region, *self._additional_clients}
        for group in active.aws_flow_log_groups:
            region = group.region or self.region
            if region in read:
                groups.setdefault(region, []).append(group.name)
            else:
                self._log.warning(
                    "A flow log group of %s is not read: the AWS source does not read the region.",
                    sanitize_for_log(region),
                )
        if not groups:
            self._log.warning(
                "Observed connections are on and no flow log group is named in a region the AWS "
                "source reads: none is read for AWS."
            )
            return
        config = boto3.session.Config(**CLIENT_SETTINGS)
        self.flow_log_readers = {
            region: FlowLogReader(
                boto_session.client("logs", region_name=region, config=config),
                boto_session.client("ec2", region_name=region, config=config),
                names,
                active.cloud_connections_window_hours,
            )
            for region, names in groups.items()
        }

    def _stamp_connections(self, nodes: List[ResourceNode]) -> None:
        """Gives each EC2 instance what the flow logs of its region show it
        called (ADR 0080). One of a region no log group is named for says so."""
        if not self.flow_log_readers:
            return
        by_region: Dict[str, Dict[str, ResourceNode]] = {}
        for node in nodes:
            instance: object = node.extra_fields.get("identifier")
            # The group of the instances of an account has their type and no ID.
            if node.resource_type == INSTANCE_RESOURCE_TYPE and isinstance(instance, str):
                region = str(node.extra_fields.get("region") or "")
                by_region.setdefault(region, {})[instance] = node
        for region, instances in by_region.items():
            reader = self.flow_log_readers.get(region)
            if reader is None:
                for node in instances.values():
                    node.extra_fields.update(
                        not_read(
                            self.settings.cloud_connections_window_hours,
                            "no flow log group is named for the region",
                        )
                    )
                continue
            fields = reader.fields({instance: node.id for instance, node in instances.items()})
            for node in instances.values():
                node.extra_fields.update(fields.get(node.id, {}))

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.aws_ardoq_workspace_id or ""

    def resource_types(self) -> Tuple[str, ...]:
        """The types listed this run: the AI types and the managed Kubernetes
        clusters only with their flags on."""
        ai_on = self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_AWS_AI_DISCOVERY, default=False)
        )
        # A cluster names the role it runs as, so the IAM source needs the
        # clusters as the Kubernetes links do (ADR 0052, ADR 0054).
        clusters_on = self._flags is not None and (
            bool(self._flags.is_enabled(FF_FEATURE_KUBERNETES_CLOUD_LINKS, default=False))
            or self.identities_on()
        )
        return (
            *TARGET_RESOURCE_TYPES,
            *(AI_RESOURCE_TYPES if ai_on else ()),
            *(MANAGED_KUBERNETES_TYPES if clusters_on else ()),
            *(AWS_EXPOSURE_TYPES if self.exposure_on() else ()),
            *(self.messaging_types().listed if self.messaging_on() else ()),
        )

    def messaging_types(self) -> AwsMessagingTypes:
        """The types the messaging internals add to the listing (ADR 0062)."""
        if self._messaging is None:
            self._messaging = AwsMessagingTypes(messaging_rules(), TARGET_RESOURCE_TYPES)
        return self._messaging

    def identities_on(self) -> bool:
        """Whether the IAM source reads this account, so that a resource names
        the identity it runs as (ADR 0054): its flag is on and the workspace of
        the identities is set, which is when that source is made. The flag
        alone, with no workspace, leaves this tree as it is without it."""
        return (
            self._flags is not None
            and bool(self._flags.is_enabled(FF_CONNECTOR_AWS_IAM, default=False))
            and bool(self.settings.identity_ardoq_workspace_id)
        )

    def _reads_details(self, type_name: str) -> bool:
        """Whether each resource of a type is read again by its identifier: also
        one the product reference library describes, whose listing may leave out
        the property a capability is shown by (ADR 0090)."""
        return (
            type_name in DETAIL_READ_TYPES
            or type_name in AWS_EXPOSURE_DETAIL_TYPES
            or (self.messaging_on() and type_name in self.messaging_types().all)
            or self.capability_library().defined(self.source_name, node_type(type_name)) is not None
        )

    def fetch_data(self) -> List[Dict[str, Any]]:
        # No name an earlier read said a release cut inside a word (ADR 0068).
        self._state(former_names={})
        if self.client is None:
            self._log.warning("AWS client not available - skipping AWS fetch.")
            return []

        self._messaging_unread = {}
        results = self._fetch_region(self.client, self.region or "global")
        # A bucket more than one region lists is read once, under the first that
        # listed it: else it would be active in each.
        seen = {self._listed(item) for item in results}
        repeated = 0
        for region, client in self._additional_clients.items():
            # A region that cannot be read fails the source, as a type does.
            for item in self._fetch_region(client, region):
                key = self._listed(item)
                if key is not None and key in seen:
                    repeated += 1
                    continue
                seen.add(key)
                results.append({**item, REGION_KEY: region})
        if repeated:
            self._log.info("Skipped %d AWS buckets an earlier region listed.", repeated)
        if self.identities_on():
            self._name_instance_profiles(results)
        if self.network_on():
            self._add_network(results)
        if self.messaging_on():
            self._name_messaging_unread()
        self._log.info("Fetched %d AWS resources.", len(results))
        return results

    def _name_messaging_unread(self) -> None:
        """Names on each region's root the messaging types that region could not
        list (ADR 0062), beside what the network model names there. A kind that
        was not listed is not gone, but only in the region it was not listed
        in: a refusal in one region holds back no deletion in another, and the
        channels of another are judged. Every region read is named, one that
        listed every type with none."""
        primary = self.region or "global"
        by_root: Dict[str, FrozenSet[str]] = (
            dict(self.read_report().unread_resource_types_by_root) if self.network_on() else {}
        )
        for region in dict.fromkeys((primary, *self._additional_clients)):
            root = f"aws-{region}"
            unread = frozenset(
                kind for kind, regions in self._messaging_unread.items() if region in regions
            )
            by_root[root] = by_root.get(root, frozenset[str]()) | unread
        self._state(unread_resource_types_by_root=by_root)

    def _add_network(self, results: List[Dict[str, Any]]) -> None:
        """Adds each region's network to ``results`` (ADR 0060). What is not of
        a region is read with the primary one, once. A listing the role may not
        make is said to be unread on the region's root; any other failure fails
        the source, as a type that cannot be listed does."""
        self._network_gaps = {}
        primary = self.region or "global"
        for region in dict.fromkeys((primary, *self._additional_clients)):
            reader = cloud_network_aws.NetworkReader(
                self.network_clients.get(region, {}), account_wide=region == primary
            )
            try:
                records, gaps = reader.read()
            except Exception as e:
                # By its code or its class alone: an AWS message can name the caller.
                reason = sanitize_for_log(cloud_network_aws.error_code(e) or type(e).__name__)
                self._log.error("Network read failed in %s: %s", sanitize_for_log(region), reason)
                # And without the SDK's error behind it, whose text a traceback prints.
                raise APIError(
                    f"AWS Fetch Failed for the network of {sanitize_for_log(region)}: {reason}"
                ) from None
            self._network_gaps[region] = gaps
            if region != primary:
                records = [{**record, REGION_KEY: region} for record in records]
            cloud_network_aws.merge_records(results, records, REGION_KEY)
        # A component of a type that was not listed whole is not gone: the
        # aligner spares what Ardoq holds of it (the types as the nodes name
        # them). Said of each region's tree alone: a listing refused in one
        # region says nothing of what another region listed whole. Every
        # region read is named, one listed whole with no type, so the run
        # keeps the record of the Bronze copy that a later gap is judged by.
        # What is not of a region and was refused was listed for none.
        nowhere = cloud_network_aws.ACCOUNT_WIDE_TYPES.intersection(
            self._network_gaps[primary].types
        )
        self._state(
            unread_resource_types_by_root={
                f"aws-{region}": frozenset(
                    type_name.replace("::", "-") for type_name in nowhere.union(gaps.types)
                )
                for region, gaps in self._network_gaps.items()
            },
        )

    @staticmethod
    def _listed(item: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
        """A listed resource's type and identifier when its type is named across
        regions; None for any other, and for one without an identifier, which is
        never placed in a tree."""
        identifier = item.get("Identifier")
        type_name = item.get("TypeName")
        if type_name not in ACCOUNT_WIDE_TYPES:
            return None
        if not isinstance(identifier, str) or not identifier.strip():
            return None
        return str(type_name), identifier

    def _fetch_region(self, client: Any, region: str) -> List[Dict[str, Any]]:
        """Every listed type of ``region``, which ``client`` answers for."""
        results: List[Dict[str, Any]] = []
        messaging = self.messaging_types().all if self.messaging_on() else frozenset[str]()
        budget = ReadBudget(MAX_DETAIL_READS)
        for type_name in self.resource_types():
            try:
                listed = self._list_type(client, type_name)
                if type_name in messaging:
                    listed = self.messaging_types().identified(type_name, listed)
                    listed = self._within_budget(type_name, region, listed, budget)
                if self._reads_details(type_name):
                    listed = self._with_details(client, type_name, listed)
                results.extend(listed)
            except APIError as e:
                if type_name not in messaging:
                    raise
                self._messaging_not_read(type_name, region, e)
            except Exception as e:
                if type_name in messaging:
                    self._messaging_not_read(type_name, region, e)
                    continue
                if type_name in AWS_EXPOSURE_TYPES and _not_readable(e):
                    self._log.warning(
                        "Network exposure: %s is not reported: %s",
                        sanitize_for_log(type_name, 120),
                        sanitize_for_log(e),
                    )
                    continue
                # A missing type would read as resources deleted, so the source fails
                # rather than returning a partial inventory.
                self._log.error(
                    "Fetch failed for type '%s': %s",
                    sanitize_for_log(type_name, 120),
                    sanitize_for_log(e),
                )
                raise APIError(
                    f"AWS Fetch Failed for {sanitize_for_log(type_name, 120)}: "
                    f"{sanitize_for_log(e)}"
                ) from e
        if messaging:
            results.extend(self._fetch_nested_messaging(client, region, results, budget))
        return results

    def _messaging_not_read(self, type_name: str, region: str, error: BaseException) -> None:
        """A messaging type that could not be listed is left out and named as
        unread in its region, whatever the failure: the flag never costs the
        source its inventory, and what the type would have said is not reported
        (ADR 0062). The SDK's code alone is logged: its message names the caller
        and the account."""
        self._messaging_partly_read(
            type_name, region, str(error_code(error) or type(error).__name__)
        )

    def _messaging_partly_read(self, type_name: str, region: str, why: str) -> None:
        """Names a messaging type as unread in ``region``, once, with why."""
        regions = self._messaging_unread.setdefault(node_type(type_name), set())
        if region in regions:
            return
        regions.add(region)
        self._log.warning(
            "Messaging: %s is not reported in %s: %s",
            sanitize_for_log(type_name, 120),
            sanitize_for_log(region, 64),
            sanitize_for_log(why),
        )

    def _unread_in(self, type_name: str, region: str) -> bool:
        return region in self._messaging_unread.get(node_type(type_name), ())

    def _within_budget(
        self, type_name: str, region: str, listed: List[Dict[str, Any]], budget: ReadBudget
    ) -> List[Dict[str, Any]]:
        """``listed`` cut to the reads the region has left: each resource of a
        messaging type costs one. A type that is cut is named as unread, so what
        was left out is neither taken for deleted nor said to have no consumer."""
        allowed = budget.take(len(listed))
        if allowed < len(listed):
            self._messaging_partly_read(
                type_name, region, f"more than {MAX_DETAIL_READS} messaging resources to read"
            )
        return listed[:allowed]

    def _fetch_nested_messaging(
        self, client: Any, region: str, results: List[Dict[str, Any]], budget: ReadBudget
    ) -> List[Dict[str, Any]]:
        """The types Cloud Control lists only under a resource of another type: a
        stream's registered consumers, a cluster's topics. One listing for each
        resource above them, in the order the rules name the types. A resource
        that does not answer leaves the type unread in the region and the next
        is asked; after a few that do not, no more are. So does one kept as
        listed without the property its listing is asked by."""
        found: List[Dict[str, Any]] = []
        for type_name, list_by in self.messaging_types().nested:
            if any(self._unread_in(parent, region) for parent in list_by.parents):
                # What holds them was not listed, so neither can they be.
                self._messaging_unread.setdefault(node_type(type_name), set()).add(region)
                continue
            parents = AwsMessagingTypes.models(list_by, [*results, *found])
            if parents.cut:
                self._messaging_partly_read(
                    type_name, region, f"more than {MAX_PARENTS} resources hold it"
                )
            if parents.unnamed:
                # A resource above it kept as listed, without its own read,
                # holds what cannot be asked for: none of it is gone.
                self._messaging_partly_read(
                    type_name,
                    region,
                    f"{parents.unnamed} resource(s) holding it were read without what lists it",
                )
            failures = 0
            for model in parents.models:
                if failures >= MAX_PARENT_FAILURES:
                    break
                if budget.left <= 0:
                    # No read is left for what a listing would return.
                    self._messaging_partly_read(
                        type_name,
                        region,
                        f"more than {MAX_DETAIL_READS} messaging resources to read",
                    )
                    break
                try:
                    listed = self._list_type(client, type_name, model)
                    listed = self._within_budget(type_name, region, listed, budget)
                    found.extend(self._with_details(client, type_name, listed))
                except Exception as e:
                    failures += 1
                    self._messaging_not_read(type_name, region, e)
        return found

    def _name_instance_profiles(self, results: List[Dict[str, Any]]) -> None:
        """Gives each listed instance, under ``RUNS_AS_KEY``, the instance
        profile EC2 names for it; empty for an instance that has none. An
        instance EC2 did not answer for is left without the key, and one
        warning counts those that then name no identity at all."""
        by_region: Dict[str, List[Dict[str, Any]]] = {}
        for item in results:
            if item.get("TypeName") == INSTANCE_TYPE:
                by_region.setdefault(str(item.get(REGION_KEY) or self.region), []).append(item)
        unreported = 0
        for region, instances in by_region.items():
            profiles = self._instance_profiles(region)
            for item in instances:
                identifier = item.get("Identifier")
                if isinstance(identifier, str) and identifier in profiles:
                    item[RUNS_AS_KEY] = profiles[identifier]
                unreported += instance_runs_as(item) == NOT_REPORTED
        if unreported:
            self._log.warning(
                "The instance profile of %d AWS EC2 instance(s) was not read: the identity "
                "each runs as is not reported, and no IAM role's links are removed this run.",
                unreported,
            )

    def _instance_profiles(self, region: str) -> Dict[str, str]:
        """The instance profile of each instance of ``region``, by the
        instance's ID, as EC2's DescribeInstances names it; empty for an
        instance with none. A read that fails, or has more pages than are
        read, answers for the instances it returned and no other: it never
        fails the source, whose inventory does not depend on it."""
        client = self.instance_clients.get(region)
        profiles: Dict[str, str] = {}
        if client is None:
            return profiles
        try:
            pages = client.get_paginator("describe_instances").paginate(
                PaginationConfig={"PageSize": INSTANCE_PAGE_SIZE}
            )
            for page_count, page in enumerate(pages, 1):
                if page_count > MAX_INSTANCE_PAGES:
                    self._log.warning(
                        "More than %d pages of EC2 instances in %s: the rest are not read.",
                        MAX_INSTANCE_PAGES,
                        sanitize_for_log(region),
                    )
                    break
                profiles.update(_page_profiles(page))
        except Exception as e:
            # The SDK's code alone: its message names the caller and the account.
            self._log.warning(
                "EC2 instance profiles could not be read in %s: %s",
                sanitize_for_log(region),
                sanitize_for_log(error_code(e) or type(e).__name__),
            )
        return profiles

    def _list_type(
        self, client: Any, type_name: str, model: Optional[Mapping[str, str]] = None
    ) -> List[Dict[str, Any]]:
        """Every resource of ``type_name`` as Cloud Control lists it; with
        ``model``, those under the resource the model names."""
        results: List[Dict[str, Any]] = []
        paginator = client.get_paginator("list_resources")
        scope: Dict[str, Any] = {"ResourceModel": json.dumps(dict(model))} if model else {}
        pages = paginator.paginate(
            TypeName=type_name, PaginationConfig={"PageSize": CLOUD_CONTROL_PAGE_SIZE}, **scope
        )
        for page_count, page in enumerate(pages, 1):
            if page_count > self.MAX_PAGES_PER_TYPE:
                self._log.error(
                    "More than %d pages of %s.",
                    self.MAX_PAGES_PER_TYPE,
                    sanitize_for_log(type_name, 120),
                )
                raise APIError(
                    f"AWS Fetch Failed: more than {self.MAX_PAGES_PER_TYPE} pages of "
                    f"{sanitize_for_log(type_name, 120)}."
                )
            for resource in page.get("ResourceDescriptions", []):
                # Copied rather than mutated: the caller's page payload stays
                # untouched, so re-reading a page stays idempotent. Cloud Control
                # gives the type once per page, not per resource; without it every
                # resource would be untyped.
                results.append(
                    {
                        **resource,
                        "TypeName": resource.get("TypeName") or page.get("TypeName") or type_name,
                        "Properties": with_arn(self._properties(resource, type_name)),
                    }
                )
        return results

    def _properties(self, description: Mapping[str, Any], type_name: str) -> Dict[str, Any]:
        """The Properties document of a resource description, which Cloud Control
        returns as JSON text."""
        try:
            properties: object = json.loads(description.get("Properties") or "{}")
        except (json.JSONDecodeError, TypeError):
            # Kept without properties: a dropped resource would read as deleted.
            self._log.warning(
                "Keeping %s resource with unparseable Properties without them.",
                sanitize_for_log(type_name, 120),
            )
            return {}
        return dict(properties) if is_json_object(properties) else {}

    def _with_details(
        self, client: Any, type_name: str, listed: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """``listed`` in its order, each resource with the properties its own read
        returns. A read that fails fails the type, as its listing does."""
        if not listed:
            return listed

        def read(resource: Dict[str, Any]) -> Dict[str, Any]:
            return self._detailed(client, type_name, resource)

        with ThreadPoolExecutor(max_workers=DETAIL_READ_WORKERS) as pool:
            return list(pool.map(read, listed))

    def _detailed(self, client: Any, type_name: str, resource: Dict[str, Any]) -> Dict[str, Any]:
        """``resource`` with the properties Cloud Control returns for it by
        identifier laid over the listed ones."""
        identifier = resource.get("Identifier")
        if not isinstance(identifier, str) or not identifier.strip():
            return resource
        try:
            response: object = client.get_resource(TypeName=type_name, Identifier=identifier)
        except Exception as e:
            if error_code(e) == RESOURCE_NOT_FOUND:
                # Deleted since the list: kept as listed, and gone from the next run.
                return {**resource, DETAIL_UNREAD_KEY: True, DETAIL_GONE_KEY: True}
            raise
        description = response.get("ResourceDescription") if is_json_object(response) else None
        if not is_json_object(description):
            return {**resource, DETAIL_UNREAD_KEY: True}
        read = self._properties(description, type_name)
        if not read:
            # Kept as listed, and said to be unread: its document was not.
            return {**resource, DETAIL_UNREAD_KEY: True}
        return {**resource, "Properties": with_arn({**resource["Properties"], **read})}

    @staticmethod
    def _vpc_id(properties: Dict[str, Any]) -> str:
        """The VPC when Cloud Control returns it: top-level for EC2, under VpcConfig
        for Lambda. List responses often omit it, so an empty value means unknown."""
        vpc_id = properties.get("VpcId")
        vpc_config = properties.get("VpcConfig")
        if not vpc_id and is_json_object(vpc_config):
            vpc_id = vpc_config.get("VpcId")
        return str(vpc_id) if isinstance(vpc_id, str) else ""

    @staticmethod
    def _display_name(properties: Mapping[str, Any], identifier: str) -> str:
        """The first name property the resource holds, else its identifier."""
        for name in NAME_PROPERTIES:
            value = properties.get(name)
            if value:
                return str(value)
        return identifier

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """
        Builds a three-tier tree from Cloud Control data:
        AWS account/region (root) -> resource type -> resource.
        """
        self.capabilities_unread = False
        if not data:
            # Nothing is asked of the findings service for an empty tree.
            self.findings_read_failed = False
            return []
        primary = self.region or "global"
        by_region: Dict[str, List[Dict[str, Any]]] = {}
        for resource in data:
            by_region.setdefault(str(resource.get(REGION_KEY) or primary), []).append(resource)
        placement = self.placement_on()
        nodes: List[ResourceNode] = []
        # By node ID, the name a release that cut inside a word gave a
        # messaging resource whose name differs now (ADR 0068).
        former: Dict[str, str] = {}
        for region, resources in by_region.items():
            nodes.extend(self._region_tree(region, resources, placement, former))
        self._state_more_former_names(former)
        self.own_network_references()
        self._stamp_connections(nodes)
        # Every region's hub is asked; one without a hub leaves the read partial
        # (ADR 0048, second note).
        hubs = findings_readers.AwsHubs(self.security_findings_client)
        return with_findings(
            "aws",
            nodes,
            self._flags,
            self._log,
            hubs.records,
            reader=self,
            state_former_names=self._state_more_former_names,
            resources_before=self.read_report().former_names,
            read_regions=hubs.heard,
        )

    def _region_tree(
        self, region: str, data: List[Dict[str, Any]], placement: bool, former: Dict[str, str]
    ) -> List[ResourceNode]:
        """One region's tree, under its own root ``aws-<region>``. ``former`` is
        given the former name of each node whose name is cut otherwise now."""
        root_id = f"aws-{region}"
        library = self.capability_library()
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=root_id,
                name=f"AWS ({region})",
                depth=DEPTH_ACCOUNT,
                source=self.source_name,
                description=f"AWS Account, region: {region}",
                resource_type="AWSAccount",
            )
        ]
        seen_types: Dict[str, str] = {}
        seen_stacks: Set[str] = set()
        skipped = 0
        exposure = network_exposure.Assessment(self.exposure_on())
        # Cloud Control lists no Classic Load Balancer, and an accelerator or a
        # distribution is not of this region: an entry point nobody listed may
        # front any resource, so none is closed for want of a public address.
        exposure.entry_points_unread()
        network = self.network_model()
        gaps = self._network_gaps.get(region)
        for what in gaps.unread if gaps else ():
            network.unread(what, gaps.between if gaps else ())
        for what in gaps.truncated if gaps else ():
            network.truncated(what, gaps.between if gaps else ())
        # With the IAM source on, a resource names the identity it runs as (ADR 0054).
        identities = self.identities_on()
        messaging = messaging_rules() if self.messaging_on() else None
        replicas = (
            active_placement.aws_replicas(r.get("Properties") or {} for r in data)
            if placement
            else frozenset[str]()
        )

        for resource in data:
            identifier = resource.get("Identifier")
            if not isinstance(identifier, str) or not identifier.strip():
                # A node ID made up for it would collide with every other such resource.
                skipped += 1
                continue
            rtype = str(resource.get("TypeName") or "AWS::Unknown").replace("::", "-")
            if rtype not in seen_types:
                type_node_id = f"{root_id}#{rtype}"
                seen_types[rtype] = type_node_id
                nodes.append(
                    ResourceNode(
                        id=type_node_id,
                        name=rtype,
                        depth=DEPTH_TYPE,
                        source=self.source_name,
                        parent_id=root_id,
                        description=f"AWS resource type: {rtype}",
                        resource_type=rtype,
                    )
                )

            props: Dict[str, Any] = resource.get("Properties") or {}
            tags = normalize_tags(props.get("Tags"))
            stack = tags.get(CLOUDFORMATION_STACK_TAG) or None
            connections: List[str] = []
            if stack:
                stack_id = f"{root_id}#stack#{stack}"
                connections.append(stack_id)
                if stack_id not in seen_stacks:
                    seen_stacks.add(stack_id)
                    nodes.append(
                        ResourceNode(
                            id=stack_id,
                            name=stack,
                            depth=DEPTH_TYPE,
                            source=self.source_name,
                            parent_id=root_id,
                            description=f"CloudFormation stack: {stack}",
                            resource_type=CLOUDFORMATION_STACK_TYPE,
                        )
                    )

            # VPC is a field, not a tree level, so existing node IDs stay stable.
            extra: Dict[str, Any] = {
                "identifier": identifier,
                "region": region,
                "vpc_id": self._vpc_id(props),
                "properties": comparable_properties(props),
                # Cloud Control returns tags as a map or as {Key, Value} pairs.
                "tags": tags,
            }
            # Read here, before the nested properties are dropped (ADR 0037).
            # What a listing alone says of a resource is not its document.
            unread_document = resource.get(DETAIL_UNREAD_KEY) is True
            is_described = library.defined(self.source_name, rtype) is not None
            if is_described and unread_document and resource.get(DETAIL_GONE_KEY) is not True:
                self.capabilities_unread = True
            if not unread_document and not props.get(CLUSTER_OF_DATABASE):
                extra.update(library.stated(self.source_name, rtype, props))
            # So is the host name AWS gives the resource (ADR 0083).
            hosts = stated_hosts(self.source_name, resource.get("TypeName"), props)
            if hosts:
                extra[STATED_HOSTS_FIELD] = hosts
            named = named_before = ""
            if messaging is not None:
                # Read here, before the nested properties are dropped (ADR 0062).
                kind = messaging.kind(self.source_name, rtype)
                if kind is not None:
                    # A resource whose own read gave nothing has no document:
                    # what the listing says of it is not what it is.
                    unread = resource.get(DETAIL_UNREAD_KEY) is True
                    extra.update(messaging.facts(kind, None if unread else props))
                    extra["properties"] = messaging_kept(kind, extra["properties"])
                    named = messaging_name(kind, props)
                    named_before = messaging_name_before(kind, props)
            if resource.get("TypeName") in MANAGED_KUBERNETES_TYPES:
                held = aws_control_plane(props)
                if held:
                    extra[CONTROL_PLANE_FIELD] = held
            stamp_dog_tag_fields(extra, extra["tags"])
            runs_as = ""
            if identities and rtype == INSTANCE_RESOURCE_TYPE:
                runs_as = instance_runs_as(resource)
            elif identities:
                runs_as = aws_iam_identity.runs_as(rtype, props)
            if runs_as:
                extra[RUNS_AS_ATTRIBUTE] = runs_as
            if placement:
                # Read here, before the nested properties are dropped; the region
                # reaches the field a location does.
                is_replica = identifier in replicas or props.get("Arn") in replicas
                extra.update(active_placement.aws(props, region, replica=is_replica))
                extra["location"] = region
            if exposure.on:
                # Read here too, before the nested properties are dropped (ADR 0049).
                exposure.note(
                    f"{root_id}#{rtype}#{identifier}",
                    aws_leaves(rtype, props),
                    identifier,
                    props.get("Arn"),
                )
            if network.on:
                network.note(
                    f"{root_id}#{rtype}#{identifier}",
                    resource.get(cloud_network.LEAVES)
                    or cloud_network_aws.aws_workload_leaves(rtype, props),
                    identifier,
                    props.get("Arn"),
                )
            node_id = f"{root_id}#{rtype}#{identifier}"
            shown = named or self._display_name(props, identifier)
            if named_before and named_before != shown:
                former[node_id] = named_before
            nodes.append(
                ResourceNode(
                    id=node_id,
                    name=shown,
                    depth=DEPTH_RESOURCE,
                    source=self.source_name,
                    parent_id=seen_types[rtype],
                    description=f"AWS {rtype} resource",
                    resource_type=rtype,
                    extra_fields=extra,
                    connections=connections,
                )
            )

        if skipped:
            self._log.warning("Skipped %d AWS resources without an Identifier.", skipped)
        if exposure.on:
            reached = exposure.finish(nodes, root_id, self.source_name)
            self._log.info(
                "The internet reaches %d AWS resources in %s.", reached, sanitize_for_log(region)
            )
        if network.on:
            parts = network.finish(nodes, root_id)
            self._log.info(
                "The AWS network model holds %d components in %s.",
                parts,
                sanitize_for_log(region),
            )
        self._log.info("Built resource tree: %d nodes (%d types).", len(nodes), len(seen_types))
        return nodes
