"""The domains whose hosts free text keeps, and the ones whose first labels
name an estate (ADR 0061).

A host under a vendor's own domain (``PUBLIC_DOMAINS``: a link to
``learn.microsoft.com``, a registry, the key of a Kubernetes label) says
nothing of the estate and is kept whole. Under a cloud's or a SaaS's tenant
suffix (``TENANT_SUFFIXES``) the labels in front name the estate's own
resource or tenant, ``payprodsa01.blob.core.windows.net`` or
``corpfake.atlassian.net``: they are replaced and the suffix is kept, so the
text still says what kind of thing the host is. An operator adds domains of
the first kind with ``PUBLIC_DOMAINS_SETTING``; ``public_domains`` reads and
checks them.
"""

import re
from typing import Optional, Tuple

from ardoq_sync.utils.exceptions import ConfigurationError

# The setting an operator lists more public domains in, comma-separated.
PUBLIC_DOMAINS_SETTING = "ARDOQ_MASKING_PUBLIC_DOMAINS"
MAX_PUBLIC_DOMAINS = 200
# The registrable domains of well-known public vendors and services, and of
# the documentation and registries of the tools an estate is built with. A
# host under one of them, subdomains included, is kept in free text, unless it
# ends with one of ``TENANT_SUFFIXES``. An estate's own host under one of
# them in another form (``orders.corp.azure.com``, a private zone named like a
# vendor's) is kept too; ADR 0061 lists the cost.
PUBLIC_DOMAINS = (
    "kubernetes.io",
    "k8s.io",
    "istio.io",
    "argoproj.io",
    "fluxcd.io",
    "helm.sh",
    "cert-manager.io",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "docker.io",
    "docker.com",
    "quay.io",
    "gcr.io",
    "ghcr.io",
    "pkg.dev",
    "confluent.io",
    "netapp.com",
    "salesforce.com",
    "microsoft.com",
    "microsoftonline.com",
    "azure.com",
    "windows.net",
    "office.com",
    "googleapis.com",
    "google.com",
    "aws.amazon.com",
    "amazonaws.com",
    "aws.com",
    "oracle.com",
    "oraclecloud.com",
    "redhat.com",
    "redhat.io",
    "openshift.com",
    "vmware.com",
    "broadcom.com",
    "atlassian.com",
    "servicenow.com",
    "ardoq.com",
    "lucid.app",
    "lucidchart.com",
    "hashicorp.com",
    "terraform.io",
    "databricks.com",
    "apache.org",
    "python.org",
    "pythonhosted.org",
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "ibm.com",
    "cribl.io",
    "finos.org",
    "nist.gov",
    "cisa.gov",
    "mitre.org",
    "cve.org",
    "first.org",
    "owasp.org",
    "w3.org",
    "iana.org",
    "ietf.org",
    "rfc-editor.org",
    "wikipedia.org",
    # The keys of Kubernetes labels and annotations of widely used projects
    # (``iam.gke.io/gcp-service-account``), and the registries and
    # documentation of languages.
    "gke.io",
    "x-k8s.io",
    "openshift.io",
    "operatorframework.io",
    "coreos.com",
    "linkerd.io",
    "opentelemetry.io",
    "prometheus.io",
    "grafana.com",
    "datadoghq.com",
    "elastic.co",
    "kyverno.io",
    "cilium.io",
    "crossplane.io",
    "knative.dev",
    "tekton.dev",
    "traefik.io",
    "external-secrets.io",
    "jetstack.io",
    "bitnami.com",
    "go.dev",
    "golang.org",
    "uber.org",
    "maven.org",
    "nuget.org",
    "readthedocs.io",
    "mozilla.org",
    "stackoverflow.com",
    # The documentation, support and certificate services of the vendors of
    # what an estate runs.
    "postgresql.org",
    "mysql.com",
    "mongodb.com",
    "redis.com",
    "redis.io",
    "rabbitmq.com",
    "nginx.com",
    "nginx.org",
    "jenkins.io",
    "ansible.com",
    "sap.com",
    "snowflake.com",
    "splunk.com",
    "cisco.com",
    "f5.com",
    "citrix.com",
    "fortinet.com",
    "paloaltonetworks.com",
    "veeam.com",
    "dell.com",
    "hpe.com",
    "cloudflare.com",
    "openssl.org",
    "letsencrypt.org",
    "digicert.com",
    "cisecurity.org",
    # A Kubernetes service's name within its cluster,
    # ``<service>.<namespace>.svc.cluster.local``: the names of resources,
    # which a component of the cluster is.
    "cluster.local",
)

# A cloud region as AWS writes it (``eu-west-1``, ``us-gov-west-1``) and as
# Oracle Cloud does (``eu-frankfurt-1``).
_AWS_REGION = "[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]{4,9}-[0-9]{1,2}"
# The suffixes after which the labels in front name an estate's resource or
# tenant, as each vendor documents them (the feature's research cites each
# page). Each is a pattern of the domain without its leading dot, matched
# however it is cased, and the longest of them that a host ends with is kept.
TENANT_SUFFIXES = (
    # Azure: storage accounts, SQL servers, Service Bus namespaces, Redis
    # caches, Cosmos DB accounts, PostgreSQL, MySQL and MariaDB servers,
    # search services, the three endpoints of an AI services account
    # (``Microsoft.CognitiveServices/accounts``), key vaults, web apps and
    # their Kudu sites, container registries, Databricks workspaces, and the
    # DNS name of a public IP address. Each may stand in its Private Link zone.
    "(?:privatelink[.])?(?:blob|file|queue|table|dfs|web)[.]core[.]windows[.]net",
    "(?:privatelink[.])?database[.]windows[.]net",
    "(?:privatelink[.])?servicebus[.]windows[.]net",
    "(?:privatelink[.])?redis[.]cache[.]windows[.]net",
    "(?:privatelink[.])?documents[.]azure[.]com",
    "(?:privatelink[.])?(?:postgres|mysql|mariadb)[.]database[.]azure[.]com",
    "(?:privatelink[.])?search[.]windows[.]net",
    "(?:privatelink[.])?(?:openai|cognitiveservices|services[.]ai)[.]azure[.]com",
    "vault[.]azure[.]net",
    "(?:scm[.])?(?:privatelink[.])?azurewebsites[.]net",
    "(?:privatelink[.])?azurecr[.]io",
    "[0-9]{1,3}[.]azuredatabricks[.]net",
    "[a-z0-9]{2,30}[.]cloudapp[.]azure[.]com",
    # AWS: S3 buckets and their websites, RDS endpoints, load balancers,
    # API Gateway APIs, EKS clusters, an instance's public DNS name,
    # ElastiCache nodes (their region written short, ``usw2``), OpenSearch
    # domains, Redshift clusters and an account's sign-in page, by its number
    # or its alias.
    f"s3(?:[.-]{_AWS_REGION})?[.]amazonaws[.]com",
    f"s3-website[.-]{_AWS_REGION}[.]amazonaws[.]com",
    f"{_AWS_REGION}[.]rds[.]amazonaws[.]com",
    f"{_AWS_REGION}[.]elb[.]amazonaws[.]com",
    f"execute-api[.]{_AWS_REGION}[.]amazonaws[.]com",
    f"(?:[a-z][a-z0-9]{{1,3}}[.])?{_AWS_REGION}[.]eks[.]amazonaws[.]com",
    f"(?:{_AWS_REGION}[.]compute|compute-1)[.]amazonaws[.]com",
    "[a-z]{3,5}[0-9]{1,2}[.]cache[.]amazonaws[.]com",
    f"{_AWS_REGION}[.]es[.]amazonaws[.]com",
    f"{_AWS_REGION}[.]redshift[.]amazonaws[.]com",
    "signin[.]aws[.]amazon[.]com",
    # Databricks workspaces on AWS and Google Cloud.
    "cloud[.]databricks[.]com",
    "[0-9]{1,3}[.]gcp[.]databricks[.]com",
    # Salesforce's My Domain.
    "(?:sandbox[.])?my[.]salesforce[.]com",
    "(?:sandbox[.])?lightning[.]force[.]com",
    # Oracle Fusion Cloud Applications and their identity domains.
    "fa[.][a-z0-9]{2,6}[.]oraclecloud[.]com",
    "identity[.]oraclecloud[.]com",
    # The SaaS a tenant has a subdomain of.
    "atlassian[.]net",
    "service-now[.]com",
    "okta[.]com",
    "okta-emea[.]com",
    "oktapreview[.]com",
    "(?:enterprise[.])?slack[.]com",
    "collibra[.]com",
    "iriusrisk[.]com",
    "ardoq[.]com",
)
# The first labels a vendor's own hosts under those suffixes have, which a
# tenant's name is not: ``help.okta.com``, ``www.collibra.com``,
# ``app.slack.com``, ``app.ardoq.com``, a Private Link zone itself
# (``privatelink.blob.core.windows.net``) and a region's own sign-in page
# (``eu-west-1.signin.aws.amazon.com``) are kept.
VENDOR_LABELS = (
    "www|docs|help|support|developer|developers|api|status|community|login|accounts|app|"
    f"trust|files|cdn|university|marketplace|productresources|privatelink|hi|signon|{_AWS_REGION}"
)
# A public suffix that is no vendor's: a second level of two or three letters
# under a country's code (``co.uk``, ``com.au``). Keeping every host under it
# would keep a whole country's.
_PUBLIC_SUFFIX = re.compile(r"^(?:co|com|net|org|gov|ac|edu)\.[a-z]{2}$")
_DOMAIN_NAME = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_DOMAIN_SPLIT = re.compile(r"[,\s]+")


def public_domains(value: Optional[str]) -> Tuple[str, ...]:
    """The domains ``PUBLIC_DOMAINS_SETTING`` adds, lower-cased, without the
    built-in ones and in order. Each is a name of two labels or more that is
    no public suffix: a top-level domain alone, or ``co.uk``, would keep every
    host under it. Raises ConfigurationError, naming the setting and never its
    value."""
    if value is None or not value.strip():
        return ()
    items = [item.lower() for item in _DOMAIN_SPLIT.split(value.strip()) if item]
    if len(items) > MAX_PUBLIC_DOMAINS:
        raise ConfigurationError(
            f"{PUBLIC_DOMAINS_SETTING} holds at most {MAX_PUBLIC_DOMAINS} domains."
        )
    for item in items:
        if len(item) > 253 or not _DOMAIN_NAME.fullmatch(item):
            raise ConfigurationError(
                f"{PUBLIC_DOMAINS_SETTING} is a comma-separated list of domain names of two "
                "labels or more, such as vendor.example."
            )
        if _PUBLIC_SUFFIX.fullmatch(item):
            raise ConfigurationError(
                f"{PUBLIC_DOMAINS_SETTING} names a public suffix, a country's code with co, "
                "com, net, org, gov, ac or edu before it, under which every host of a country "
                "is kept: name the vendor's own domain instead."
            )
    return tuple(sorted(set(items) - set(PUBLIC_DOMAINS)))
