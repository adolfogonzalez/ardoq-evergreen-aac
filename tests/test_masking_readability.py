"""Free text in a masked environment stays readable (ADR 0061): the
development and test teams read it. Only values of the approved kinds are
replaced, in the engine and in the published views alike: people's names and
mail addresses, identity and account names, cloud account, subscription and
tenant identifiers, IP addresses and host names. Ordinary text that only
resembles one of them comes through as it was written, and where a shape is
kept although it costs some ordinary text, that text is named here with what
it is taken for.

Every name, address and identifier here is a made-up one."""

import re
import unittest
from typing import Dict, List, Set, Tuple

from _masking_corpus import HOLDING, ORDINARY

from ardoq_sync.masking.pseudonyms import (
    AMOUNT_SHOWN,
    KIND_COST,
    KIND_EMAIL,
    KIND_ID,
    KIND_IP,
    KIND_NAME,
    Pseudonymizer,
)
from ardoq_sync.masking.public_domains import TENANT_SUFFIXES
from ardoq_sync.masking.text_patterns import HIDDEN_PART
from ardoq_sync.masking.views import SQL_EMBEDDED

ENGINE = Pseudonymizer(bytes.fromhex("11" * 32))
_CHAIN = [
    (re.compile(pattern), re.sub(r"[$]([0-9])", r"\\g<\1>", placeholder))
    for pattern, placeholder in SQL_EMBEDDED
]
_PLACEHOLDER = re.compile(r"<[a-z]+>")
# What a UUID or an AWS account is shown as: asterisks and its last four.
_SHOWN_LAST = re.compile(
    "|".join(
        f"{re.escape(hidden)}[0-9A-Fa-f]{{4}}"
        for hidden in sorted(HIDDEN_PART.values(), key=len, reverse=True)
    )
)
_IPV4_PREFIX = re.compile(r"^(?:[0-9]{1,3}[.]){3}[0-9]{1,3}(/[0-9]{1,2})$")
_TENANT_SUFFIX = re.compile(f"[.](?:{'|'.join(TENANT_SUFFIXES)})$", re.IGNORECASE)


def scrubbed(text: str) -> str:
    """``text`` as the published views' text function leaves it."""
    for pattern, placeholder in _CHAIN:
        text = pattern.sub(placeholder, text)
    return text


def engine_form(text: str) -> str:
    """``text`` with each value the engine finds by its shape written as one
    mark, and what a view keeps of it kept: an IPv4 network's prefix length,
    a tenant's suffix and what says a figure is money. A version the engine
    finds is kept as it was written."""
    pieces: List[str] = []
    kept = 0
    for start, end, shown in ENGINE.shaped(text):
        found = text[start:end]
        if shown == found:
            continue
        pieces.append(text[kept:start])
        prefix = _IPV4_PREFIX.match(found)
        suffix = _TENANT_SUFFIX.search(found)
        if AMOUNT_SHOWN in shown:
            pieces.append(shown.replace(AMOUNT_SHOWN, "<>"))
        elif suffix is not None and shown.endswith(suffix.group(0)):
            pieces.append("<>" + suffix.group(0))
        else:
            pieces.append("<>" + (prefix.group(1) or "" if prefix else ""))
        kept = end
    pieces.append(text[kept:])
    return "".join(pieces)


def view_form(text: str) -> str:
    """The same of what a view writes: each placeholder, and each value shown
    by its last four characters, as one mark."""
    return _SHOWN_LAST.sub("<>", _PLACEHOLDER.sub("<>", scrubbed(text)))


# Descriptions, tags, paths, versions, settings and log lines an estate's
# text holds that name none of the approved kinds: each reads in a masked
# environment as it was written.
READABLE: Tuple[str, ...] = (
    'prometheus.io/scrape: "true"',
    "eks.amazonaws.com/role-arn annotation",
    "service.beta.kubernetes.io/aws-load-balancer-type: nlb",
    "nginx.ingress.kubernetes.io/rewrite-target: /",
    "meta.helm.sh/release-name: web",
    "cert-manager.io/cluster-issuer: letsencrypt",
    "linkerd.io/inject: enabled",
    "external-dns.alpha.kubernetes.io/hostname annotation",
    "karpenter.sh/provisioner-name: default",
    "velero.io/backup-name: nightly",
    "kubectl.kubernetes.io/last-applied-configuration",
    "azure.workload.identity/client-id label",
    "iam.gke.io/gcp-service-account annotation",
    'sidecar.istio.io/inject: "false"',
    "app.kubernetes.io/name: web",
    'argocd.argoproj.io/sync-wave: "2"',
    "git clone git@github.com:org/repo.git",
    "git@gitlab.com:team/app.git",
    "docker pull mcr.microsoft.com/dotnet/aspnet:8.0",
    "image quay.io/prometheus/node-exporter:v1.7.0",
    "ghcr.io/org/image:1.0",
    "docker.io/library/nginx:1.25",
    "see https://learn.microsoft.com/azure/aks",
    "https://docs.aws.amazon.com/eks/latest/userguide",
    "login.microsoftonline.com",
    "management.azure.com",
    "storage.googleapis.com",
    "s3.amazonaws.com",
    "nvd.nist.gov/vuln/detail",
    "attack.mitre.org/techniques/T1078",
    "www.w3.org/2001/XMLSchema",
    "en.wikipedia.org/wiki/X.509",
    "pip install requests from pypi.org",
    "registry.npmjs.org",
    "Oracle 19.3.0.0",
    "Oracle 12.2.0.1 patch set",
    "WebLogic 12.2.1.4",
    "AssemblyVersion 1.0.0.0",
    "v4.0.0.0",
    "section 2.1.3.4",
    "release 3.2.1.0",
    "build 10.0.19045.3803",
    "Windows 10.0.17763.1",
    "SQL Server 15.0.4153.1",
    "Chrome 120.0.6099.110",
    "firmware 4.2.1.12",
    "BIOS 1.21.0.3",
    "kernel 5.15.0.91",
    "FileVersion 6.3.9600.17415",
    "ProductVersion 2.4.1.0",
    "driver 31.0.15.3623",
    "Exchange 15.2.1258.12",
    "patch 7.3.2.1 applied",
    "hotfix 2.0.1.5 rolled out",
    "rev 1.0.2.3",
    "Citrix 7.15.4000.653",
    "tomcat 9.0.0.1",
    "version=1.2.3.4",
    "Version: 2.0.0.1",
    '[assembly: AssemblyVersion("1.0.0.0")]',
    "<Version>3.1.0.0</Version>",
    '"version": "4.0.0.1"',
    "the project is late",
    "project manager",
    "project plan",
    "project status: green",
    "Project Phoenix kickoff",
    "project timeline slipped",
    "project kick-off on Monday",
    "projects are",
    "project board",
    "project non-prod",
    "config.prod",
    "appsettings.Local",
    "appsettings.Development.json",
    ".env.local",
    "release.lab",
    "values.prod.yaml",
    "docker-compose.override.yml",
    "com.example.app",
    "io.quarkus.dev",
    "org.apache.kafka",
    "org.springframework.boot",
    "com.fasterxml.jackson.core",
    "net.minecraft.server",
    "react@18.2.0",
    "@angular/core@17.0.1",
    "nginx@sha256:abc123",
    "icon@2x.png",
    "lodash@4.17.21",
    "@types/node@20.10.5",
    "NT AUTHORITY\\SYSTEM",
    "NT AUTHORITY\\NETWORK SERVICE",
    "BUILTIN\\Administrators",
    "NT SERVICE\\MSSQLSERVER",
    "IIS APPPOOL\\DefaultAppPool",
    "either\\or",
    "Dev\\Test environment",
    "bin\\Release",
    "logs\\app.log",
    "50\\50",
    "D:dir\\file",
    "localhost:8080\\api",
    "\\\\localhost\\share",
    "D:\\dir one\\file",
    "line1\\nline2",
    "O=1, L=2",
    "L=low, C=high",
    "Priority: O=Open, C=Closed",
    "ST=pending; E=2",
    "E=mc2",
    "cn=config",
    "cn=default",
    "127.0.0.1",
    "::1",
    "0.0.0.0",  # noqa: S104
    "0.0.0.0/0",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "dead::beef",
    "ABC::DEF",
    "fe80::1",
    "MAC 00:1A:2B:3C:4D:5E",
    "arn:aws:s3:::my-bucket",
    "arn:aws:s3:::my-bucket/logs/*",
    "arn:aws:sqs:us-east-1:aws:queue",
    "Primary database for the payments service; fails over to the secondary region.",
    "Owned by the Platform team. Patching window: Sunday 02:00-04:00 UTC.",
    "Decommission planned for Q3 2027 after migration to the managed service.",
    "Tier 1 application, RTO 4h, RPO 15m.",
    "Runs on Kubernetes 1.29 with 3 replicas and an HPA between 3 and 10 pods.",
    "Uses TLS 1.2 or later; TLS 1.0 and 1.1 are disabled.",
    "Backed up nightly at 01:30, retained for 35 days.",
    "Batch job runs every 15 minutes and writes to the reporting schema.",
    "Exposes REST API v2 on port 443 behind the API gateway.",
    "Health check: GET /healthz returns 200 within 2s.",
    "Scaled from 2 to 8 vCPU on 2026-11-14 after the load test.",
    "Cost centre FIN-042, business owner is the Treasury function.",
    "Status: In production since 2019; lifecycle: Maintain.",
    "Data classification: Confidential; contains no cardholder data.",
    "Replaced the legacy mainframe batch in 2021.",
    "Depends on the message bus and the identity provider.",
    "SLA 99.9% monthly, excluding planned maintenance.",
    "Log retention 90 days in the central log store.",
    "Ticket CHG0034567 approved by CAB on 12 March.",
    "Incident INC0012345 resolved: root cause was an expired certificate.",
    "See runbook section 4.2 for the restart procedure.",
    "Error rate above 5% for 10 minutes pages the on-call engineer.",
    "Max heap -Xmx4g -Xms2g, GC: G1.",
    "JAVA_OPTS=-Dfile.encoding=UTF-8 -Duser.timezone=UTC",
    "Connection pool size 50, timeout 30s.",
    "Kafka topic orders.v1 with 12 partitions and replication factor 3.",
    "Consumer group payments-reconciler lags by less than 1000 messages.",
    "Uses Redis 7.2 as a cache with a TTL of 300 seconds.",
    "PostgreSQL 15.4 with logical replication to the warehouse.",
    "MongoDB 6.0 replica set of three members.",
    "Elasticsearch 8.11 cluster with 5 data nodes.",
    "RabbitMQ 3.12 with quorum queues.",
    "IBM MQ 9.3 queue manager QM1 with channel SVRCONN.",
    "Apache HTTP Server 2.4.58 in front of Tomcat 10.1.",
    "nginx 1.25 ingress with rate limiting at 100 r/s.",
    "HAProxy 2.8 with round robin balancing.",
    "Terraform 1.6 state in a remote backend with locking.",
    "Ansible playbook site.yml applies the baseline role.",
    "Helm chart web-1.4.2 deploys the frontend.",
    "GitHub Actions workflow build.yml runs on pull requests.",
    "Jenkins pipeline stage Deploy to UAT requires approval.",
    "SonarQube quality gate: coverage above 80%.",
    "Dependabot raised 3 pull requests this week.",
    "CVE-2024-3094 does not affect this image.",
    "CVSS 9.8 critical; patched in release 2.3.1.",
    "OWASP ASVS level 2 controls apply.",
    "NIST SP 800-53 AC-2 and AC-6 mapped.",
    "ISO 27001 Annex A.8.16 monitoring.",
    "PCI DSS 4.0 requirement 8.3.6.",
    "SOC 2 Type II report covers this service.",
    "GDPR Article 30 record kept by Legal.",
    "Kubernetes namespace payments-prod with resource quota.",
    "Deployment web has 3/3 pods ready.",
    "Pod restarts: 0 in the last 24h.",
    "Service type LoadBalancer with an internal annotation.",
    "Ingress class nginx with path prefix /api.",
    "ConfigMap app-settings mounted at /etc/app.",
    "Secret mounted from the CSI driver, rotated monthly.",
    "PodDisruptionBudget minAvailable 2.",
    "NetworkPolicy allows ingress from the gateway namespace only.",
    "NodePool system with Standard_D4s_v5 nodes.",
    "Instance type m6i.xlarge in an auto scaling group of 2 to 6.",
    "Lambda function with 512 MB memory and a 30 s timeout.",
    "S3 bucket with versioning and SSE-KMS.",
    "DynamoDB table with on-demand capacity.",
    "RDS Multi-AZ with automated backups.",
    "CloudFront distribution with WAF rules.",
    "Route 53 health checks every 30 seconds.",
    "Azure App Service plan P1v3.",
    "Azure SQL Database S3 tier with geo-replication.",
    "Storage account with ZRS redundancy.",
    "Key Vault soft delete and purge protection enabled.",
    "Application Gateway WAF_v2 in prevention mode.",
    "AKS cluster with Azure CNI and Calico policies.",
    "GKE Autopilot cluster in a regional configuration.",
    "Cloud SQL for PostgreSQL with private IP only.",
    "Pub/Sub subscription with a dead letter topic.",
    "BigQuery dataset partitioned by day.",
    "Oracle Database 19c on Exadata.",
    "SAP S/4HANA 2022 FPS02.",
    "Windows Server 2022 Datacenter.",
    "Red Hat Enterprise Linux 9.3.",
    "Ubuntu 22.04 LTS.",
    ".NET 8.0 runtime with ASP.NET Core.",
    "Node.js 20 LTS.",
    "Python 3.12 with FastAPI.",
    "Java 17 with Spring Boot 3.2.",
    "Go 1.22 service compiled statically.",
    "Runs under the service account svc-app (see the identity register).",
    "Uses managed identity to read Key Vault.",
    "OAuth 2.0 client credentials flow with scopes read and write.",
    "SAML SSO with the corporate identity provider.",
    "MFA enforced for all administrators.",
    "Least privilege review completed in October.",
    "Firewall rule allows 443 from the load balancer subnet.",
    "Port 5432 open only to the application subnet.",
    "VPN tunnel to the data centre uses IKEv2.",
    "DNS TTL lowered to 60 before cutover.",
    "Load balancer health probe on port 8080 path /health.",
    "Retry with exponential backoff, at most 5 attempts.",
    "Circuit breaker opens after 20 failures in 60 s.",
    "Timeouts: connect 5 s, read 30 s.",
    "Messages larger than 1 MB are rejected.",
    "Rate limited to 1000 requests per minute per client.",
    "Cache hit ratio 92% last month.",
    "p95 latency 180 ms, p99 420 ms.",
    "Throughput 1,200 TPS at peak.",
    "CPU 65% and memory 70% at peak.",
    "Disk usage 78% on the data volume; alert at 85%.",
    "Weekly report emailed to the service owner.",
    "Quarterly access review by the business owner.",
    "Annual DR test passed on 2026-06-12.",
    "Change freeze from 15 December to 5 January.",
    "Maintenance window every second Tuesday.",
    "Migrated from on-prem in wave 3.",
    "Lift and shift; refactor planned.",
    "Rehost to IaaS, then replatform to PaaS.",
    "Technical debt: no automated tests for the batch module.",
    "Known issue: memory leak under sustained load; workaround is a daily restart.",
    "Feature flag new-checkout enabled for 10% of users.",
    "Blue/green deployment with automatic rollback.",
    "Canary at 5%, then 25%, then 100%.",
    "Schema version 42 applied by Flyway.",
    "Liquibase changelog db.changelog-master.yaml",
    "Swagger UI at /swagger/index.html",
    "OpenAPI 3.0 specification in the repository.",
    "GraphQL endpoint /graphql with persisted queries.",
    "gRPC service on port 50051.",
    "WebSocket connections are terminated at the gateway.",
    "SFTP drop folder for partner files, scanned for malware.",
    "AS2 connection to the bank for payment files.",
    "EDI X12 850 purchase orders.",
    "ISO 20022 pain.001 credit transfers.",
    "SWIFT MT103 messages via the gateway.",
    "FIX 4.4 session with the broker.",
    "HL7 v2 ADT feed to the EHR.",
    "FHIR R4 Patient resource.",
    "CSV export with semicolon separators.",
    "JSON Lines output, one record per line.",
    "Parquet files partitioned by date.",
    "Avro schema registered with compatibility BACKWARD.",
    "Delta table with change data feed on.",
    "Unity Catalog schema gold with row filters.",
    "Databricks job runs on a job cluster with 4 workers.",
    "Airflow DAG daily_load at 05:00.",
    "dbt models built in the transform step.",
    "Power BI dataset refreshed hourly.",
    "Tableau workbook published to the analytics site.",
    "Snowflake warehouse X-SMALL auto-suspends after 60 s.",
    "Fivetran connector syncs every 6 hours.",
    "Salesforce org integration through the platform events.",
    "ServiceNow CMDB class cmdb_ci_appl.",
    "Jira project PAY tracks the backlog.",
    "Confluence space ARCH holds the design.",
    "Ardoq workspace Applications holds this component.",
    "Lucidchart diagram of the network.",
    "Collibra asset in the Finance domain.",
    "IriusRisk threat model version 3.",
    "O=1, L=2 in the matrix",
    "cn=config is the LDAP configuration backend",
    "cn=default policy",
    "section 2.1.3.4 of the standard",
    "AssemblyVersion 1.0.0.0 and FileVersion 1.0.0.0",
    '<assemblyIdentity name="App" version="1.0.0.0" />',
    'version="2.0.0.0"',
    "Oracle 19.3.0.0 and WebLogic 12.2.1.4",
    "the project is late and project status is amber",
    "the 0.0.0.0/0 route goes to the NAT gateway",
    "listens on 0.0.0.0:8080 and 127.0.0.1:9090",
    "CIDR 10.0.0.0/8 is reserved for the cloud estate",
    "RFC 1918 space 172.16.0.0/12 and 192.168.0.0/16",
    "CGNAT range 100.64.0.0/10",
    "docs range 192.0.2.0/24",
    "link-local fe80::1 on the loopback",
    "IPv6 loopback ::1",
    "the default route ::/0",
    "MAC 00:1A:2B:3C:4D:5E on eth0",
    "interface nic-00-1a-2b-3c-4d-5e",
    "time 10:15:30 today",
    "ratio 16:9 and 4:3",
    "times 12:00:00 and 23:59:59",
    "see arn:aws:s3:::my-bucket and arn:aws:s3:::logs-bucket/*",
    "arn:aws:iam::aws:policy/ReadOnlyAccess",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    'Resource "*"',
    "react@18.2.0 and @angular/core@17.0.1",
    "nginx@sha256:9f86d081",
    "icon@2x.png and logo@3x.png",
    "git@github.com:org/repo.git",
    "com.example.app and io.quarkus.dev and org.apache.kafka",
    "config.prod and appsettings.Local and release.lab",
    ".env.local and .env.production",
    "values.prod.yaml and values.lab.yaml",
    "either\\or and Dev\\Test and 50\\50",
    "bin\\Release and logs\\app.log and obj\\Debug",
    "C:\\Program Files\\Fake App\\bin\\app.exe",
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "%ProgramData%\\Vendor\\App\\config.json",
    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
    "NT AUTHORITY\\SYSTEM and BUILTIN\\Users",
    "NT AUTHORITY\\LOCAL SERVICE",
    "NT SERVICE\\TrustedInstaller",
    "\\\\localhost\\c$\\temp",
    "D:\\dir one\\file.txt",
    "line1\\nline2 and tab\\tseparated",
    # A file's name after a folder in capitals is no account.
    "Logs go to LOGS\\app.log, and SETUP\\install.exe runs first",
    "Exported to REPORTS\\inventory.xlsx and DATA\\hosts.csv",
    # Nor is an escaped new line, tab or return before a word.
    "ERROR\\nStack trace follows",
    '{"message": "SYNC FAILED\\nRetry in 5 minutes\\tERROR\\rDone"}',
    "regex \\d+\\s*\\w+",
    # Numbers and digests beside the shapes of an account and a UUID, and the
    # shapes as a masked environment shows them, copied back into a text.
    "ticket 12345678901 and order 1234567890123",
    "extension 1234-5678 and card ending 9012",
    "1234-5678-9012-3456 is a card-like number",
    "account ********9012 and ****-****-9012 as shown in DEV",
    "tenant ********-****-****-****-********e1f0 as shown in DEV",
    "key ****************************e1f0 as shown",
    "path /var/log/app/app.log",
    "/etc/nginx/conf.d/default.conf",
    "/opt/app/bin/start.sh",
    "~/.ssh/config",
    "/home/user/.bashrc",
    "C:\\Users\\Public\\Documents",
    "C:\\Users\\Default\\AppData",
    "/usr/local/bin/python3",
    "/srv/build-1234/out",
    "./scripts/deploy.sh --env prod",
    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\W3SVC",
    '{"key":"HKLM\\\\SOFTWARE\\\\Vendor\\\\App"}',
    "reg add HKCU\\Software\\Fake /v Enabled",
    "and\\or",
    "yes\\no",
    "50\\50 split",
    "in\\out ports",
    "R&D\\IT",
    "see docs\\readme.txt",
    "run setup\\install.cmd",
    "C:\\Program Files\\Fake App\\bin",
    "D:\\Data\\Exports",
    "C:\\\\Program Files\\\\App",
    "%ProgramData%\\Vendor\\App",
    "%APPDATA%\\Microsoft",
    "HKLM\\SOFTWARE\\Microsoft\\Windows",
    "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet",
    "runs as NT AUTHORITY\\SYSTEM",
    "one.\\nTwo",
    "regex \\d+ and name\\s+value",
    "host:8080\\x",
    "st=active, e=3",
    "C=5 in a sentence",
    "uid=1000 gid=1000 groups=4",
    "set mail=on and restart",
    "env=prod, owner=platform",
    "CN=42",
    "tier=gold;dc=eu1",
    "E=mc2, C=speed of light",
    "https://www.npmjs.com/package/@types/node",
    "https://medium.com/@author/post",
    "http://localhost:8080/health",
    "nginx@sha256:abcdef0123",
    "@types/node",
    "meet @ 10:30",
    "docs.confluent.io",
    "kb.netapp.com",
    "www.salesforce.com",
    "github.com",
    "api.github.com",
    "app.kubernetes.io/name",
    "node.kubernetes.io/instance-type",
    "argocd.argoproj.io/sync-wave",
    "prometheus.io/scrape",
    "eks.amazonaws.com/role-arn",
    "azure.workload.identity/client-id",
    "org.apache.commons",
    "com.fake.payments.api",
    "Node.js and ASP.NET",
    "System.Net.Http",
    "e.g. this, i.e. that",
    "main.sales.orders",
    "dbo.Customers",
    "stage.prod.cluster",
    "Oracle 12.2.0.1",
    "version 1.2.3.4",
    "build 10.0.17763.1",
    "Windows 6.3.9600",
    "OID 1.3.6.1.4.1",
    "10.20.30.40.5",
    "EAN 4006381333931",
    "ticket INC0012345",
    "2026-12-21 10:30:45",
    "ratio 16:9",
    "Foo::Bar",
    "std::vector",
    "aa:bb:cc:dd:ee:ff",
    "12:34:56:78:9a:bc",
    "sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "project review meeting",
    "Owner: Platform Team. Runs nightly.",
    "Talks to the billing API over HTTPS.",
    "CPU 80%, memory 4 GB",
    "Tier 1 / Gold",
    "sidecar.istio.io/inject",
    "argocd.argoproj.io/instance",
    "kustomize.toolkit.fluxcd.io/name",
    "external-dns.alpha.kubernetes.io/hostname",
    "topology.ebs.csi.aws.com/zone",
    "cert-manager.io/cluster-issuer",
    "service.beta.kubernetes.io/aws-load-balancer-type",
    "meta.helm.sh/release-name",
    "karpenter.sh/capacity-type",
    "app.kubernetes.io/part-of",
    "helm.sh/chart",
    "backstage.io/techdocs-ref",
    "github.com/org/repo",
    "project delivery date",
    "Project Manager",
    "project=default",
    "project id: missing",
    "project budget review",
    "a project to migrate",
    "requires express@^4.18",
    "pip install requests==2.31.0",
    "image nginx:1.25.3",
    "srv:443\\path\\file",
    "C:\\Temp CORPFAKE",
    "0.0.0.0/0 allowed",
    "listens on ::",
    "::/0",
    "1.2.3",
    "v1.2.3",
    "TLS 1.2",
    "Python 3.12.1",
    "Java 1.8.0.292",
    "Ubuntu 22.04.3 LTS",
    "RHEL 8.9",
    "Kubernetes 1.29.4",
    "SQL Server 15.0.2000.5",
    "Oracle 19.21.0.0",
    "Tomcat 9.0.83",
    ".NET 4.8.1",
    "IIS 10.0",
    "x-api-key header",
    "max=10, min=1",
    "a=1, b=2",
    "C=US",
    "O=Acme",
    "OU=Finance",
    '{"version":"4.0.0.1"}',
    "12:30::INFO service started",
    "HR\\Payroll",
    "PROD\\Payments",
    "IT\\Ops",
    "FY27\\Q1",
    "BIN\\Release",
    "C:\\WINDOWS\\system32",
    "C:\\Windows\\SysWOW64\\drivers",
    "D:\\Program Files\\App",
    "C:\\Temp\\setup.log",
    "metadata at 169.254.169.254",
    "Azure DNS 168.63.129.16",
    "resolvers 8.8.8.8 and 1.1.1.1",
    "resolver 9.9.9.9",
    "netmask 255.255.255.0",
    "mask 255.255.240.0",
    "wildcard 0.0.0.255",
    "loopback 127.0.0.53",
    "multicast 224.0.0.251",
    "CIS 5.2.3.4 failed",
    "recommendation 1.1.1.1",
    "WWPN 50:06:01:60:3b:20:19:7a",
    "SHA1 Fingerprint=3B:20:19:7A:50:06:01:60:3B:20:19:7A:50:06:01:60:3B:20:19:7A",
    "payments.payments-prod.svc.cluster.local",
    "edit hosts.local",
    "main@4f2a9c1",
    "release@v2.3.1",
    "mail user@example.com",
    "noreply@github.com",
    "support@servicenow.com",
    "project follow-ups",
    "project pre-prod",
    "project phase-2",
    "projects pending",
    "/home/ubuntu/app",
    "/home/ec2-user/.ssh",
    "/home/azureuser/logs",
    "/home/opc",
    "/root/.bashrc",
    "/home/runner/work",
    "learn.microsoft.com/azure",
    "portal.azure.com",
    "docs.aws.amazon.com/s3",
    "console.aws.amazon.com",
    "docs.servicenow.com",
    "www.servicenow.com",
    "support.atlassian.com",
    "developer.atlassian.com",
    "status.atlassian.net",
    "privatelink.blob.core.windows.net",
    "s3.eu-west-1.amazonaws.com",
    "eu-west-1.rds.amazonaws.com",
    "Oracle Database 19.21.0.0 RAC",
    "Oracle WebLogic Server 12.2.1.4",
    "version 10.0.0.1",
    "v10.20.30.40",
    "patch 10.1.2.3",
    "update 10.2.0.4",
    "WebSphere Application Server 9.0.5.14 ND",
    "Veeam 12.1.1.56",
    "NetBackup 10.2.0.1 media servers",
    "TODO\\FIXME",
    "the project plan-ahead is late",
    "WebSphere Liberty 23.0.0.12 profile.",
    "costs 3 days",
    "budget 2027 approved",
    "charge 2 nodes",
    "costs 10% more",
    "budget 150% of last year",
    "costs 12.5% more than planned",
    "costs 300ms per call",
    "spend 500GB of storage",
    "restore SQLDATA\\temp and APPSRV01\\logs",
    "Amount: 3 replicas",
    "ssh user@hostname",
    "github.com/org/mod@v1.2.3",
    # Shell and runbook text: a sign after a figure, or a dollar sign before
    # one digit, is no cost where a name or a parameter goes on from it.
    "kill -9 $PID",
    "chmod 600 $KEYFILE",
    "tail -100 $LOGFILE",
    "ssh -p 2222 $BASTION",
    "Timeout is 30 $SECONDS",
    "awk '{print $1, $3}'",
    "Usage: rotate.sh $1 $2",
    # A code glued to a figure that begins with a nought, a code that is also
    # a word beside a bare integer, and a currency's code inside a word.
    "EUR01",
    "CAD 2024 licence server",
    "SAR 1042 closed",
    "20 CAD workstations",
    "NOK 3 tests",
    "FRAUD 1500 cases flagged",
    # A cost word before a quantity, and a bill's or an invoice's number.
    "budget 1500 hours",
    "Capacity budget 1500 hours",
    "amount 500 GB",
    "charge 1500 requests",
    "the cost of 1500 hours",
    "budget of 2,000 users",
    "Bill 1042",
    "invoice 12345",
    "invoice 2024-0001",
    "bill 555-1234",
    "amount 2024-12-01",
    "USD 2024-01-15",
    # The default accounts of machine images, where a word or a full stop
    # follows them.
    "cd /home/ubuntu && ./run.sh",
    "cd /home/ubuntu and run setup",
    "Export HOME=/home/ubuntu and PATH=$PATH:/opt/app/bin.",
    "/home/ubuntu.",
    # The vendors' own hosts under the suffixes of their tenants, and their
    # service endpoints and principals.
    "ec2.eu-west-1.amazonaws.com",
    "elasticache.us-west-2.amazonaws.com",
    "Principal: es.amazonaws.com",
    "Service: redshift.amazonaws.com",
    "https://signin.aws.amazon.com/console",
    "us-east-2.signin.aws.amazon.com",
    "app.ardoq.com",
    "www.ardoq.com",
    "docs.ardoq.com",
    "help.ardoq.com/en/",
    "privatelink.redis.cache.windows.net",
    "privatelink.documents.azure.com",
    "privatelink.postgres.database.azure.com",
    "privatelink.search.windows.net",
    "privatelink.openai.azure.com",
    # Placeholders and the names every system has.
    "project: not-set",
    "ssh your-name@bastion01",
    "webmaster@w3.org",
    "/personal/shared_docs/readme",
    "clear APPSRV01\\tmp",
    "ip-999-999-999-999",
    # Shell text, counts, units and words a cost's patterns must not take.
    "The new tier costs 150 % more than the old one.",
    "Capacity budget 150k requests per day",
    "Budget 250 licences for the new hires.",
    "Charge 400 tickets to the platform queue.",
    "Amount 300 devices enrolled this quarter.",
    "Budget 500 connections per node.",
    "Call deploy.sh $1 as the release tag.",
    "export TAG=REL$1",
    "sleep 5 ${INTERVAL}",
    "echo 1 $# arguments",
    "Drawing CAD01.2 shows the rack layout.",
    "Install AutoCAD 24.1 on the drafting VMs.",
    "The Autobill 2.5 connector posts each run's totals.",
    "Closed 12 AUDIT findings this quarter.",
    "Load 3 Eurostat tables nightly.",
    "Store 2.1 SARIF files per scan.",
    "AWS account **** **** 4321.signin.aws.amazon.com",
    # A positional argument used as a directory, or before a word, in shell.
    "cd $1/src && make",
    "cp file $2/backup",
    "rsync -a $1/ $2/",
    "export PATH=$1/bin:$PATH",
    "ls $1/*.log",
    "mkdir -p $2/logs",
    "s3://bucket/$1/data",
    "python $0/../run.py",
    "sed 's/a/$1/'",
    "awk '{print $1/$2}'",
    "mv $1 a.txt",
    "tail -n $1 a.log",
    "ln -s $1 a",
    "cp -r $1/user/ $2/",
    "cut -f$1,2",
    # A cost word before a setting, a count or a metric's figure.
    "ip ospf cost 100",
    "STP path cost 20000 on the trunk",
    "spanning-tree cost 200000",
    "retry budget 100",
    "token budget 4096",
    "memory budget 512",
    "latency budget 250",
    "crawl budget 5000",
    "amount: 256",
    "max amount 4096",
    "amount 500 of 1000 processed",
    "spend 120 engineer days",
    "budget: 300 story points",
    "amount = 1024",
    "batch amount=500",
    "route cost=100 metric 10",
    "cost 3.5 story points",
    "Budget 1,500 points for the sprint.",
    "memory budget 512 per module",
    "cp $1/user.cfg $2/",
    # After a cost word, a year, a share, a figure with a unit after it,
    # spaced digits that are no thousands and an invoice's number read as
    # written, and so do positional arguments.
    "Budget 2026/year planning starts in March.",
    "Cost 3.5 % higher than last year.",
    "Budget 1.5k hours for the migration.",
    "Budget 2.5 GB of storage per tenant.",
    "Rate limit budget 10,000 requests per day.",
    "Budget 1,200 licences for the rollout.",
    "Support budget 1,500 tickets per quarter.",
    "Enrolment budget 1,200 devices.",
    "Pool budget 10,000 connections per node.",
    "Invoice 123 456 is overdue.",
    "Weights: cost 10 20 40 for the three links.",
    "Budget 2 1000-hour blocks for the migration.",
    "Charge 2 100mAh cells overnight.",
    "./build.sh $1 a mobile",
    "awk '{print $9$10}' access.log",
    # A shell's argument before a number or another argument, a unit path
    # after one, and a setting's figure after a cost word and a separator.
    "seq $1 100",
    "sleep $1 300",
    "head -n $2 500 f",
    "echo $10 $11",
    "echo $9 $10",
    "echo $10 $HOME",
    "echo $1/day/logs",
    "ip ospf cost: 100",
    "OSPF interface cost: 100",
    "STP cost: 20000",
    "STP path cost: 20000",
    "spanning-tree cost: 200000",
    "spanning-tree port cost=20000",
    "link cost: 100",
    "path_cost=200",
    "route cost: 100",
    "token budget: 4096",
    "token budget 8k",
    "retry-budget: 100",
    "error budget: 500",
    "crawl budget: 5000",
    "memory budget: 512",
    "isis metric cost: 100",
    "latency budget: 250",
    "budget: 128k tokens",
    "Budget: 2026",
    "budget 10k users",
    '"pathCost": 20000',
    # A setting's word joined to the cost word by an underscore or a hyphen.
    "token_budget: 4096",
    "path-cost: 200",
    "stp_cost: 200",
    "stp-cost: 200",
    "memory_budget: 512",
    "memory-budget: 512",
    "latency_budget: 250",
    "latency-budget: 250",
    "interface_cost: 100",
    "interface-cost: 100",
)

SENSITIVE: Tuple[Tuple[str, str, str, Tuple[str, ...]], ...] = (
    (
        "email",
        "Contact jo.fake@corpfake.example for access",
        "Contact <address> for access",
        (
            "jo.fake",
            "corpfake",
        ),
    ),
    (
        "email",
        "Owner: Jo.Fakeson@CorpFake.co.uk",
        "Owner: <address>",
        (
            "Jo.Fakeson",
            "CorpFake",
        ),
    ),
    (
        "email",
        '{"owner":"svc.fake@corpfake.example"}',
        '{"owner":"<address>"}',
        (
            "svc.fake",
            "corpfake",
        ),
    ),
    (
        "email",
        "mail jos\u00e9.fake@corpfake.example now",
        "mail <address> now",
        ("jos\u00e9.fake",),
    ),
    (
        "email",
        'quoted "jo fake"@corpfake.example',
        "quoted <address>",
        (
            "jo fake",
            "corpfake",
        ),
    ),
    (
        "email",
        "ip-literal jo.fake@[10.1.2.3]",
        "ip-literal <address>",
        (
            "jo.fake",
            "10.1.2.3",
        ),
    ),
    (
        "email",
        "Docs at https://wiki and ping me:jo@corpfake.example",
        "Docs at https://wiki and ping me:<address>",
        ("jo@corpfake",),
    ),
    (
        "email",
        "https://host:8443/path/jo@corpfake.example",
        "https://host:8443/path/<address>",
        ("jo@corpfake",),
    ),
    (
        "person",
        "the admin CN=Jo Fakeson is on call",
        "the admin CN=<name> is on call",
        ("Jo Fakeson",),
    ),
    (
        "person",
        "CN=Fakeson\\, Jo,OU=Staff,DC=corpfake,DC=example",
        "CN=<name>,OU=<name>,DC=<name>,DC=<name>",
        (
            "Fakeson",
            "Staff",
            "corpfake",
        ),
    ),
    (
        "person",
        'subject CN="Fakeson, Joanna",OU=Staff',
        "subject CN=<name>,OU=<name>",
        (
            "Fakeson",
            "Joanna",
            "Staff",
        ),
    ),
    (
        "person",
        "uid=jfake01,ou=people,dc=corpfake",
        "uid=<name>,ou=<name>,dc=<name>",
        (
            "jfake01",
            "people",
            "corpfake",
        ),
    ),
    (
        "person",
        "CN=Jo Fake\nOU=Staff",
        "CN=<name>\nOU=<name>",
        (
            "Jo Fake",
            "Staff",
        ),
    ),
    (
        "person",
        "O=Corpfake Ltd. L=London, CN=Jo Fake",
        "O=<name>. L=<name>, CN=<name>",
        (
            "Corpfake",
            "London",
            "Jo Fake",
        ),
    ),
    (
        "account",
        "runs as CORPFAKE\\svc_backup",
        "runs as <login>",
        (
            "svc_backup",
            "CORPFAKE",
        ),
    ),
    (
        "account",
        '{"user":"CORPFAKE\\\\jofake"}',
        '{"user":"<login>"}',
        (
            "jofake",
            "CORPFAKE",
        ),
    ),
    (
        "account",
        "owner D:CORPFAKE\\jofake",
        "owner D:<login>",
        (
            "jofake",
            "CORPFAKE",
        ),
    ),
    (
        "account",
        "login CORPFAKE%5Cjofake",
        "login <login>",
        (
            "jofake",
            "CORPFAKE",
        ),
    ),
    (
        "account",
        "as corp.fake.example\\jo.fake today",
        "as <login> today",
        (
            "jo.fake",
            "corp.fake",
        ),
    ),
    (
        "account",
        "UPN jo.fake@corpfake.onmicrosoft.com",
        "UPN <address>",
        (
            "jo.fake",
            "corpfake",
        ),
    ),
    (
        "account",
        "guest jo_fake.example#EXT#@corpfake.onmicrosoft.com",
        "guest <address>",
        (
            "jo_fake",
            "corpfake",
        ),
    ),
    (
        "account",
        "https://svcfake@git.corpfake.example/repo",
        "https://<address>/repo",
        (
            "svcfake",
            "corpfake",
        ),
    ),
    (
        "account",
        "https://svcfake:pw%2Ffake@git.corpfake.example/repo",
        "https://<address>/repo",
        (
            "svcfake",
            "pw%2Ffake",
            "corpfake",
        ),
    ),
    (
        "account",
        'https://svcfake:p<w>"1@10.20.30.40/',
        "https://<address>/",
        (
            "svcfake",
            "p<w>",
            "10.20.30.40",
        ),
    ),
    ("account", "profile /home/jofake/.bashrc", "profile /home/<user>/.bashrc", ("jofake",)),
    ("account", "in /Users/jo.fake/Library", "in /Users/<user>/Library", ("jo.fake",)),
    ("account", "ran ~jofake/bin/run.sh", "ran ~<user>/bin/run.sh", ("jofake",)),
    (
        "account",
        "see https://example.org/~jofake/notes",
        "see https://example.org/~<user>/notes",
        ("jofake",),
    ),
    (
        "account",
        "C:\\Users\\Jo Fake\\Desktop\\x.txt",
        "C:\\Users\\<user>\\Desktop\\x.txt",
        ("Jo Fake",),
    ),
    (
        "account",
        "arn:aws:iam::123456789012:user/ops/jo.fake",
        "<resource>",
        (
            "jo.fake",
            "123456789012",
        ),
    ),
    (
        "account",
        "arn:aws:iam::123456789012:role/PayFakeAdmin",
        "<resource>",
        (
            "PayFakeAdmin",
            "123456789012",
        ),
    ),
    (
        "account",
        "arn:aws:sts::123456789012:assumed-role/PayFakeAdmin/jo.fake",
        "<resource>",
        (
            "jo.fake",
            "PayFakeAdmin",
        ),
    ),
    (
        "account",
        "arn:aws:sso:::permissionSet/ssoins-fake01/ps-fake02",
        "<resource>",
        (
            "ssoins-fake01",
            "ps-fake02",
        ),
    ),
    (
        "cloud-id",
        "AWS account 123456789012 in the estate",
        "AWS account ********9012 in the estate",
        ("12345678",),
    ),
    ("cloud-id", "account 1234-5678-9012", "account ****-****-9012", ("1234-5678",)),
    (
        "cloud-id",
        "arn:aws:s3:eu-west-1:123456789012:accesspoint/ap1",
        "arn:aws:s3:eu-west-1:********9012:accesspoint/ap1",
        ("12345678",),
    ),
    (
        "cloud-id",
        "subscription 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
        "subscription ********-****-****-****-********e1f0",
        (
            "0f1e2d3c-4b5a",
            "a5b4c3d2",
        ),
    ),
    (
        "cloud-id",
        "tenant 0F1E2D3C4B5A69788796A5B4C3D2E1F0",
        "tenant ****************************E1F0",
        (
            "0F1E2D3C4B5A",
            "A5B4C3D2",
        ),
    ),
    (
        "cloud-id",
        '{"tenantId": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "accountId": "210987654321"}',
        '{"tenantId": "********-****-****-****-********e1f0", "accountId": "********4321"}',
        (
            "0f1e2d3c",
            "a5b4c3d2",
            "21098765",
        ),
    ),
    (
        "cloud-id",
        "Two accounts end alike: 111122223333 and 444455553333",
        "Two accounts end alike: ********3333 and ********3333",
        (
            "11112222",
            "44445555",
        ),
    ),
    (
        "cloud-id",
        "/subscriptions/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/resourceGroups/rg-payfake/providers/Microsoft.Compute/virtualMachines/vm-payfake-01",
        "<resource>",
        (
            "0f1e2d3c",
            "rg-payfake",
            "vm-payfake-01",
        ),
    ),
    (
        "cloud-id",
        "/providers/Microsoft.Management/managementGroups/mg-corpfake",
        "<resource>",
        ("mg-corpfake",),
    ),
    (
        "cloud-id",
        "projects/payfake-prod-123456/zones/eu-a/instances/vm-1",
        "<resource>",
        ("payfake-prod-123456",),
    ),
    (
        "cloud-id",
        "roles/editor on project payfake-prod-01",
        "roles/editor on project <project>",
        ("payfake-prod-01",),
    ),
    (
        "cloud-id",
        "ocid1.instance.oc1.eu-frankfurt-1.anfakeexampleidentifier0123456789",
        "<ocid>",
        ("anfakeexampleidentifier",),
    ),
    ("ip", "Listens on 10.1.2.3:8443", "Listens on <ip>:8443", ("10.1.2.3",)),
    (
        "ip",
        "peer 203.0.113.77 and 198.51.100.5",
        "peer <ip> and <ip>",
        (
            "203.0.113.77",
            "198.51.100.5",
        ),
    ),
    ("ip", "subnet 10.20.30.0/24", "subnet <ip>/24", ("10.20.30.0",)),
    (
        "ip",
        "scp f jofake@10.1.2.3:/tmp",
        "scp f <address>:/tmp",
        (
            "10.1.2.3",
            "jofake",
        ),
    ),
    ("ip", "Oracle listener at 10.1.2.3", "Oracle listener at <ip>", ("10.1.2.3",)),
    # A word that only ends in a version word (ver, v) is no version word.
    (
        "ip",
        "Failover server 10.20.30.40, webserver=10.20.30.41, dev 10.20.30.42",
        "Failover server <ip>, webserver=<ip>, dev <ip>",
        (
            "10.20.30.40",
            "10.20.30.41",
            "10.20.30.42",
        ),
    ),
    ("ip", "v6 2001:db8:85a3::8a2e:370:7334", "v6 <ip>", ("8a2e:370:7334",)),
    (
        "ip",
        "mapped ::ffff:a01:203 and [::ffff:c0a8:101]:443",
        "mapped <ip> and [<ip>]:443",
        (
            "a01:203",
            "c0a8:101",
        ),
    ),
    ("ip", "link fe80::1ff:fe23:4567:890a%eth0", "link <ip>%eth0", ("fe23:4567:890a",)),
    (
        "host",
        "Primary on sqlfake07.corpfake.example.com, replica on sqlfake08.corpfake.example.com",
        "Primary on <host>, replica on <host>",
        (
            "sqlfake07",
            "sqlfake08",
            "corpfake",
        ),
    ),
    (
        "host",
        "web01.corp and db-1.internal",
        "<host> and <host>",
        (
            "web01",
            "db-1",
        ),
    ),
    ("host", "nas01.home.arpa backs up nightly", "<host> backs up nightly", ("nas01",)),
    ("host", "see \\\\filesrv01\\share\\dir", "see \\\\<host>\\share\\dir", ("filesrv01",)),
    ("host", "srv01.prod is the primary", "<host> is the primary", ("srv01",)),
    ("host", "*.apps.corpfake.example.com wildcard", "*.<host> wildcard", ("corpfake",)),
    (
        "host",
        "https://status.corpfake.com/incidents",
        "https://<host>/incidents",
        ("status.corpfake",),
    ),
    (
        "host",
        "e.g. the CN=web01.corpfake.example.com certificate",
        "e.g. the CN=<name> certificate",
        ("web01",),
    ),
    (
        "host",
        "Storage payprodsa01.blob.core.windows.net holds the exports",
        "Storage <host>.blob.core.windows.net holds the exports",
        ("payprodsa01",),
    ),
    (
        "host",
        "https://kv-pay-prod.vault.azure.net/secrets/x",
        "https://<host>.vault.azure.net/secrets/x",
        ("kv-pay-prod",),
    ),
    (
        "host",
        "sqlpay01.privatelink.database.windows.net",
        "<host>.privatelink.database.windows.net",
        ("sqlpay01",),
    ),
    (
        "host",
        "payapi.azurewebsites.net and payapi.scm.azurewebsites.net",
        "<host>.azurewebsites.net and <host>.scm.azurewebsites.net",
        ("payapi",),
    ),
    ("host", "crpayprod.azurecr.io/payments:1.4", "<host>.azurecr.io/payments:1.4", ("crpayprod",)),
    (
        "host",
        "adb-1234567890123456.7.azuredatabricks.net",
        "<host>.7.azuredatabricks.net",
        ("1234567890123456",),
    ),
    (
        "host",
        "payvm01.westeurope.cloudapp.azure.com",
        "<host>.westeurope.cloudapp.azure.com",
        ("payvm01",),
    ),
    (
        "host",
        "pay-prod.cluster-c9xk2abcdefg.eu-west-1.rds.amazonaws.com",
        "<host>.eu-west-1.rds.amazonaws.com",
        ("pay-prod", "c9xk2abcdefg"),
    ),
    (
        "host",
        "pay-alb-1234567890.eu-west-1.elb.amazonaws.com",
        "<host>.eu-west-1.elb.amazonaws.com",
        ("pay-alb",),
    ),
    (
        "host",
        "https://a1b2c3d4e5.execute-api.eu-west-1.amazonaws.com/prod",
        "https://<host>.execute-api.eu-west-1.amazonaws.com/prod",
        ("a1b2c3d4e5",),
    ),
    (
        "host",
        "pay-exports.s3.eu-west-1.amazonaws.com",
        "<host>.s3.eu-west-1.amazonaws.com",
        ("pay-exports",),
    ),
    (
        "host",
        "pay-site.s3-website-eu-west-1.amazonaws.com",
        "<host>.s3-website-eu-west-1.amazonaws.com",
        ("pay-site",),
    ),
    ("host", "corpfake.cloud.databricks.com", "<host>.cloud.databricks.com", ("corpfake",)),
    ("host", "corpfake.atlassian.net/wiki", "<host>.atlassian.net/wiki", ("corpfake",)),
    (
        "host",
        "https://corpfake.service-now.com/nav_to.do",
        "https://<host>.service-now.com/nav_to.do",
        ("corpfake",),
    ),
    ("host", "corpfake.my.salesforce.com", "<host>.my.salesforce.com", ("corpfake",)),
    ("host", "corpfake.okta.com", "<host>.okta.com", ("corpfake",)),
    ("host", "node ip-10-40-12-7.eu-west-1.compute.internal", "node <host>", ("10-40-12-7",)),
    ("host", "node ip-10-40-12-7", "node <host>", ("10-40-12-7",)),
    ("ip", "vCenter: 10.40.12.7", "vCenter: <ip>", ("10.40.12.7",)),
    ("ip", "vCenter 10.40.12.7", "vCenter <ip>", ("10.40.12.7",)),
    ("ip", "ESXi 10.40.12.7", "ESXi <ip>", ("10.40.12.7",)),
    ("ip", "esxi10.40.12.7", "esxi<ip>", ("10.40.12.7",)),
    ("ip", "oracle10.40.12.7", "oracle<ip>", ("10.40.12.7",)),
    ("ip", "WebLogic10.1.2.3 is down", "WebLogic<ip> is down", ("10.1.2.3",)),
    ("ip", "Oracle 10.40.12.7:1521", "Oracle <ip>:1521", ("10.40.12.7",)),
    ("ip", "MQ 10.40.12.7(1414)", "MQ <ip>(1414)", ("10.40.12.7",)),
    ("ip", "Oracle 10.40.12.7 port 1521", "Oracle <ip> port 1521", ("10.40.12.7",)),
    ("ip", "Oracle listener 10.40.12.7", "Oracle listener <ip>", ("10.40.12.7",)),
    ("ip", "Oracle Host 10.40.12.7", "Oracle Host <ip>", ("10.40.12.7",)),
    ("ip", "Oracle on 10.40.12.7", "Oracle on <ip>", ("10.40.12.7",)),
    ("ip", "Tomcat: 10.40.12.7", "Tomcat: <ip>", ("10.40.12.7",)),
    ("ip", "FW 10.40.12.7", "FW <ip>", ("10.40.12.7",)),
    ("ip", "fd12:3456:789a:1::10 is the gateway", "<ip> is the gateway", ("fd12:3456",)),
    (
        "cloud-id",
        "https://console.aws.amazon.com/iam/home?arn=arn%3Aaws%3Aiam%3A%3A210987654321%3Arole%2FPayOps",
        "https://console.aws.amazon.com/iam/home?arn=<resource>",
        ("98765432", "PayOps"),
    ),
    (
        "cloud-id",
        "https://portal.azure.com/#view/x/id/%2Fsubscriptions%2F3f2504e0-4f89-41d3-9a0c-0305e82c3301%2FresourceGroups%2Frg-pay-prod",
        "https://portal.azure.com/#view/x/id/<resource>",
        ("3f2504e0", "rg-pay-prod"),
    ),
    (
        "cloud-id",
        "id=%2F3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        "id=%2F********-****-****-****-********3301",
        ("3f2504e0",),
    ),
    ("cloud-id", "acct210987654321", "acct********4321", ("98765432",)),
    ("cloud-id", "AWS account 2109 8765 4321", "AWS account **** **** 4321", ("2109 8765",)),
    (
        "cloud-id",
        "gcloud config set project acme-pay-prod-01",
        "gcloud config set project <project>",
        ("acme-pay-prod",),
    ),
    ("cloud-id", "project: acmepayments", "project: <project>", ("acmepayments",)),
    ("cloud-id", "--project=acmepayments", "--project=<project>", ("acmepayments",)),
    (
        "email",
        "https://login.microsoftonline.com/?login_hint=jane.doe%40corpfake.com",
        "https://login.microsoftonline.com/?login_hint=<address>",
        ("jane.doe",),
    ),
    (
        "email",
        "https://corpfake-my.sharepoint.com/personal/jane_doe_corpfake_com/Documents",
        "https://<host>/personal/<user>/Documents",
        ("jane_doe",),
    ),
    ("email", "ssh jdoe@bastion01", "ssh <address>", ("jdoe",)),
    ("account", "Log on as Corpfake\\jdoe", "Log on as <login>", ("jdoe",)),
    ("account", "runas /user:Corpfake\\Admin cmd", "runas /user:<login> cmd", ("Corpfake\\Admin",)),
    (
        "account",
        "CORPFAKE\\jo.fake and CORPFAKE\\WEB01$ and CORPFAKE\\svcBackup",
        "<login> and <login> and <login>",
        ("jo.fake", "WEB01", "svcBackup"),
    ),
    (
        "account",
        "\\\\fs01\\users\\jdoe\\Documents",
        "\\\\<host>\\users\\<user>\\Documents",
        ("fs01", "jdoe"),
    ),
    ("account", "\\\\filesrv01\\home$\\jdoe", "\\\\<host>\\home$\\<user>", ("filesrv01", "jdoe")),
    (
        "account",
        "service CORPFAKE\\SVC_Payments and CORPFAKE\\ADM-JDoe restarted",
        "service <login> and <login> restarted",
        ("SVC_Payments", "ADM-JDoe"),
    ),
    ("account", "\\\\filesrv01\\profiles$\\jdoe.V6", "\\\\<host>\\profiles$\\<user>", ("jdoe",)),
    ("account", "/export/home/jdoe/.profile", "/export/home/<user>/.profile", ("jdoe",)),
    (
        "account",
        "system:serviceaccount:payments:deployer",
        "system:serviceaccount:payments:<user>",
        ("deployer",),
    ),
    ("cost", "cost 1200 USD", "cost <amount> USD", ("1200",)),
    ("cost", "Cost: $12,450.00/month", "Cost: $<amount>/month", ("12,450",)),
    ("cost", "Annual licence 48,000 EUR", "Annual licence <amount> EUR", ("48,000",)),
    ("cost", "monthly spend USD 7,812.55", "monthly spend USD <amount>", ("7,812",)),
    ("cost", "Budget overrun of \u00a33,200", "Budget overrun of \u00a3<amount>", ("3,200",)),
    ("cost", "Run rate \u20ac1.2M per year", "Run rate \u20ac<amount> per year", ("1.2M",)),
    ("cost", "budget 50,000", "budget <amount>", ("50,000",)),
    ("cost", "bill 1,250.00", "bill <amount>", ("1,250",)),
    ("cost", "KRW 15000", "KRW <amount>", ("15000",)),
    ("cost", "$5/month", "$<amount>/month", ("5",)),
    # A code that is also a word, beside a figure with a separator.
    ("cost", "CAD 1,250.00", "CAD <amount>", ("1,250",)),
    ("cost", "1,250 CAD", "<amount> CAD", ("1,250",)),
    ("cost", "CAD 12.50", "CAD <amount>", ("12.50",)),
    # A range with one sign is one figure.
    ("cost", "$10,000-15,000", "$<amount>", ("10,000", "15,000")),
    ("cost", "$10-15 per user per month", "$<amount> per user per month", ("10-15",)),
    ("cost", "EUR 1,000-2,000", "EUR <amount>", ("1,000", "2,000")),
    ("cost", "$5-10k", "$<amount>", ("5-10",)),
    # More of the ways a cost is written.
    ("cost", "Monthly cost (USD): 12,450", "Monthly cost (USD): <amount>", ("12,450",)),
    ("cost", "cost=1,200", "cost=<amount>", ("1,200",)),
    # A whole figure after a cost word and a colon or an equals sign, and one
    # with a multiplier after the word alone.
    ("cost", "Cost: 4500", "Cost: <amount>", ("4500",)),
    ("cost", "Budget: 250000", "Budget: <amount>", ("250000",)),
    ("cost", "cost=1200", "cost=<amount>", ("1200",)),
    ("cost", '"cost": 1200', '"cost": <amount>', ("1200",)),
    ("cost", "price: 1500 per licence", "price: <amount> per licence", ("1500",)),
    ("cost", "spend = 5k", "spend = <amount>", ("5k",)),
    ("cost", "Price: 499", "Price: <amount>", ("499",)),
    ("cost", "Tiers: $100 $250", "Tiers: $<amount> $<amount>", ("100", "250")),
    ("cost", "Cloud spend 2M last year", "Cloud spend <amount> last year", ("2M",)),
    ("cost", '"price": 12.50', '"price": <amount>', ("12.50",)),
    ("cost", "spend 7812.55", "spend <amount>", ("7812.55",)),
    ("cost", "charges 120k per month", "charges <amount> per month", ("120k",)),
    ("cost", "Seats from $12 450 a year", "Seats from $<amount> a year", ("12 450", "450")),
    ("cost", "budget 250k", "budget <amount>", ("250k",)),
    ("cost", "budget of 250k", "budget of <amount>", ("250k",)),
    ("cost", "budget 1200 per quarter", "budget <amount> per quarter", ("1200",)),
    ("cost", "$5/user/month", "$<amount>/user/month", ("$5/",)),
    ("cost", "$5/GB/month", "$<amount>/GB/month", ("$5/",)),
    ("cost", "Total: $1\u00a0234", "Total: $<amount>", ("1\u00a0234",)),
    ("cost", '"cost": 1200.00', '"cost": <amount>', ("1200",)),
    ("cost", "cost of 1200 per month", "cost of <amount> per month", ("1200",)),
    # A bare figure after a cost word with a period after it, and a dollar
    # sign before one digit with a price's unit after it.
    ("cost", "budget 1200/month", "budget <amount>/month", ("1200",)),
    ("cost", "spend 4500 a year", "spend <amount> a year", ("4500",)),
    ("cost", "charges 250 each week", "charges <amount> each week", ("250",)),
    ("cost", "$5 a month", "$<amount> a month", ("$5 ",)),
    (
        "cost",
        "Seats are $5 each for contractors.",
        "Seats are $<amount> each for contractors.",
        ("$5 ",),
    ),
    ("cost", "Storage is $3/GB.", "Storage is $<amount>/GB.", ("$3/",)),
    ("cost", "Hosting is $5/mo.", "Hosting is $<amount>/mo.", ("$5/",)),
    ("cost", "budget 120k/month", "budget <amount>/month", ("120k",)),
    ("cost", "about 1,200 dollars", "about <amount> dollars", ("1,200",)),
    ("cost", "12,450USD", "<amount>USD", ("12,450",)),
    ("cost", "CHF 1'200.00", "CHF <amount>", ("1'200",)),
    ("cost", "12 450 EUR", "<amount> EUR", ("12 450", "450")),
    # The tenants of more of the vendors' services.
    (
        "host",
        "paycache.redis.cache.windows.net:6380",
        "<host>.redis.cache.windows.net:6380",
        ("paycache",),
    ),
    ("host", "paycosmos.documents.azure.com:443", "<host>.documents.azure.com:443", ("paycosmos",)),
    ("host", "paypg.postgres.database.azure.com", "<host>.postgres.database.azure.com", ("paypg",)),
    ("host", "paymy.mysql.database.azure.com", "<host>.mysql.database.azure.com", ("paymy",)),
    (
        "host",
        "paymaria.privatelink.mariadb.database.azure.com",
        "<host>.privatelink.mariadb.database.azure.com",
        ("paymaria",),
    ),
    ("host", "paysearch.search.windows.net", "<host>.search.windows.net", ("paysearch",)),
    (
        "host",
        "paysearch.privatelink.search.windows.net",
        "<host>.privatelink.search.windows.net",
        ("paysearch",),
    ),
    (
        "host",
        "payai.openai.azure.com/openai/deployments",
        "<host>.openai.azure.com/openai/deployments",
        ("payai",),
    ),
    (
        "host",
        "payai.cognitiveservices.azure.com and payai.services.ai.azure.com",
        "<host>.cognitiveservices.azure.com and <host>.services.ai.azure.com",
        ("payai",),
    ),
    (
        "host",
        "redis-01.7abc2d.0001.usw2.cache.amazonaws.com:6379",
        "<host>.usw2.cache.amazonaws.com:6379",
        ("redis-01", "7abc2d"),
    ),
    (
        "host",
        "search-pay-logs-abc123.eu-west-1.es.amazonaws.com",
        "<host>.eu-west-1.es.amazonaws.com",
        ("pay-logs",),
    ),
    (
        "host",
        "paydw.cmeaswqeuae.us-east-2.redshift.amazonaws.com",
        "<host>.us-east-2.redshift.amazonaws.com",
        ("paydw", "cmeaswqeuae"),
    ),
    (
        "host",
        "https://corpfake.signin.aws.amazon.com/console",
        "https://<host>.signin.aws.amazon.com/console",
        ("corpfake",),
    ),
    (
        "cloud-id",
        "https://210987654321.signin.aws.amazon.com/console",
        "https://********4321.signin.aws.amazon.com/console",
        ("21098765",),
    ),
    (
        "host",
        "https://corpfake.ardoq.com/app/view",
        "https://<host>.ardoq.com/app/view",
        ("corpfake",),
    ),
    (
        "host",
        "https://corpfake.okta-emea.com/app",
        "https://<host>.okta-emea.com/app",
        ("corpfake",),
    ),
    # A default account's name with more after it is a person's.
    ("account", "/home/ubuntu.smith/.ssh", "/home/<user>/.ssh", ("ubuntu.smith",)),
    ("account", "logon as: CORPFAKE\\JDoe", "logon as: <login>", ("JDoe",)),
    (
        "account",
        "system:serviceaccount:payments:deploy.bot",
        "system:serviceaccount:payments:<user>",
        ("deploy.bot",),
    ),
    ("cloud-id", "account210987654321", "account********4321", ("21098765",)),
    (
        "cloud-id",
        "account number 2109 8765 4321",
        "account number **** **** 4321",
        ("2109 8765",),
    ),
    (
        "cloud-id",
        "role=arn%3aaws%3aiam%3a%3a210987654321%3arole%2fPayDeploy",
        "role=<resource>",
        ("21098765", "PayDeploy"),
    ),
    # A quad of three digits first after a product's name, or after a word
    # that says an address follows, is an address.
    ("ip", "Oracle 192.168.1.10", "Oracle <ip>", ("192.168.1.10",)),
    ("ip", "BIG-IP 172.31.0.5 pool", "BIG-IP <ip> pool", ("172.31.0.5",)),
    ("ip", "Oracle Listener 10.40.12.7", "Oracle Listener <ip>", ("10.40.12.7",)),
    # Each word, code, separator and guard of a cost, in a form that needs it.
    ("cost", "IT budget 5,000 monthly", "IT budget <amount> monthly", ("5,000",)),
    ("cost", "Fee: $5.50", "Fee: $<amount>", ("5.50",)),
    ("cost", "Fee $1'250.00 per year", "Fee $<amount> per year", ("1'250",)),
    ("cost", "$5 per seat", "$<amount> per seat", ("$5 ",)),
    ("cost", "Budget raised by $5k", "Budget raised by $<amount>", ("5k",)),
    ("cost", "NOK 12,500.00", "NOK <amount>", ("12,500",)),
    ("cost", "Amount: 12,450.00", "Amount: <amount>", ("12,450",)),
    (
        "cost",
        "a budget of 12,000 for the migration",
        "a budget of <amount> for the migration",
        ("12,000",),
    ),
    ("cost", "invoice 12,450.00", "invoice <amount>", ("12,450",)),
    ("cost", "12\u00a0450 EUR", "<amount> EUR", ("12\u00a0450",)),
    ("cost", "12\u202f450 EUR", "<amount> EUR", ("12\u202f450",)),
    ("cost", "Bill 1'250.00 paid", "Bill <amount> paid", ("1'250",)),
    ("cost", "Annual budget 1 250 000 approved", "Annual budget <amount> approved", ("250 000",)),
    ("cost", "budget 1'250", "budget <amount>", ("1'250",)),
    ("cost", "NZ$5 fee", "NZ$<amount> fee", ("NZ$5",)),
    ("cost", "Q3 12,450 EUR", "Q3 <amount> EUR", ("12,450",)),
    (
        "cloud-id",
        "Payer account 2109 8765 4321 USD invoices",
        "Payer account **** **** 4321 USD invoices",
        ("2109 8765",),
    ),
    # The last four characters an identifier is shown by begin no host; any
    # other label after asterisks does.
    (
        "cloud-id",
        "AWS account 2109 8765 4321.signin.aws.amazon.com",
        "AWS account **** **** 4321.signin.aws.amazon.com",
        ("2109 8765",),
    ),
    ("cloud-id", "2109-8765-4321.atlassian.net", "****-****-4321.atlassian.net", ("2109-8765",)),
    ("host", "**** sql07.corp.example.com", "**** <host>", ("sql07",)),
    ("host", "****db01.corp.example.com", "****<host>", ("db01",)),
    (
        "cloud-id",
        "0f8fad5b-d9cb-469f-a165-70867728950e.blob.core.windows.net",
        "********-****-****-****-********950e.blob.core.windows.net",
        ("0f8fad5b",),
    ),
    (
        "host",
        "corpfake.privatelink.redis.cache.windows.net",
        "<host>.privatelink.redis.cache.windows.net",
        ("corpfake",),
    ),
    (
        "account",
        "C:\\Users\\admin jo\\Desktop\\notes.txt",
        "C:\\Users\\<user>\\Desktop\\notes.txt",
        ("admin jo",),
    ),
)

COSTS: Tuple[Tuple[str, str], ...] = (
    # twelve digits read as an AWS account, and show their last four
    ("order 123456789012", "order ********9012"),
    # four, four and four digits read as an AWS account
    ("phone 1234-5678-9012", "phone ****-****-9012"),
    # 32 hexadecimal digits read as a tenant or subscription
    ("md5 d41d8cd98f00b204e9800998ecf8427e", "md5 ****************************427e"),
    # a UUID reads as a tenant or subscription
    ("build abcdef12-3456-7890-abcd-ef1234567890", "build ********-****-****-****-********7890"),
    # a word with a digit or a hyphen after project reads as a GCP project
    ("project: my-project-01", "project: <project>"),
    # four numbers after a product whose versions are not listed read as an address
    ("esxi 7.0.3.1", "esxi <ip>"),
    ("NSX 4.1.2.1 manager cluster", "NSX <ip> manager cluster"),
    ("Qualys agent 5.2.0.47", "Qualys agent <ip>"),
    # a name of three labels under a listed suffix reads as a host
    ("see docs.example.com and v2.api.dev", "see <host> and <host>"),
    ("feature.flags.app", "<host>"),
    # a value with an underscore after uid reads as a name
    ("uid=svc_backup", "uid=<name>"),
    # the value after CN is a name, a certificate authority's too
    ("the admin CN=Jo is on call", "the admin CN=<name> is on call"),
    ("Issued by CN=Microsoft Azure RSA TLS Issuing CA 03", "Issued by CN=<name>"),
    # the server of a UNC path is a host
    ("\\\\fileserver\\share\\dir one\\file.txt", "\\\\<host>\\share\\dir one\\file.txt"),
)


# What of the second corpus's ordinary text still changes, as a view shows it,
# and why (ADR 0061, "What still changes").
SECOND_CORPUS_COSTS = {
    # four numbers after a product whose versions are not listed
    "IBM ACE 12.0.10.0 integration server": "IBM ACE <ip> integration server",
    "App Connect Enterprise 12.0.10.0 fix pack applied": (
        "App Connect Enterprise <ip> fix pack applied"
    ),
    "DataPower 10.5.0.6 gateway pair": "DataPower <ip> gateway pair",
    "WAS ND 9.0.5.14": "WAS ND <ip>",
    "NSX 4.1.2.1 manager cluster": "NSX <ip> manager cluster",
    "iDRAC 6.10.30.00": "iDRAC <ip>",
    "Qualys agent 5.2.0.47": "Qualys agent <ip>",
    "Horizon 8.11.0.1 connection servers": "Horizon <ip> connection servers",
    "Splunk forwarder 9.1.2.0": "Splunk forwarder <ip>",
    # identifiers shown by their last four characters
    "Request ID 7c9e6679-7425-40de-944b-e07fc1f90ae7": (
        "Request ID ********-****-****-****-********0ae7"
    ),
    "Correlation 0f8fad5bd9cb469fa16570867728950e": "Correlation ****************************950e",
    "trace 4bf92f3577b34da6a3ce929d0e0e4736": "trace ****************************4736",
    "sys_id 46d44a5edb2a1010a8d9e3bbd3961913": "sys_id ****************************1913",
    "Order 123456789012 shipped": "Order ********9012 shipped",
    "MD5 d41d8cd98f00b204e9800998ecf8427e": "MD5 ****************************427e",
    # three labels under a listed suffix
    "feature.flags.app": "<host>",
    # a certificate authority's distinguished name
    "Issuer: CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1, O=DigiCert Inc, C=US": (
        "Issuer: CN=<name>, O=<name>, C=<name>"
    ),
    "Root: CN=ISRG Root X1, O=Internet Security Research Group": "Root: CN=<name>, O=<name>",
    "Issued by CN=Microsoft Azure RSA TLS Issuing CA 03": "Issued by CN=<name>",
}
# The hosts of the second corpus under a vendor's own domain that the estate
# named like one, which read as written (ADR 0061, "What is not found").
SECOND_CORPUS_KEPT_HOSTS = {
    "orders.corp.azure.com",
    "ServiceNow corpfake.servicenow.com",
    "OCI corpfake.oraclecloud.com",
}


def shown_in_part(value: str) -> Tuple[List[str], str]:
    """The parts of an identifier that must not show, and what shows of it."""
    hidden = [value[:-4], *[group for group in value.split("-")[:-1] if len(group) >= 4]]
    for kind_hidden in sorted(HIDDEN_PART.values(), key=len, reverse=True):
        if len(kind_hidden) + 4 == len(value) and re.fullmatch(
            "".join("-" if c == "-" else "[^-]" for c in kind_hidden), value[:-4]
        ):
            return hidden, kind_hidden + value[-4:]
    return hidden, ""


class TestTheSecondCorpus(unittest.TestCase):
    def test_its_ordinary_text_reads_as_written_but_for_what_is_named(self) -> None:
        self.assertEqual(len(ORDINARY), 505)
        changed: Dict[str, str] = {}
        for _, text in ORDINARY:
            shown, in_a_view = ENGINE.text(text), scrubbed(text)
            if shown != text or in_a_view != text:
                changed[text] = in_a_view
                self.assertNotEqual(shown, text)
        self.assertEqual(changed, SECOND_CORPUS_COSTS)

    def test_the_values_it_holds_are_replaced_in_both(self) -> None:
        self.assertEqual(len(HOLDING), 362)
        kept_hosts: Set[str] = set()
        for _, text, values in HOLDING:
            shown, in_a_view = ENGINE.text(text).lower(), scrubbed(text).lower()
            with self.subTest(text=text):
                for value in values:
                    if value.startswith("PUB:"):
                        if value[4:].lower() in shown or value[4:].lower() in in_a_view:
                            kept_hosts.add(text)
                        continue
                    if not value.startswith("ID:"):
                        self.assertNotIn(value.lower(), shown)
                        self.assertNotIn(value.lower(), in_a_view)
                        continue
                    hidden, partly = shown_in_part(value[3:])
                    for part in hidden:
                        self.assertNotIn(part.lower(), shown)
                        self.assertNotIn(part.lower(), in_a_view)
                    if partly:
                        self.assertIn(partly.lower(), shown)
                        # A view shows a resource's whole identifier as one
                        # placeholder.
                        if "<resource>" not in in_a_view:
                            self.assertIn(partly.lower(), in_a_view)
        self.assertEqual(kept_hosts, SECOND_CORPUS_KEPT_HOSTS)


class TestReadableText(unittest.TestCase):
    def test_ordinary_text_reads_as_it_was_written_in_both(self) -> None:
        self.assertGreaterEqual(len(READABLE), 300)
        self.assertEqual(len(set(READABLE)), len(READABLE))
        changed = [text for text in READABLE if ENGINE.text(text) != text or scrubbed(text) != text]
        self.assertEqual(changed, [])

    def test_every_approved_kind_is_replaced_in_both(self) -> None:
        kinds = {kind for kind, _, _, _ in SENSITIVE}
        self.assertEqual(kinds, {"email", "person", "account", "cloud-id", "ip", "host", "cost"})
        for kind, text, in_a_view, real in SENSITIVE:
            with self.subTest(kind=kind, text=text):
                shown = ENGINE.text(text)
                self.assertEqual(scrubbed(text), in_a_view)
                for value in real:
                    self.assertNotIn(value, shown)
                    self.assertNotIn(value, in_a_view)
                # The engine replaces what the view replaces, and no more.
                self.assertEqual(engine_form(text), view_form(text))

    def test_what_a_kept_shape_costs_ordinary_text_is_the_same_in_both(self) -> None:
        for text, in_a_view in COSTS:
            with self.subTest(text=text):
                self.assertEqual(scrubbed(text), in_a_view)
                self.assertNotEqual(ENGINE.text(text), text)
                self.assertEqual(engine_form(text), view_form(text))

    def test_a_figure_is_replaced_whole_or_left_whole(self) -> None:
        # Three digits after a digit and a separator may be the last group of
        # a figure written apart; a figure a digit or a separator and a digit
        # goes on from is none (ADR 0061, "What is not found").
        for text, shown in (
            ("USD 12'34", "USD 12'34"),
            ("1234 567 EUR", "1234 567 EUR"),
            ("1234'567 EUR", "1234'567 EUR"),
            ("$500-1000", "$500-1000"),
            ("Q3 450 EUR", "Q3 450 EUR"),
            ("Table 3 12 450 EUR", "Table 3 <amount> EUR"),
            ("1 234 567 EUR", "<amount> EUR"),
        ):
            with self.subTest(text=text):
                self.assertEqual(scrubbed(text), shown)
                self.assertEqual(ENGINE.text(text), shown)

    def test_a_cost_written_as_a_setting_is_left_as_written(self) -> None:
        # A bare figure after a cost word with no colon, no equals sign and
        # no period after it, or with fewer than three digits, has the shape
        # of a setting or a count; a dollar sign and one digit with no price
        # after it, a shell's argument (ADR 0061, "What is not found").
        for text in (
            "budget 50000",
            "cost of 1200",
            "Monthly cost 12450",
            "price 499",
            "amount 15000 approved",
            "amount: 15000",
            "total cost 48000",
            "cost: 99",
            "$5/widget",
            "costs $5 a.",
            "costs $5 each.",
            "USD$5",
            "cost 99 per month",
            "$1 234",
            "Plans: $10 $20",
        ):
            with self.subTest(text=text):
                self.assertEqual(scrubbed(text), text)
                self.assertEqual(ENGINE.text(text), text)

    def test_a_field_of_each_approved_kind_is_replaced(self) -> None:
        # Names, costs and the rest by their field, wherever they stand;
        # the views do the same by their columns (test_masked_view_rows).
        for kind, value in (
            (KIND_NAME, "Jo Fakeson"),
            (KIND_EMAIL, "jo.fake@corpfake.example"),
            (KIND_ID, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
            (KIND_IP, "10.1.2.3"),
        ):
            with self.subTest(kind=kind):
                self.assertNotEqual(ENGINE.value(kind, value), value)
        self.assertNotEqual(ENGINE.value(KIND_COST, 1234.5), 1234.5)


if __name__ == "__main__":
    unittest.main()
