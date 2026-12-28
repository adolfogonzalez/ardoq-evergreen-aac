"""The masked views of the read model (ADR 0061): the SQL that builds them and
their masked rows, the settings that switch them on, and the rule for a
Lakebase synced table.

The functions were run on a Databricks SQL warehouse and gave the pseudonyms
``ardoq_sync.masking.pseudonyms`` gives for the same key, and a reader with
SELECT on a view and nothing else read its masked rows there
(``docs/testing.md``); here their text is held, with no key in it. The API and
the MCP server read the published views and nothing else, so in a masked
deployment they return what these views hold."""

import json
import re
import time
import unicodedata
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple, Union
from unittest.mock import patch

import duckdb

from ardoq_sync.masking import public_domains, text_patterns, views
from ardoq_sync.masking.classification import load_classification, parse_classification
from ardoq_sync.masking.names import PLACEHOLDER_WORDS, PLACEHOLDERS
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.masking.views import (
    FUNCTION_PREFIX,
    SECRET_KEY_SETTING,
    SECRET_SCOPE_SETTING,
    SQL_EMBEDDED,
    SQL_MAIL,
    SQL_PATH_KEPT,
    SQL_URL_USER,
    UNMASKED_GROUP_SETTING,
    ViewMasking,
    sql_embedded,
    sql_pattern,
    view_masking_from,
)
from ardoq_sync.store.uc_semantics import (
    MASKED_MARK,
    PROPERTY_READ,
    SEMANTICS_PROPERTY,
    Relation,
    Semantics,
    UnityCatalogSemantics,
    fingerprint,
)
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

# What is found in free text, by the engine and by the view's function alike:
# the text, the real values in it, and the text a masked reader of a view is
# shown. The engine shows a pseudonym where the view shows a placeholder, and
# both show a UUID and an AWS account by their last four characters.
FOUND_IN_TEXT: Tuple[Tuple[str, Tuple[str, ...], str], ...] = (
    ("mail ada@example.com now", ("ada@example.com",), "mail <address> now"),
    (
        "about 0f8fad5b-d9cb-469f-a165-70867728950e",
        ("0f8fad5b-d9cb-469f-a165-70867728950e",),
        "about ********-****-****-****-********950e",
    ),
    (
        "tenant 0F8FAD5BD9CB469FA16570867728950E.",
        ("0F8FAD5BD9CB469FA16570867728950E",),
        "tenant ****************************950E.",
    ),
    (
        "arn:aws:iam::123456789012:role/reader,",
        ("123456789012", "role/reader"),
        "<resource>,",
    ),
    ("by arn:aws:sts::123456789012:assumed-role/Ops/jofake.", ("jofake",), "by <resource>"),
    ("in arn:aws:sso:::permissionSet/ssoins-fake/ps-fake", ("ssoins-fake",), "in <resource>"),
    # Of any other ARN only the account is masked.
    (
        "arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc",
        ("123456789012",),
        "arn:aws:ec2:eu-west-1:********9012:instance/i-0abc",
    ),
    ("123456789012-compute", ("123456789012",), "********9012-compute"),
    ("account 1234-5678-9012.", ("1234-5678-9012",), "account ****-****-9012."),
    ("ocid1.instance.oc1.phx.abcdefgh", ("abcdefgh",), "<ocid>"),
    ("OCID1.TENANCY.OC1..AAAAEXAMPLE", ("AAAAEXAMPLE",), "<ocid>"),
    ("project acme-prod-1,", ("acme-prod-1",), "project <project>,"),
    ("Project: acme-prod-1,", ("acme-prod-1",), "Project: <project>,"),
    ("gcp project=acme-prod-1;", ("acme-prod-1",), "gcp project=<project>;"),
    ("project_id: acme-prod-1", ("acme-prod-1",), "project_id: <project>"),
    ("10.1.2.3/24 and 2001:db8::8a2e:370:7334", ("10.1.2.3", "2001:db8"), "<ip>/24 and <ip>"),
    ("2001:db8:85a3:0:0:8a2e:370:7334 at 10:15:30;", ("2001:db8",), "<ip> at 10:15:30;"),
    (
        "Owner on /subscriptions/0f8fad5b-d9cb-469f-a165-70867728950e/resourceGroups/rg-pay"
        "/providers/Microsoft.Compute/virtualMachines/vm-pay-01 (x)",
        ("0f8fad5b", "rg-pay", "vm-pay-01"),
        "Owner on <resource> (x)",
    ),
    (
        "/SUBSCRIPTIONS/0f8fad5b-d9cb-469f-a165-70867728950e/resourceGroups/rg-pay",
        ("0f8fad5b", "rg-pay"),
        "<resource>",
    ),
    (
        "(projects/acme-prod-1/zones/a/instances/vm-1)",
        ("acme-prod-1", "vm-1"),
        "(<resource>)",
    ),
    ("on sql07.corp.example.com.", ("sql07", "corp.example"), "on <host>."),
    ("behind WEB01.corp", ("WEB01",), "behind <host>"),
    ("db_01.corp.example.com", ("db_01", "corp.example"), "<host>"),
    ("_ldap._tcp.dc01.corp.example.com", ("dc01", "corp.example"), "<host>"),
    ("*.apps.corp.example.com", ("apps", "corp.example"), "*.<host>"),
    ("-db.corp.example.com", ("db.corp", "corp.example"), "<host>"),
    ("fs01.corp.example.com_backup", ("fs01", "corp.example"), "<host>_backup"),
    ("fs01.corp.example.com-old", ("fs01", "corp.example"), "<host>-old"),
    ("m\u00fcnchen.corp.example.com", ("nchen", "corp.example"), "<host>"),
    ("\U0001d538pp01.corp.example.com", ("pp01", "corp.example"), "<host>"),
    ("sql07.example.eu", ("sql07",), "<host>"),
    ("sql07.corp.example.ai", ("sql07",), "<host>"),
    ("sql07.acme.global", ("sql07", "acme"), "<host>"),
    ("dc01.acme.ad", ("dc01", "acme"), "<host>"),
    ("db01.acme.prod and db01.acme.lab", ("db01", "acme"), "<host> and <host>"),
    ("host1.prod, host2.LAB.", ("host1", "host2"), "<host>, <host>."),
    ("compute.googleapis.com.corp.example.com", ("corp.example",), "<host>"),
    ("nas01.home.arpa", ("nas01",), "<host>"),
    ("::ffff:a01:203 and [::ffff:c0a8:101]:443", ("a01:203", "c0a8"), "<ip> and [<ip>]:443"),
    (
        "under /providers/Microsoft.Management/managementGroups/mg-fakeco/x",
        ("mg-fakeco",),
        "under <resource>",
    ),
    # At the end of a sentence, before a colon, and joined to a word by a
    # hyphen: each is a value of its own.
    ("Allowed from 10.20.30.40.", ("10.20.30.40",), "Allowed from <ip>."),
    ("range 10.20.30.40-10.20.30.49.", ("10.20.30.4",), "range <ip>-<ip>."),
    ("...10.20.30.40 was seen", ("10.20.30.40",), "...<ip> was seen"),
    ("Peer fd00:1:2:3::40.", ("fd00:1:2:3",), "Peer <ip>."),
    ("Peer fd00:1:2:3::40: up", ("fd00:1:2:3",), "Peer <ip>: up"),
    ("note.2001:db8::8a2e:370:7334. end", ("2001:db8",), "note.<ip>. end"),
    (
        "Logs go to DefaultWorkspace-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0-WEU.",
        ("0f1e2d3c", "a5b4c3d2e1f0"),
        "Logs go to DefaultWorkspace-********-****-****-****-********e1f0-WEU.",
    ),
    (
        "Identity mi-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 has Owner",
        ("0f1e2d3c",),
        "Identity mi-********-****-****-****-********e1f0 has Owner",
    ),
    (
        "Bucket backup-0f1e2d3c4b5a69788796a5b4c3d2e1f0 is public",
        ("0f1e2d3c",),
        "Bucket backup-****************************e1f0 is public",
    ),
    (
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0-backup",
        ("0f1e2d3c",),
        "********-****-****-****-********e1f0-backup",
    ),
    # A letter that is no hexadecimal digit does not hold a UUID in.
    (
        "kv0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0prod",
        ("0f1e2d3c",),
        "kv********-****-****-****-********e1f0prod",
    ),
    (
        "tenant=T0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0Z",
        ("0f1e2d3c",),
        "tenant=T********-****-****-****-********e1f0Z",
    ),
    ("account acct-123456789012.", ("123456789012",), "account acct-********9012."),
    ("Owner: jos\u00e9.fakename@example.com", ("fakename", "jos\u00e9"), "Owner: <address>"),
    ("Owner: \u00e9milie.fakename@example.com.", ("fakename", "\u00e9milie"), "Owner: <address>"),
    ("Owner: fake_user@_svc.example.com", ("fake_user", "_svc"), "Owner: <address>"),
    ("Owner: fake.user@m\u00fcnchen.example.de", ("fake.user", "nchen"), "Owner: <address>"),
    # Quotes, dashes, spaces and stops of any alphabet end a value as ASCII
    # ones do, and are kept beside it.
    (
        "Backups go to \u201csql07.corp.example.com\u201d.",
        ("sql07",),
        "Backups go to \u201c<host>\u201d.",
    ),
    ("sql07.corp.example.com\u2019s disk is full", ("sql07",), "<host>\u2019s disk is full"),
    (
        "Primary \u2014 sql07.corp.example.com\u2014failed over",
        ("sql07",),
        "Primary \u2014 <host>\u2014failed over",
    ),
    (
        "\u670d\u52a1\u5668 sql07.corp.example.com\u3002",
        ("sql07",),
        "\u670d\u52a1\u5668 <host>\u3002",
    ),
    ("Ziel: \u00absql07.corp.example.com\u00bb", ("sql07",), "Ziel: \u00ab<host>\u00bb"),
    *(
        (
            f"Host{mark}sql07.corp.example.com{mark}is down",
            ("sql07",),
            f"Host{mark}<host>{mark}is down",
        )
        for mark in (
            "\u2009",
            "\u202f",
            "\u3000",
            "\u200b",
            "\u2026",
            "\u00b7",
            "\u2022",
            "\uff0c",
            "\u00bf",
            "\u2013",
        )
    ),
    (
        "Mail fake.owner@example.com\u2014ask first",
        ("fake.owner",),
        "Mail <address>\u2014ask first",
    ),
    (
        "Mail \u201cfake.owner@example.com\u201d today",
        ("fake.owner",),
        "Mail \u201c<address>\u201d today",
    ),
    (
        "Owner\u2014fake.admin@example.com\u2014since March",
        ("fake.admin",),
        "Owner\u2014<address>\u2014since March",
    ),
    # A script written without spaces puts its next word straight after a
    # host (Chinese, Japanese, Korean, Thai), and so may a mark or a digit of
    # another script stand there: the host ends where its last label does.
    *(
        (
            f"{before}sql07.corp.example.com{after}",
            ("sql07", "corp.example"),
            f"{before}<host>{after}",
        )
        for before, after in (
            ("", "\u5df2\u505c\u673a"),
            ("", "\u306f\u505c\u6b62\u4e2d"),
            ("\u30b5\u30fc\u30d0\u30fc ", "\u3067\u3059"),
            ("", "\uc774 \uc911\ub2e8\ub428"),
            ("", "\u0e25\u0e48\u0e21"),
            ("", "\u0663"),
            ("", "\u0301 x"),
            ("", "\u00e9t\u00e9"),
        )
    ),
    # A script written without spaces runs on into an address: its letters
    # are taken with it, and nothing of it is left.
    (
        "\u8bf7\u8054\u7cfbfake.admin@example.com\u83b7\u53d6",
        ("fake.admin", "example.com"),
        "<address>",
    ),
    # Without its hyphens, a UUID is held in by a hexadecimal digit only.
    ("idx0f1e2d3c4b5a69788796a5b4c3d2e1f0", ("0f1e2d3c",), "idx****************************e1f0"),
    ("0f1e2d3c4b5a69788796a5b4c3d2e1f0xyz", ("0f1e2d3c",), "****************************e1f0xyz"),
)
# The names of people, accounts and directories that text writes in a shape
# of their own: the text, what a masked reader of a view is shown, and the
# real values in the order they stand, each replaced by the engine with the
# pseudonym of a name (a pair is a Windows domain and its account).
NAMES_IN_TEXT: Tuple[Tuple[str, str, Tuple[Union[str, Tuple[str, str]], ...]], ...] = (
    (
        "Bind as CN=Jo Fake,OU=Staff,DC=corpfake,DC=example",
        "Bind as CN=<name>,OU=<name>,DC=<name>,DC=<name>",
        ("Jo Fake", "Staff", "corpfake", "example"),
    ),
    (
        "dn: uid=jfake, ou=People, o=Corpfake, c=GB. Then retry",
        "dn: uid=<name>, ou=<name>, o=<name>, c=<name>. Then retry",
        ("jfake", "People", "Corpfake", "GB"),
    ),
    (
        "(CN=Fake\\, Jo+SN=Fake,OU=Staff)",
        "(CN=<name>+SN=<name>,OU=<name>)",
        ("Fake\\, Jo", "Fake", "Staff"),
    ),
    # Written without commas, and the last of a clause: replaced to its end.
    ("member CN=Jo Fake OU=Staff; next", "member CN=<name>; next", ("Jo Fake OU=Staff",)),
    ("sAMAccountName=jfake.adm", "sAMAccountName=<name>", ("jfake.adm",)),
    (
        "CN=web01.corp.example.com,DC=corpfake",
        "CN=<name>,DC=<name>",
        ("web01.corp.example.com", "corpfake"),
    ),
    (
        "CN=J\u00fcrgen F\u00e4ke,OU=K\u00f6ln",
        "CN=<name>,OU=<name>",
        ("J\u00fcrgen F\u00e4ke", "K\u00f6ln"),
    ),
    (
        "Run as CORPFAKE\\svc-fake on logon.",
        "Run as <login> on logon.",
        (("CORPFAKE", "svc-fake"),),
    ),
    (
        "owners: corp.fake.example\\jo.fake, CORPFAKE\\j\u00fcrgen$",
        "owners: <login>, <login>",
        (("corp.fake.example", "jo.fake"), ("CORPFAKE", "j\u00fcrgen$")),
    ),
    ("owner:CORPFAKE\\jofake here", "owner:<login> here", (("CORPFAKE", "jofake"),)),
    # A colon ends an account, and so does what closes the text around it.
    ("as CORPFAKE\\jofake:admin here", "as <login>:admin here", (("CORPFAKE", "jofake"),)),
    ("[CORPFAKE\\jofake]=x", "[<login>]=x", (("CORPFAKE", "jofake"),)),
    ("mount ftp://jofake!@fileserver/in", "mount ftp://<user>@fileserver/in", ("jofake!",)),
    ("see sftp://svc!fake@files.corpfake.example", "see sftp://<user><address>", ("svc!",)),
    # The user after two slashes with no scheme, and after the two slashes
    # that JSON writes with a backslash before each.
    ("mount //jofake!@fileserver/in", "mount //<user>@fileserver/in", ("jofake!",)),
    (
        "see https:\\/\\/jofake!@fileserver\\/in",
        "see https:\\/\\/<user>@fileserver\\/in",
        ("jofake!",),
    ),
    # A name as OpenSSL writes it, with spaces around each equals sign.
    (
        "subject= C = GB, O = Fake Ltd, CN = jo.fake",
        "subject= C = <name>, O = <name>, CN = <name>",
        ("GB", "Fake Ltd", "jo.fake"),
    ),
    ("CN = Jo Fake, OU = Staff", "CN = <name>, OU = <name>", ("Jo Fake", "Staff")),
    ("/C=GB/O=Fake Ltd/CN=Jo Fake", "/C=<name>/O=<name>/CN=<name>", ("GB", "Fake Ltd", "Jo Fake")),
    # A value between quotes holds its comma.
    ('CN="Fake, Jo",OU=Staff', "CN=<name>,OU=<name>", ('"Fake, Jo"', "Staff")),
    ('owner CN="Fake, Jo" today', "owner CN=<name> today", ('"Fake, Jo"',)),
    # The last part of a name has no part after it.
    ("CN=Jo Fake. OU=Staff", "CN=<name>. OU=<name>", ("Jo Fake", "Staff")),
    ("uid=jfake01;dc=corpfake", "uid=<name>;dc=<name>", ("jfake01", "corpfake")),
    # A domain with an underscore, two backslashes as JSON writes one, and
    # the full stop that stands for the machine itself.
    ("CORP_FAKE\\jofake", "<login>", (("CORP_FAKE", "jofake"),)),
    ('{"owner":"CORPFAKE\\\\jofake"}', '{"owner":"<login>"}', (("CORPFAKE", "jofake"),)),
    ("as .\\localfake here", "as <login> here", ((".", "localfake"),)),
    ("user 'CORPFAKE\\jofake'", "user '<login>'", (("CORPFAKE", "jofake"),)),
    # A drive letter is a path only where a backslash follows it.
    ("owner D:CORPFAKE\\jofake", "owner D:<login>", (("CORPFAKE", "jofake"),)),
)
# A URL that names a password: the user, the password and the host are one
# address, whatever the host is written as and whatever the password holds
# but a space or a slash, which a URL escapes (RFC 3986).
CREDENTIALS_IN_URLS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = tuple(
    (f"{before}{user}:{password}@{host}{after}", f"{before}<address>{after}", (user, password))
    for before, after in (
        ("Pull from https://", "/x.git nightly"),
        ("mount smb://", ""),
        ("see //", ":8443/x?y=1"),
        ("url https:\\/\\/", "\\/x"),
    )
    for user, password in (
        ("svcfake", "pwfake123"),
        ("jo!fake", "pw"),
        ("jofake", "p!w!"),
        ("svcfake", "pw@fake"),
        ("svcfake", 'pw%2F<fake>:"1'),
        ("", "pwfake123"),
    )
    for host in (
        "repo.corpfake.example",
        "fileserver",
        "10.20.30.40",
        "[2001:db8::fa:1]",
        "[2001:db8:85a3:0:0:8a2e:370:7334]",
        "[::1]",
        "[fe80::1%eth0]",
        "",
    )
)
# What only looks like one of them, and stays in both.
NO_NAMES_IN_TEXT = (
    # An assignment is no part of a name: a key that names nobody alone
    # stands beside no other part, and a number is nobody's name.
    "uid=1000 gid=1000 groups=4",
    "serial SN=ABC123 rack 4 row 2 is to be decommissioned next month",
    "set mail=on and restart the agent before the nightly run",
    "find ou=fakevalue, then",
    "set CN=1 to enable",
    "x=y, c=d",
    "data centre dc=eu-west-1 primary ... WHERE ou=5 and street=cred",
    # What a backslash escapes between two sentences, and a class of a
    # regular expression.
    "Step one.\\nStep two.\\tThree.\\r\\nRestart the service",
    "match \\d+ then name\\s+value and \\w+\\b and ratio n\\m",
    # A path from its drive to its end, spaces in a step and each backslash
    # written twice included; a UNC path keeps all but its server
    # (``UNC_IN_TEXT``).
    "Install to C:\\Program Files\\Fake then run it",
    "C:\\Program Files (x86)\\Fake\\bin\\tool.exe and D:\\data\\file.csv is loaded",
    "C:\\\\Users\\\\Public\\\\file.txt and \\\\localhost\\share",
    "See C:\\Users\\Public\\file.txt and dir\\sub\\file",
    "if C=5, then E=mc2; set O=1 and L=2",
    "ISBN=12345 and BACKUP_DC=primary and x.ou=y",
    # A key that ends a longer word is none.
    "fluid=water, liquid=oil and squid=proxy",
    "https://edgefake01:8443/x and http://localhost:8080/a?b=c:d",
    "ftp://hostfake/in and scheme:// and https://hostfake:/x",
    "a regex \\d+ and a newline \\n",
)
# What may be a value or ordinary text and is still taken for the value, the
# few cases ADR 0061 lists: the text, and what a masked reader of a view is
# shown.
TAKEN_FOR_A_NAME = (
    ("TODO\\fixme", "<login>"),
    ("project: plan-ahead", "project: <project>"),
    ("the project plan-2b is late", "the project <project> is late"),
    ("go to example.com\\docs", "go to <login>"),
    ("uid=svc_backup", "uid=<name>"),
    ("see v2.api.dev and feature.flags.app", "see <host> and <host>"),
)
# A UNC path keeps all but the name of its server, which is a host's.
UNC_IN_TEXT = (
    ("see \\\\filesrv\\share\\dir", "see \\\\<host>\\share\\dir", "filesrv"),
    (
        "\\\\fileserver\\share\\dir one\\file.txt",
        "\\\\<host>\\share\\dir one\\file.txt",
        "fileserver",
    ),
    (
        '{"path":"\\\\\\\\filesrv\\\\share\\\\Program Files\\\\tool.exe"}',
        '{"path":"\\\\\\\\<host>\\\\share\\\\Program Files\\\\tool.exe"}',
        "filesrv",
    ),
    ("map \\\\FILESRV01\\c$ now", "map \\\\<host>\\c$ now", "FILESRV01"),
)
# The account of a home directory, and what every machine has, which stays.
HOMES_IN_TEXT = (
    ("profile /home/jofake/.bashrc", "profile /home/<user>/.bashrc", "jofake"),
    ("in /Users/jo.fake/Library", "in /Users/<user>/Library", "jo.fake"),
    ("ran ~jofake/bin/run.sh", "ran ~<user>/bin/run.sh", "jofake"),
    ("see https://example.org/~jofake/notes", "see https://example.org/~<user>/notes", "jofake"),
    ("C:\\Users\\Jo Fake\\Desktop\\x.txt", "C:\\Users\\<user>\\Desktop\\x.txt", "Jo Fake"),
    ("at C:\\Users\\jfake.", "at C:\\Users\\<user>.", "jfake"),
    # A backslash JSON doubled is one: no server stands after a drive letter.
    (
        '{"home":"C:\\\\Users\\\\jofake\\\\file.txt"}',
        '{"home":"C:\\\\Users\\\\<user>\\\\file.txt"}',
        "jofake",
    ),
    ("C:\\Users\\Public\\x and /home/user/x and ~/x", "", ""),
)
# What stays in both: public names a reader needs, and what only looks like a
# host. A host under a suffix that is not listed, or named by one word, stays
# too: that is the limit of finding a name by its shape.
KEPT_IN_TEXT = (
    "see github.com and example.org",
    "table main.sales.orders in file notes.tar.gz at version 1.2.3",
    "//compute.googleapis.com/ and lambda.amazonaws.com and eu.gcr.io",
    "topology.kubernetes.io/zone, app.kubernetes.io/name, rbac.authorization.k8s.io",
    "docs.aws.amazon.com learn.microsoft.com dev.azure.com mcr.microsoft.com www.python.org",
    "Microsoft.Compute/virtualMachines",
    "arn:aws:iam::aws:policy/ReadOnlyAccess",
    "Resource arn:aws:s3:::*",
    "figure 202611010000.5 and 1234567890123 and v1.123456789012",
    "the project is late; projects are",
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "one word host sqlprod07, sql07.ad.acme, db01.corp.example.systems, acme.eu, acme.ai",
    "OID 1.3.6.1.4.1.311, build 10.20.30.40.5 and 7.10.20.30.40",
    "card 1234-5678-9012-3456 and run 00-1a-2b-3c-4d-5e-6f",
    # A MAC address is no approved kind, and neither is what only an ARN of
    # no identity names.
    "nic 00:1a:2b:3c:4d:5e, NIC 02-00-5e-10-20-30: up and nic 001A.2B3C.4D5E",
    "nic-02-00-5e-10-20-30-eth0",
    "in arn:aws:s3:::ledger-archive. and arn:aws:sqs:eu-west-1::orders",
    # A host under a public domain is kept, an estate's own too unless its
    # tree holds it, and so is a vendor's own endpoint under a suffix its
    # customers' hosts are named under (ADR 0061).
    "db01.corp.k8s.io, secret-db.internal.googleapis.com and s3.eu-west-1.amazonaws.com",
    # A UUID's digits run on into another hexadecimal digit: no UUID.
    "digest a0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 and 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0b",
    "id0f1e2d3c4b5a69788796a5b4c3d2e1f0 and commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
)
# Each kind of value the scrubs find, with what a view shows for it, and
# what text writes before it and after it: the end of a sentence, a colon,
# brackets and quotes, and a word it is joined to by a hyphen. Every value is
# replaced in each, by the engine and by the views alike.
VALUES_IN_SENTENCES: Tuple[Tuple[str, str], ...] = (
    ("10.20.30.40", "<ip>"),
    ("fd00:1:2:3::40", "<ip>"),
    ("2001:db8:85a3:0:0:8a2e:370:7334", "<ip>"),
    ("fe80::1ff:fe23:4567:890a", "<ip>"),
    ("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "********-****-****-****-********e1f0"),
    ("0F1E2D3C4B5A69788796A5B4C3D2E1F0", "****************************E1F0"),
    ("123456789012", "********9012"),
    ("1234-5678-9012", "****-****-9012"),
    ("ada.fakename@example.com", "<address>"),
    ("jos\u00e9.fakename@example.com", "<address>"),
    ("fake_user@_svc.example.com", "<address>"),
    ("sql07.corp.example.com", "<host>"),
)
BEFORE_A_VALUE = ("", " ", "(", "[", "'", '"', ": ", ":", "=", "Owner ", "...", "\n")
AFTER_A_VALUE = ("", " ", ".", ",", ";", ":", ": up", ")", "]", "'", '"', "!", "?", ". Next")
JOINED_TO_A_WORD = (
    "mi-{}",
    "backup-{}",
    "Interface-{}",
    "DefaultWorkspace-{}-WEU",
    "{}-backup",
    "{}-eth0",
    "{}_old",
)
# Every character beyond ASCII that is no letter, mark or digit: punctuation,
# symbols, spaces and controls of every alphabet. Each ends a value, on
# either side of it, as a space does.
NOT_A_LETTER = tuple(
    chr(code)
    for code in range(0x80, 0x110000)
    if unicodedata.category(chr(code))[0] in "PSZ"
    or unicodedata.category(chr(code)) in ("Cc", "Cf")
)
MASKING = ViewMasking("masking-scope", "masking-key", "ardoq-sync unmasked")
GROUPED = ViewMasking("masking-scope", "masking-key", "data stewards")
VIEW = Relation("arch", "gold", "v_things")
SEMANTICS = Semantics(
    "Things.", (("name", "The name."), ("region", "Where."), ("actual_cost", "Cost."))
)
BODY = "SELECT name, region, actual_cost FROM `arch`.`gold`.`things`"
SRC = Path(__file__).resolve().parents[1] / "src" / "ardoq_sync"


def _ending(run: "re.Pattern[str]", text: str) -> str:
    """The run of ``run``'s characters ``text`` ends with."""
    found = [match for match in run.finditer(text) if match.end() == len(text)]
    return found[-1].group(0) if found else ""


class Source:
    """A settings source holding the given settings."""

    def __init__(self, **values: str) -> None:
        self._values = values

    def get_secret(self, name: str) -> Optional[str]:
        return self._values.get(name)


class Warehouse:
    """Records each statement; describes a query as ``columns`` and reports
    ``stored`` as the view's fingerprint."""

    def __init__(
        self,
        columns: List[Tuple[str, str]],
        stored: Optional[str] = None,
        member: object = "true",
        fingerprint_of_key: object = None,
        fail_on: Optional[str] = None,
    ) -> None:
        self.fail_on = fail_on
        self.fingerprint_of_key = fingerprint_of_key
        self.columns = columns
        self.stored = stored
        # What the warehouse answers when asked whether the publisher is in the group.
        self.member = member
        self.calls: List[Tuple[str, Optional[Mapping[str, str]]]] = []

    def execute(
        self, statement: str, parameters: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        self.calls.append((statement, parameters))
        if self.fail_on and statement.startswith(self.fail_on):
            raise IntegrationError("warehouse unavailable")
        if statement == PROPERTY_READ:
            value = self.stored or f"Table does not have property {SEMANTICS_PROPERTY}"
            # The value alone: what a SQL warehouse answers of a view.
            return [[value]]
        if statement.startswith("SELECT is_account_group_member("):
            return [[self.member]]
        if statement.startswith("SELECT substr("):
            return [[self.fingerprint_of_key]]
        if statement.startswith("DESCRIBE QUERY"):
            return [[name, data_type, None] for name, data_type in self.columns]
        return []

    def starting(self, prefix: str) -> List[str]:
        return [statement for statement, _ in self.calls if statement.startswith(prefix)]


def semantics(
    warehouse: Warehouse,
    masking: Optional[ViewMasking],
    unmasking: Optional[Callable[[], None]] = None,
) -> UnityCatalogSemantics:
    return UnityCatalogSemantics(warehouse, masking, unmasking)  # type: ignore[arg-type]


class TestFunctions(unittest.TestCase):
    def test_each_function_is_created_before_the_ones_that_call_it(self) -> None:
        statements = MASKING.function_statements("arch", "gold")
        names = [s.split("(")[0].rsplit(".", 1)[1].strip("`") for s in statements]
        self.assertEqual(
            names,
            [
                f"{FUNCTION_PREFIX}{name}"
                for name in ("digest", "name", "email", "id", "text", "ip", "cost_factor")
            ],
        )
        for statement in statements:
            self.assertTrue(
                statement.startswith("CREATE OR REPLACE FUNCTION `arch`.`gold`.`ardoq_mask_")
            )
        for position, statement in enumerate(statements):
            for later in names[position + 1 :]:
                self.assertNotIn(f"`{later}`", statement)

    def test_the_key_is_read_as_a_secret_and_never_written(self) -> None:
        digest = MASKING.function_statements("arch", "gold")[0]
        self.assertIn("secret('masking-scope', 'masking-key')", digest)
        # The two pads of HMAC and SHA-256 twice: the construction the warehouse ran.
        self.assertIn("^ 54", digest)
        self.assertIn("^ 92", digest)
        self.assertEqual(digest.count("sha2("), 2)
        for statement in MASKING.function_statements("arch", "gold")[1:]:
            self.assertNotIn("secret(", statement)

    def test_the_functions_hold_no_backslash(self) -> None:
        # A SQL string literal would need one doubled, and a pattern that lost
        # one would match something else.
        for statement in MASKING.function_statements("arch", "gold"):
            self.assertNotIn("\\", statement)

    def test_an_unspecified_address_is_kept_and_a_prefix_survives(self) -> None:
        ip = MASKING.function_statements("arch", "gold")[5]
        kept = ", ".join(f"'{address}'" for address in sorted(text_patterns.KEPT_ADDRESSES))
        shapes = text_patterns.KEPT_IPV4_SHAPES
        self.assertIn(
            f"IN ({kept}) OR v RLIKE '{text_patterns.MAC_PATTERN}' OR (regexp_replace(v, "
            f"'[0-9.]', '') = '' AND v RLIKE '^(?:{shapes})$') THEN v",
            ip,
        )
        for address in ("0.0.0.0", "0.0.0.0/0", "::", "::/0", "127.0.0.1", "10.0.0.0/8"):  # noqa: S104
            self.assertIn(f"'{address}'", ip)
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        # Well-known addresses, masks and the loopback and multicast ranges
        # are no estate's.
        well_known = ("169.254.169.254", "8.8.8.8", "255.255.255.0", "0.0.0.255", "127.0.0.53")
        for address in (*text_patterns.KEPT_ADDRESSES, "00:1a:2b:3c:4d:5e", *well_known):
            self.assertEqual(engine.address(address), address)
        for address in ("255.255.255.1", "0.0.0.254", "224.0.1.1"):
            self.assertNotEqual(engine.address(address), address)
        self.assertNotEqual(engine.address("10.1.2.3"), "10.1.2.3")
        self.assertIn("concat('10.', ", ip)
        self.assertIn("concat('fd00:', ", ip)
        self.assertIn("regexp_extract(v, '(/[0-9]+)?$', 1)", ip)

    def test_an_identifier_column_shows_what_the_engine_shows(self) -> None:
        # Each WHEN of the SQL as the warehouse reads it: the length, then a
        # pattern found anywhere, whose $ Java also matches before a last
        # line break; anything else is the keyed pseudonym.
        statements = MASKING.function_statements("arch", "gold")
        statement = next(text for text in statements if "`ardoq_mask_id`(v STRING)" in text)
        branches = re.findall(
            r"WHEN length[(]v[)] = ([0-9]+) AND v RLIKE '([^']+)' "
            r"THEN concat[(]'([*-]+)', right[(]v, ([0-9]+)[)][)]",
            statement,
        )
        self.assertEqual(len(branches), len(text_patterns.SHOWN_LAST_VALUES))
        java_end = r"(?=(?:\r\n|[\n\r\u0085\u2028\u2029])?\Z)"

        def in_sql(value: str) -> str:
            for length, pattern, hidden, shown in branches:
                java = re.compile(pattern.removesuffix("$") + java_end)
                if len(value) == int(length) and java.search(value):
                    return hidden + value[-int(shown) :]
            return "keyed"

        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for value in (
            "0f8fad5b-d9cb-469f-a165-70867728950e",
            "0F8FAD5BD9CB469FA16570867728950E",
            "123456789012",
            "1234-5678-9012",
            "12345678901",
            "1234567890123",
            "{0f8fad5b-d9cb-469f-a165-70867728950e}",
            "123456789012\n",
            "123456789012\r\n",
            "1234-5678-9012\n",
            "0f8fad5bd9cb469fa16570867728950e\n",
            " 123456789012",
            "TAGFAKE77",
        ):
            with self.subTest(value=value):
                shown = engine.shown_identifier(value)
                expected = shown if engine.shown_in_part(value) else "keyed"
                self.assertEqual(in_sql(value), expected)

    def test_an_empty_value_and_a_word_for_no_value_stay_as_they_are(self) -> None:
        # As the engine keeps a source's word for having no value
        # (``names.PLACEHOLDERS``), whatever the capitals of its letters A
        # to Z: both fold those alone, so they agree on every other letter.
        words = ", ".join(f"'{word}'" for word in sorted(PLACEHOLDER_WORDS))
        folded = "translate(v, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"
        for statement in MASKING.function_statements("arch", "gold")[1:6]:
            self.assertIn(
                f"CASE WHEN v IS NULL OR v = '' OR {folded} IN ({words}) THEN v", statement
            )
        self.assertEqual(PLACEHOLDER_WORDS, {word.lower() for word in PLACEHOLDERS})
        self.assertTrue(all(word.isascii() for word in PLACEHOLDERS))
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for kind in ("name", "email", "id", "ip", "text", "cost", "name_list"):
            for word in (*PLACEHOLDERS, "NOT REPORTED", "none"):
                with self.subTest(kind=kind, word=word):
                    self.assertEqual(engine.value(kind, word), word)

    def test_the_sql_keeps_the_words_the_engine_keeps_and_no_other(self) -> None:
        # The condition of the functions, run on DuckDB, beside the engine: a
        # word with anything around it, or with a letter beyond ASCII that a
        # fold of Unicode would make one of A to Z, is a value like another.
        statement = MASKING.function_statements("arch", "gold")[1]
        condition = re.search(r"CASE WHEN (.+?) THEN v", statement)
        assert condition is not None
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        database = duckdb.connect()
        kept = (*PLACEHOLDERS, "NOT REPORTED", "none", "nOT kNOWN", "", None)
        masked = (
            " None",
            "None\n",
            "None ",
            "Not  set",
            "Not appl\u0130cable",
            "Un\u212anown",
            "\u0130",
            "Nones",
        )
        for value in (*kept, *masked):
            with self.subTest(value=value):
                # The condition is the package's own SQL, and the value a parameter.
                row = database.execute(
                    f"SELECT {condition.group(1)} FROM (SELECT CAST(? AS VARCHAR) AS v)",  # noqa: S608
                    [value],
                ).fetchone()
                assert row is not None
                self.assertEqual(row[0], value in kept)
                if value:
                    self.assertEqual(engine.value("name", value) == value, value in kept)

    def test_the_fingerprint_follows_the_functions_that_mask(self) -> None:
        # A view whose functions now mask otherwise is rebuilt, and its rows
        # with it, though neither its columns nor its secret changed.
        with patch(f"{views.__name__}.PLACEHOLDER_WORDS", frozenset({"n/a"})):
            changed = MASKING.fingerprint()
        self.assertNotEqual(changed, MASKING.fingerprint())
        self.assertEqual(len(changed), len(MASKING.fingerprint()))

    def test_a_catalog_or_schema_that_is_no_plain_name_is_refused(self) -> None:
        for catalog, schema in (("arch`", "gold"), ("arch", "gold; DROP"), ("", "gold")):
            with self.subTest(catalog=catalog, schema=schema):
                with self.assertRaises(ConfigurationError):
                    MASKING.function_statements(catalog, schema)


TABLE = "`arch`.`gold`.`v_things__masked`"


class TestMaskedRows(unittest.TestCase):
    def rows(self, columns: List[Tuple[str, str]], masking: ViewMasking = MASKING) -> str:
        select = masking.masked_select("arch", "gold", BODY, columns)
        assert select is not None
        return select

    def test_a_plain_column_is_selected_and_a_sensitive_one_is_masked(self) -> None:
        select = self.rows([("name", "string"), ("region", "string"), ("owner_email", "string")])
        self.assertEqual(
            select,
            "SELECT `arch`.`gold`.`ardoq_mask_name`(`name`) AS `name`, `region`, "  # noqa: S608
            "`arch`.`gold`.`ardoq_mask_email`(`owner_email`) AS `owner_email` "
            f"FROM ({BODY}) AS unmasked",
        )

    def test_a_view_with_no_sensitive_column_has_no_masked_rows(self) -> None:
        self.assertIsNone(
            MASKING.masked_select("arch", "gold", BODY, [("region", "string"), ("category", "int")])
        )

    def test_a_cost_keeps_its_type(self) -> None:
        for data_type in ("decimal(18,2)", "double"):
            with self.subTest(data_type=data_type):
                self.assertIn(
                    "CAST(round(`actual_cost` * `arch`.`gold`.`ardoq_mask_cost_factor`(), 2) "
                    f"AS {data_type}) AS `actual_cost`",
                    self.rows([("actual_cost", data_type)]),
                )

    def test_a_whole_cost_is_rounded_as_the_engine_rounds_it_and_never_cut(self) -> None:
        # The engine rounds a whole figure to the nearest, a half to the even
        # one; a cast of a figure rounded to the cent cut the fraction off.
        for data_type in ("bigint", "int"):
            with self.subTest(data_type=data_type):
                self.assertIn(
                    "CAST(bround(`actual_cost` * `arch`.`gold`.`ardoq_mask_cost_factor`()) "
                    f"AS {data_type}) AS `actual_cost`",
                    self.rows([("actual_cost", data_type)]),
                )

    def test_a_cost_held_as_text_reads_as_a_name(self) -> None:
        self.assertIn(
            "`arch`.`gold`.`ardoq_mask_name`(`actual_cost`) AS `actual_cost`",
            self.rows([("actual_cost", "string")]),
        )

    def test_free_text_is_scrubbed(self) -> None:
        self.assertIn(
            "`arch`.`gold`.`ardoq_mask_text`(`message`) AS `message`",
            self.rows([("message", "string")]),
        )

    def scrubbed(self, text: str) -> str:
        """``text`` as the SQL function leaves it. The patterns are Java's in
        the warehouse; none uses what Python reads another way, so they are
        run here as they stand (and were run there, see ``docs/testing.md``)."""
        for pattern, placeholder in SQL_EMBEDDED:
            # The warehouse writes a group ``$1``, Python ``\g<1>``.
            text = re.sub(pattern, re.sub(r"[$]([0-9])", r"\\g<\1>", placeholder), text)
        return text

    def test_the_scrub_finds_in_sql_what_the_engine_finds_in_free_text(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for text, real, in_a_view in FOUND_IN_TEXT:
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                shown = engine.text(text)
                for value in real:
                    self.assertNotIn(value, shown)
                    self.assertNotIn(value, in_a_view)
        for text in (*KEPT_IN_TEXT, *NO_NAMES_IN_TEXT):
            with self.subTest(kept=text):
                self.assertEqual(self.scrubbed(text), text)
                self.assertEqual(engine.text(text), text)

    def test_the_names_of_people_accounts_and_directories_are_replaced_in_both(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for text, in_a_view, real in NAMES_IN_TEXT:
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                # The engine replaces the same runs, each with a pseudonym.
                values = iter(real)

                def shown(
                    found: "re.Match[str]",
                    values: Iterator[Union[str, Tuple[str, str]]] = values,
                ) -> str:
                    if found.group(0) == "<address>":
                        return "<address>"
                    value = next(values)
                    if isinstance(value, tuple):
                        return f"{engine.name(value[0])}\\{engine.name(value[1])}"
                    return engine.name(value)

                expected = re.sub("<name>|<login>|<user>|<address>", shown, in_a_view)
                mails = re.findall("u-[0-9a-f]{12}@masked[.]invalid", engine.text(text))
                for mail in mails:
                    expected = expected.replace("<address>", mail, 1)
                self.assertEqual(engine.text(text), expected)
                self.assertEqual(list(values), [])
                for value in real:
                    for part in value if isinstance(value, tuple) else (value,):
                        self.assertNotIn(part, engine.text(text))
                        self.assertNotIn(part, in_a_view)

    def test_a_url_that_names_a_password_is_one_address_for_every_host(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        self.assertEqual(len(CREDENTIALS_IN_URLS), 4 * 6 * 8)
        for text, in_a_view, real in CREDENTIALS_IN_URLS:
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                shown = engine.text(text)
                self.assertEqual(
                    re.sub("u-[0-9a-f]{12}@masked[.]invalid", "<address>", shown), in_a_view
                )
                for value in real:
                    if value:
                        self.assertNotIn(value, shown)
        # The address is the user at the host: the password is none of it.
        self.assertEqual(
            engine.text("https://svcfake:pwfake@[2001:db8::fa:1]/x"),
            f"https://{engine.email('svcfake@[2001:db8::fa:1]')}/x",
        )
        self.assertEqual(
            engine.text("https://svcfake:other@[2001:db8::fa:1]/x"),
            engine.text("https://svcfake:pwfake@[2001:db8::fa:1]/x"),
        )

    def test_what_may_be_a_name_is_taken_for_one(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for text, in_a_view in TAKEN_FOR_A_NAME:
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                shown = re.sub(
                    "masked-[0-9a-f]{12}[\\\\]masked-[0-9a-f]{12}", "<login>", engine.text(text)
                )
                shown = re.sub("masked-[0-9a-f]{12}", "<name>", shown)
                shown = re.sub("u-[0-9a-f]{12}@masked[.]invalid", "<address>", shown)
                self.assertEqual(shown, re.sub("<project>|<host>", "<name>", in_a_view))

    def test_the_server_of_a_unc_path_and_the_account_of_a_home_are_replaced(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for text, in_a_view, real in (*UNC_IN_TEXT, *HOMES_IN_TEXT):
            with self.subTest(text=text):
                if not real:
                    self.assertEqual(self.scrubbed(text), text)
                    self.assertEqual(engine.text(text), text)
                    continue
                self.assertEqual(self.scrubbed(text), in_a_view)
                self.assertEqual(
                    engine.text(text), re.sub("<host>|<user>", engine.name(real), in_a_view)
                )

    def test_a_key_of_a_distinguished_name_is_kept_as_it_is_written(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        alone = ("CN", "cn", "Cn", "UID", "userPrincipalName", "givenName", "sAMAccountName")
        for key in alone:
            for equals in ("=", " = ", " =", "= "):
                for value in ("Fakevalue", "fake.value", "fake-value2"):
                    text = f"find {key}{equals}{value}, then"
                    self.assertEqual(self.scrubbed(text), f"find {key}{equals}<name>, then")
                    self.assertEqual(
                        engine.text(text), f"find {key}{equals}{engine.name(value)}, then"
                    )
            # A number and no more is nobody's name.
            for number in ("1", "1000"):
                text = f"find {key}={number}, then"
                self.assertEqual(self.scrubbed(text), text)
                self.assertEqual(engine.text(text), text)
        # A single word in small letters is a setting where the key is CN or
        # UID: a person's names are kept where the tree holds them.
        for text in ("cn=config", "set cn=default here", "uid=jdoe", "CN = backup, then"):
            self.assertEqual(self.scrubbed(text), text)
            self.assertEqual(engine.text(text), text)
        # Any other is a key only beside another part of a name.
        for key in ("ou", "dc", "SN", "street", "mail", "st", "O", "L", "C", "E"):
            text = f"find {key}=fakevalue, then"
            self.assertEqual(self.scrubbed(text), text)
            self.assertEqual(engine.text(text), text)
            for beside in (f"{key}=fakevalue,CN=x", f"CN=x,{key}=fakevalue"):
                self.assertNotIn("fakevalue", self.scrubbed(beside))
                self.assertNotIn("fakevalue", engine.text(beside))
        for text, in_a_view in (
            ("O=Corpfake", "O=Corpfake"),
            ("O=Corpfake,C=GB", "O=Corpfake,C=GB"),
            ("CN=x+O=Corpfake", "CN=<name>+O=<name>"),
            ("st=Fakeshire, l=Faketown", "st=Fakeshire, l=Faketown"),
            ("E=jofake", "E=jofake"),
            ("CN=Jo Fake,E=jofake", "CN=<name>,E=<name>"),
            ("E=jofake, O=Corpfake", "E=jofake, O=Corpfake"),
            ("E=jofake, O=Corpfake, OU=Staff", "E=<name>, O=<name>, OU=<name>"),
            ("dc=eu-west-1 primary", "dc=eu-west-1 primary"),
            ("dc=corpfake,dc=example", "dc=<name>,dc=<name>"),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                self.assertEqual(engine.text(text) == text, in_a_view == text)

    def test_a_name_in_a_sentence_leaves_the_sentence(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for text, in_a_view, real in (
            ("the admin CN=Jo is on call", "the admin CN=<name> is on call", "Jo"),
            (
                "the admin CN=Jo Fake is on call this week",
                "the admin CN=<name> is on call this week",
                "Jo Fake",
            ),
            (
                "e.g. the CN=web01.corp.example.com certificate",
                "e.g. the CN=<name> certificate",
                "web01.corp.example.com",
            ),
            ("owner CN=Jo Fake (Admin) since May", "owner CN=<name> since May", "Jo Fake (Admin)"),
            ('owner CN="Fakeson, Joanna" today', "owner CN=<name> today", '"Fakeson, Joanna"'),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                self.assertEqual(engine.text(text), in_a_view.replace("<name>", engine.name(real)))
        # A new line, or a full stop and a space, stands between two parts.
        for text, in_a_view in (
            ("CN=Jo Fake\nOU=Staff\nDC=corpfake", "CN=<name>\nOU=<name>\nDC=<name>"),
            ("CN=Jo Fake. OU=Staff. DC=corpfake", "CN=<name>. OU=<name>. DC=<name>"),
            ("O=Fake Ltd. CN=Jo Fake", "O=<name>. CN=<name>"),
            ("O=Fake Ltd\nCN=Jo Fake", "O=<name>\nCN=<name>"),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), in_a_view)
                self.assertNotIn("Fake", engine.text(text))

    def test_a_mail_address_that_is_the_value_of_a_part_is_one_address(self) -> None:
        # Found first, it ends the part: the key before it is left as text.
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        text = "mail=jo.fake@corpfake.example,OU=Staff"
        self.assertEqual(self.scrubbed(text), "mail=<address>,OU=<name>")
        self.assertEqual(
            engine.text(text),
            f"mail={engine.email('jo.fake@corpfake.example')},OU={engine.name('Staff')}",
        )

    def test_what_was_found_before_ends_a_part_and_is_no_account(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        # An address inside a value: the value ends where the address begins.
        text = "CN=Jo jo.fake@corpfake.example,OU=Staff"
        self.assertEqual(self.scrubbed(text), "CN=<name> <address>,OU=<name>")
        self.assertEqual(
            engine.text(text),
            f"CN={engine.name('Jo')} {engine.email('jo.fake@corpfake.example')}"
            f",OU={engine.name('Staff')}",
        )
        # An account that is the value of a part is that value, replaced once.
        text = "CN=CORPFAKE\\jofake,OU=Staff"
        self.assertEqual(self.scrubbed(text), "CN=<name>,OU=<name>")
        self.assertEqual(
            engine.text(text),
            f"CN={engine.name('CORPFAKE' + chr(92) + 'jofake')},OU={engine.name('Staff')}",
        )

    def test_an_account_may_follow_a_colon_and_a_path_is_none(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        text = "owner:CORPFAKE\\jofake here"
        self.assertEqual(self.scrubbed(text), "owner:<login> here")
        self.assertEqual(
            engine.text(text),
            f"owner:{engine.name('CORPFAKE')}{chr(92)}{engine.name('jofake')} here",
        )
        paths = (
            "Open C:\\Users\\Public\\notes.txt now",
            "see \\\\localhost\\share\\dir",
            "see smb://filesrv/share\\dirfake",
        )
        for path in paths:
            self.assertEqual(self.scrubbed(path), path)
            self.assertEqual(engine.text(path), path)

    def test_the_user_of_a_url_is_read_as_far_as_a_mail_address_begins(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        whole = "ftp://jo.fake@files.corpfake.example/in"
        self.assertEqual(self.scrubbed(whole), "ftp://<address>/in")
        self.assertEqual(
            engine.text(whole), f"ftp://{engine.email('jo.fake@files.corpfake.example')}/in"
        )
        # With a password, the user, the password and the host are one.
        user = "https://svcfake:pw@hostfake/x"
        self.assertEqual(engine.shaped(user), [(8, 27, engine.email("svcfake@hostfake"))])
        # A password too long to be read with them leaves the user to be read
        # by itself.
        for long in (
            "https://svcfake:" + "p" * 300 + "@[2001:db8::fa:1]/x",
            "https://svcfake:" + "p<>" * 100 + "@hostfake/x",
        ):
            with self.subTest(text=long[:24]):
                self.assertTrue(self.scrubbed(long).startswith("https://<user>:"))
                self.assertTrue(engine.text(long).startswith(f"https://{engine.name('svcfake')}:"))

    def test_a_placeholder_the_text_already_holds_is_kept_before_what_is_no_path(self) -> None:
        # Text copied out of a masked environment holds the views' placeholders.
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        for text in (
            "<login>C: drive",
            "was <login>x:y",
            "<login>D:\\dir one\\file",
            "<login>\\\\ and <login>\\\\\\\\",
            "<login>HKLM\\SOFTWARE and <login>HKLM:",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.scrubbed(text), text)
                self.assertEqual(engine.text(text), text)

    def test_a_resource_identifier_ends_where_the_engine_ends_it(self) -> None:
        # A bar, a quote, a bracket and a space of any script end the last
        # part in both; what follows reads as it was written.
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        subscription = "/subscriptions/0f8fad5b-d9cb-469f-a165-70867728950e/resourceGroups/rg-fake"
        role = "arn:aws:iam::123456789012:role/payfake-admin"
        project = "projects/payfake-prod-01/zones/z1/instances/vmfake01"
        for identifier in (subscription, role, project):
            for after in (
                "|kept",
                "'kept",
                "[kept]",
                "]kept",
                "\tkept",
                "\u00a0kept",
                "\u3000kept",
            ):
                text = f"{identifier}{after}"
                with self.subTest(text=text):
                    self.assertEqual(self.scrubbed(text), f"<resource>{after}")
                    shown = engine.text(text)
                    self.assertTrue(shown.endswith(after), shown)
                    self.assertNotIn("fake", shown)

    def test_a_backslash_is_never_a_character_of_a_sql_literal(self) -> None:
        self.assertEqual(sql_pattern("a[.]b"), "'a[.]b'")
        self.assertEqual(
            sql_pattern("a[\\\\]b\\n"), "concat('a[', chr(92), '', chr(92), ']b', chr(92), 'n')"
        )
        with self.assertRaises(ValueError):
            sql_pattern("it's")
        functions = "\n".join(MASKING.function_statements("arch", "gold"))
        self.assertNotIn("\\", functions)
        held = [pattern for pattern, _ in SQL_EMBEDDED if "\\" in pattern]
        self.assertEqual(
            held,
            [
                text_patterns.URL_CREDENTIALS_EMBEDDED,
                SQL_URL_USER,
                text_patterns.MAIL_UNUSUAL_EMBEDDED,
                text_patterns.DN_EMBEDDED,
                *[text_patterns.DN_LAST_EMBEDDED] * text_patterns.DN_LAST_PASSES,
                text_patterns.LOGIN_EMBEDDED,
                SQL_PATH_KEPT,
                text_patterns.UNC_EMBEDDED,
                text_patterns.HOME_EMBEDDED,
                text_patterns.arm_embedded(),
                text_patterns.arn_embedded(),
                text_patterns.gcp_path_embedded(),
                text_patterns.AMOUNT_EMBEDDED,
            ],
        )
        self.assertEqual(functions.count("chr(92)"), sum(p.count("\\") for p in held))

    def test_a_value_is_found_however_the_text_around_it_ends_or_begins(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        address = re.compile(f"{text_patterns.ADDRESS_CHARACTER}+")
        cases = 0
        for value, placeholder in VALUES_IN_SENTENCES:
            texts = [
                f"{before}{value}{after}" for before in BEFORE_A_VALUE for after in AFTER_A_VALUE
            ]
            texts.extend(form.format(value) for form in JOINED_TO_A_WORD)
            for text in texts:
                cases += 1
                with self.subTest(text=text):
                    in_a_view, shown = self.scrubbed(text), engine.text(text)
                    self.assertNotIn(value, in_a_view)
                    self.assertNotIn(value, shown)
                    self.assertEqual(in_a_view.count(placeholder), 1)
                    # What the view keeps around the value, the engine keeps.
                    kept_before, kept_after = in_a_view.split(placeholder)
                    self.assertTrue(shown.startswith(kept_before))
                    self.assertTrue(shown.endswith(kept_after))
                    if not any(form.format(value) == text for form in JOINED_TO_A_WORD):
                        # Nothing around it is taken with it, but what a mail
                        # address may hold, which it runs on into.
                        before, after = text.split(value)
                        if placeholder == "<address>":
                            before = before[: len(before) - len(_ending(address, before))]
                            after = (
                                address.sub("", after, count=1) if address.match(after) else after
                            )
                        self.assertEqual((kept_before, kept_after), (before, after))
        self.assertGreater(cases, 2000)

    def test_a_value_is_found_beside_any_character_that_is_no_letter(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        cases = 0
        for value, placeholder in VALUES_IN_SENTENCES:
            for mark in NOT_A_LETTER:
                text = f"word{mark}{value}{mark}word"
                cases += 1
                in_a_view, shown = self.scrubbed(text), engine.text(text)
                if in_a_view != f"word{mark}{placeholder}{mark}word" or not (
                    value not in shown
                    and shown.startswith(f"word{mark}")
                    and shown.endswith(f"{mark}word")
                ):
                    self.fail(f"U+{ord(mark):04X} beside {placeholder}: {in_a_view!r}, {shown!r}")
        self.assertGreater(cases, 100_000)

    def test_one_address_in_any_punctuation_has_one_pseudonym_and_loses_no_word(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        address = "fake.owner@example.com"
        masked = engine.email(address)
        for before, after in (
            (" ", " "),
            ("\u201c", "\u201d"),
            ("\u00ab", "\u00bb"),
            (" \u2014", "\u2014"),
            ("\u3000", "\u3002"),
            ("(", ")\u2019s"),
            ("\u2009", "\u2026"),
        ):
            text = f"Mail{before}{address}{after}ask first"
            with self.subTest(text=text):
                self.assertEqual(engine.text(text), f"Mail{before}{masked}{after}ask first")
                self.assertEqual(self.scrubbed(text), f"Mail{before}<address>{after}ask first")

    def test_the_letters_are_every_letter_mark_and_digit_and_nothing_else(self) -> None:
        # The table holds each code point that Unicode 15.0 to 17.0 make a
        # letter, a mark or a digit, and none that any of them makes anything
        # else; each Python this runs on holds one of those versions.
        letters = re.compile(f"[{text_patterns.LETTERS}]")
        one = re.compile(text_patterns.ONE_LETTER)
        for code in range(0xA0, 0x110000):
            category = unicodedata.category(chr(code))
            if category == "Cn":
                continue
            inside = letters.fullmatch(chr(code)) is not None
            if inside != (category[0] in "LMN"):
                self.fail(f"U+{code:04X} ({category}) is {'in' if inside else 'out of'} LETTERS")
        # ONE_LETTER is the same class in another shape: both change only at
        # the edges of its ranges, so they agree everywhere when they agree
        # at each edge and beside it.
        spans = text_patterns._LETTER_SPANS  # pyright: ignore[reportPrivateUsage]
        edges = {edge + step for span in spans for edge in span for step in (-1, 0, 1)}
        for code in sorted(edges):
            character = chr(code)
            self.assertEqual(
                one.fullmatch(character) is not None,
                letters.fullmatch(character) is not None,
                f"U+{code:04X}",
            )
        self.assertIsNone(one.fullmatch("a"))
        self.assertEqual(
            len(re.compile(f"(?<!{text_patterns.ONE_LETTER})x").findall("\u00e9x x")), 1
        )

    def test_the_engine_keeps_the_shape_of_what_it_replaces_in_text(self) -> None:
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        text = (
            "Owner on /subscriptions/0f8fad5b-d9cb-469f-a165-70867728950e/resourceGroups/rg-pay"
            "/providers/Microsoft.Compute/virtualMachines/vm-pay-01 "
            "(projects/acme-prod-1/zones/a/instances/vm-1) at 10:15:30"
        )
        shown = engine.text(text)
        self.assertIn(" at 10:15:30", shown)
        self.assertIn("/providers/Microsoft.Compute/virtualMachines/masked-", shown)
        self.assertIn("/zones/a/instances/masked-", shown)
        # A UUID and an AWS account show their last four characters, written
        # either way.
        tenant = "0f8fad5b-d9cb-469f-a165-70867728950e"
        self.assertEqual(engine.text(tenant), "********-****-****-****-********950e")
        self.assertEqual(engine.text(tenant.replace("-", "")), "*" * 28 + "950e")
        self.assertEqual(engine.text("1234-5678-9012"), "****-****-9012")
        # In a component's name each is its keyed pseudonym, which keeps its
        # shape, and a value written two ways is still one value there.
        self.assertEqual(
            engine.text(tenant.replace("-", ""), identity=True),
            engine.identifier(tenant).replace("-", ""),
        )
        account = engine.identifier("123456789012")
        self.assertEqual(
            engine.text("1234-5678-9012", identity=True),
            "-".join((account[:4], account[4:8], account[8:])),
        )
        self.assertEqual(
            engine.text("arn:aws:iam::123456789012:role/x", identity=True),
            f"arn:aws:iam::{account}:role/{engine.name('x')}",
        )
        self.assertEqual(
            engine.text("arn:aws:sso:::permissionSet/ssoins-fake"),
            f"arn:aws:sso:::{engine.name('permissionSet/ssoins-fake')}",
        )
        self.assertEqual(
            engine.text("arn:aws:iam::123456789012:user\\/jofake"),
            f"arn:aws:iam::********9012:user\\/{engine.name('jofake')}",
        )
        self.assertEqual(
            engine.text("arn:aws:iam::123456789012:policy/Fake"),
            "arn:aws:iam::********9012:policy/Fake",
        )
        self.assertEqual(
            engine.text("/SUBSCRIPTIONS/x/resourceGroups/rg-pay"),
            f"/SUBSCRIPTIONS/{engine.identifier('x')}/resourceGroups/{engine.name('rg-pay')}",
        )
        self.assertEqual(
            engine.text("Project: acme-prod-1"), f"Project: {engine.identifier('acme-prod-1')}"
        )
        self.assertTrue(engine.text("OCID1.TENANCY.OC1..AAAAEXAMPLE").startswith("OCID1.TENANCY."))

    def test_the_views_hold_the_patterns_of_the_engine_in_its_order(self) -> None:
        dot = text_patterns.VERSION_DOT
        special = {
            # A tenant's suffix is kept; a version's numbers are kept with
            # its full stops held apart until the addresses are found; what
            # says a figure is money is kept.
            "<host>$1",
            f"$1$2{dot}$3{dot}$4{dot}$5",
            "$1<amount>$2$3$4",
            ".",
        }
        for pattern, placeholder in SQL_EMBEDDED:
            self.assertNotIn("'", pattern)
            if placeholder not in special:
                # A placeholder, asterisks, a group that is kept, or both.
                self.assertRegex(placeholder, "^([$]1)?(<[a-z]+>|[* -]+)?([$]1)?$")
        passes = text_patterns.DN_LAST_PASSES
        shown_last = [
            f"{text_patterns.HIDDEN_PART[kind]}$1"
            for kind in ("uuid", "uuid_bare", "account", "account_dashed", "account_spaced")
        ]
        self.assertEqual(
            [placeholder for _, placeholder in SQL_EMBEDDED if "$" in placeholder],
            ["$1<name>"] * (1 + passes)
            + ["<login>$1", "$1", "$1<host>", "$1<user>", "$1<user>", "$1<user>", *shown_last]
            + ["<host>$1", f"$1$2{dot}$3{dot}$4{dot}$5", "$1<amount>$2$3$4"],
        )
        functions = "\n".join(MASKING.function_statements("arch", "gold"))
        for pattern, placeholder in SQL_EMBEDDED:
            self.assertIn(f"{sql_pattern(pattern)}, '{placeholder}'", functions)
        # Every kind the engine finds has its pattern here, in the engine's order.
        compiled = text_patterns.engine_patterns().embedded
        engine = list(compiled.groupindex)
        self.assertEqual(engine, list(text_patterns.EMBEDDED_KINDS))
        # Before them, what the engine finds another way and in this order:
        # a URL that names a password, the mail address, the user a URL names
        # without one, a mail address written in a rarer form or encoded,
        self.assertEqual(SQL_EMBEDDED[0], (text_patterns.URL_CREDENTIALS_EMBEDDED, "<address>"))
        self.assertEqual(SQL_EMBEDDED[1], (SQL_MAIL, "<address>"))
        self.assertEqual(SQL_EMBEDDED[2], (SQL_URL_USER, "<user>"))
        self.assertEqual(SQL_URL_USER, text_patterns.url_user_embedded("@|<address>"))
        self.assertEqual(text_patterns.URL_USER_EMBEDDED, text_patterns.url_user_embedded("@"))
        self.assertEqual(SQL_EMBEDDED[3], (text_patterns.MAIL_UNUSUAL_EMBEDDED, "<address>"))
        self.assertEqual(SQL_EMBEDDED[4], (text_patterns.MAIL_ENCODED_EMBEDDED, "<address>"))
        # the parts of a distinguished name and those after a part replaced,
        # a Windows account, with the path that is found beside it and kept,
        # the server of a UNC path, the account of a home directory, a
        # Kubernetes service account's name and a personal site's owner.
        self.assertEqual(SQL_EMBEDDED[5], (text_patterns.DN_EMBEDDED, "$1<name>"))
        for index in range(6, 6 + passes):
            self.assertEqual(SQL_EMBEDDED[index], (text_patterns.DN_LAST_EMBEDDED, "$1<name>"))
        rest = SQL_EMBEDDED[6 + passes :]
        self.assertEqual(rest[0], (text_patterns.LOGIN_EMBEDDED, "<login>$1"))
        self.assertEqual(rest[1], (SQL_PATH_KEPT, "$1"))
        self.assertEqual(rest[2], (text_patterns.UNC_EMBEDDED, "$1<host>"))
        self.assertEqual(rest[3], (text_patterns.HOME_EMBEDDED, "$1<user>"))
        self.assertEqual(rest[4], (text_patterns.SERVICE_ACCOUNT_EMBEDDED, "$1<user>"))
        self.assertEqual(rest[5], (text_patterns.PERSONAL_EMBEDDED, "$1<user>"))
        # Then the engine's kinds, with the full stops of a version written
        # back once the addresses are found.
        after_addresses = 6 + engine.index("ipv4") + 1
        self.assertEqual(rest[after_addresses], (dot, "."))
        kinds = [*rest[6:after_addresses], *rest[after_addresses + 1 :]]
        self.assertEqual(len(kinds), len(engine))
        # All but an IPv4 address's prefix length, which a view leaves to
        # read, is the very text the engine compiles; a resource identifier
        # ends where the engine's does.
        same = [pattern for pattern, _ in kinds if pattern in compiled.pattern]
        self.assertEqual(len(same), len(engine) - 1)
        self.assertEqual(kinds[engine.index("ipv4")][0], text_patterns.IPV4_VIEW)
        self.assertEqual(
            text_patterns.IPV4_EMBEDDED.replace("(?:/[0-9]{1,2})?", ""), text_patterns.IPV4_VIEW
        )
        # The public domains an operator adds are the engine's and the view's.
        added = ViewMasking("s", "k", "g", ("vendorfake.example",))
        text = "see docs.vendorfake.example and db01.corpfake.example"
        operator = Pseudonymizer(bytes.fromhex("11" * 32), ("vendorfake.example",))
        self.assertEqual(
            operator.text(text),
            f"see docs.vendorfake.example and {operator.name('db01.corpfake.example')}",
        )
        scrubbed = text
        for pattern, placeholder in sql_embedded(added.public_domains):
            scrubbed = re.sub(pattern, re.sub(r"[$]([0-9])", r"\\g<\1>", placeholder), scrubbed)
        self.assertEqual(scrubbed, "see docs.vendorfake.example and <host>")
        self.assertEqual(self.scrubbed(text), "see <host> and <host>")
        self.assertNotEqual(added.fingerprint(), ViewMasking("s", "k", "g").fingerprint())

    def test_no_pattern_can_take_more_than_one_pass_over_a_long_text(self) -> None:
        # A mail address is looked for from the start of a run of its
        # characters only: without that, a run with no at sign is read again
        # from each of its characters, which is quadratic.
        self.assertTrue(SQL_MAIL.startswith("(?<![A-Za-z0-9._%+#-])"))
        self.assertIn(f"(?<!{text_patterns.ONE_LETTER})(?!", SQL_MAIL)
        # The warehouse recurses once for each repetition of a group that may
        # be given back, so no such group is repeated without a bound. A
        # character class may be, and so may a group that is never given
        # back: that is repeated without recursing (a run of a million letters
        # was read so there, see docs/testing.md).
        for pattern, placeholder in SQL_EMBEDDED:
            with self.subTest(placeholder=placeholder):
                self.assertNotRegex(pattern, r"\)[*+](?![+])")
                self.assertNotRegex(pattern, r"\)[{][0-9]+,[}](?![+])")
        # A second of work on such inputs would be minutes were it quadratic.
        engine = Pseudonymizer(bytes.fromhex("11" * 32))
        size = 120_000
        runs = (
            "a" * size,
            "a." * (size // 2),
            "a-" * (size // 2),
            "x.corp." * (size // 7),
            "a.com." * (size // 6) + "_",
            "/subscriptions" + "/a" * (size // 2),
            "projects/abcdef" + "/a" * (size // 2),
            "1:" * (size // 2),
            "00-" * (size // 3),
            "ab@" * (size // 3),
            "project " * (size // 8),
            "arn:aws:s3:::" * (size // 13),
            "0f8fad5b" * (size // 8),
            "\u00e9" * size,
            "a\u00e9" * (size // 2),
            "\u00e9@" * (size // 2),
            "\u201cword\u201d \u2014 " * (size // 10),
            "\u670d\u52a1\u5668\u3002" * (size // 4),
            ("\u00e9" * 62 + ".") * (size // 63) + "corp",
            "CN=" + "a" * size,
            "CN=a," * (size // 5),
            "O=a " * (size // 4),
            "O=" + "a " * (size // 2) + ",CN=a",
            "O=" + "a." * (size // 2),
            "a\\" * (size // 2),
            "corp\\" + "a." * (size // 2),
            "://" + "a" * size,
            "://a:" * (size // 5),
            "://" + "a:" * (size // 2) + "@",
            "//u:" + "p@" * (size // 2),
            "//u:" + "p" * size,
            "//:@" * (size // 4),
            "//u:p@[" + "1:" * (size // 2),
            "https:\\/\\/" * (size // 8),
            "C:" + "\\a A" * (size // 4),
            "C:\\" + "A " * (size // 2),
            "\\\\" * (size // 2),
            "\\\\srv" + "\\\\a" * (size // 3),
            ".\\" * (size // 2),
            "a_\\\\" * (size // 4),
            "CN = " * (size // 5),
            'CN="' + "a" * size,
            'CN="a",' * (size // 7),
            "CN=a(" * (size // 5),
            "CN=" + "(a" * (size // 2),
            "CN=a/" * (size // 5),
            "O=" + "a/" * (size // 2),
            ">,CN=a" * (size // 6),
            "O=a,O" * (size // 5),
            "uid=1" * (size // 5),
            "O = a. " * (size // 7),
            "<login>C:" * (size // 9),
            "v1.2.3.4 " * (size // 9),
            "Oracle 1.2.3.4 " * (size // 15),
            "1.2.3.4." * (size // 8),
            "::a:b" * (size // 5),
            "a::b:c:" * (size // 7),
            "x@1.2." * (size // 6),
            "git@" + "a." * (size // 2),
            '"' + "a" * size,
            '"a"@' * (size // 4),
            "a@[" + "1" * size,
            "\\\\a" * (size // 3),
            "/home/" * (size // 6),
            "C:\\Users\\" + "a " * (size // 2),
            "~" + "a" * size,
            "CORP%5C" * (size // 7),
            "NT AUTHORITY\\" * (size // 14),
            "CN=a b " * (size // 7),
            "CN=Jo " + "A " * (size // 2),
            "O=a,L=b," * (size // 8),
            "a.b.corp\\" * (size // 10),
            "project a-" * (size // 10),
            "x.kubernetes.io." * (size // 16),
            "CN = CN = " * (size // 10),
            "//u:" + '<>"@' * (size // 4),
            "HKLM\\A " * (size // 8),
            'version="1.' * (size // 11),
        )
        # The whole is timed in this process's own time: on a clock that other
        # work on the machine also moves, a busy runner failed it with every
        # run inside its own budget.
        started = time.process_time()
        for run in runs:
            with self.subTest(run=run[:14]):
                begun = time.monotonic()
                self.assertEqual(len(self.scrubbed(run)) > 0, len(engine.text(run)) > 0)
                # Read once, each takes a fraction of a second; read again
                # from each key or character, it would take many.
                self.assertLess(time.monotonic() - begun, 5.0)
        self.assertLess(time.process_time() - started, 120.0)

    def test_a_sensitive_column_of_another_type_gives_no_value(self) -> None:
        for data_type in ("array<string>", "map<string,string>", "timestamp", "bigint"):
            with self.subTest(data_type=data_type):
                self.assertIn(
                    f"CAST(NULL AS {data_type}) AS `name`", self.rows([("name", data_type)])
                )

    def test_a_list_kind_is_masked_by_its_single_kind(self) -> None:
        known = parse_classification(
            {
                "attributes": {"sensitive": {}, "plain": []},
                "mapper_fields": {},
                "component_names": {"default": "name", "sources": {}},
                "view_columns": {"sensitive": {"addresses": "ip_list"}, "plain": []},
            }
        )
        select = MASKING.masked_select("arch", "gold", BODY, [("addresses", "string")], known)
        assert select is not None
        self.assertIn("`arch`.`gold`.`ardoq_mask_ip`(`addresses`) AS `addresses`", select)

    def test_a_column_the_publisher_masked_itself_is_taken_as_it_was_prepared(self) -> None:
        # An evidence envelope: masked before it is published, and its digest
        # taken over the masked form, so the digest a reader checks is valid.
        select = self.rows(
            [
                ("sha256", "string"),
                ("content", "string"),
                ("masked_sha256", "string"),
                ("masked_content", "string"),
                ("signed", "boolean"),
            ]
        )
        self.assertEqual(
            select.partition(" FROM (")[0],
            "SELECT `masked_sha256` AS `sha256`, `masked_content` AS `content`, "
            "`masked_sha256`, `masked_content`, `signed`",
        )
        self.assertNotIn(FUNCTION_PREFIX, select)

    def test_a_prepared_column_is_masked_as_its_own_kind_says(self) -> None:
        # A finding's summary: the sentence prepared for a masked reader is
        # free text, so it is still masked by the shapes it holds, and it is
        # served in place of the summary and never beside the summary's value.
        select = self.rows(
            [
                ("issue_summary", "string"),
                ("masked_issue_summary", "string"),
                ("severity", "string"),
            ]
        )
        text = "`arch`.`gold`.`ardoq_mask_text`(`masked_issue_summary`)"
        self.assertEqual(
            select.partition(" FROM (")[0],
            f"SELECT {text} AS `issue_summary`, {text} AS `masked_issue_summary`, `severity`",
        )
        self.assertNotIn("(`issue_summary`)", select)
        self.assertNotIn("coalesce", select.partition(" FROM (")[0])

    def test_a_prepared_column_nobody_classified_refuses_the_view(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "masked_name"):
            self.rows([("name", "string"), ("masked_name", "string")])

    def test_a_column_nobody_classified_refuses_the_view(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "never_seen_before"):
            self.rows([("name", "string"), ("never_seen_before", "string")])

    def test_a_column_or_type_that_cannot_be_named_is_refused(self) -> None:
        for columns in ([("na`me", "string")], [("name", "string) --")], []):
            with self.subTest(columns=columns), self.assertRaises(ConfigurationError):
                self.rows(columns)
        with self.assertRaises(ConfigurationError):
            MASKING.guarded_body(BODY, TABLE, [("na`me", "string")])

    def test_a_view_serves_its_query_to_the_group_and_the_masked_rows_to_the_rest(self) -> None:
        body = GROUPED.guarded_body(BODY, TABLE, [("name", "string"), ("region", "string")])
        self.assertEqual(
            body,
            f"SELECT `name`, `region` FROM ({BODY}) AS unmasked "  # noqa: S608
            "WHERE is_account_group_member('data stewards') "
            f"UNION ALL SELECT `name`, `region` FROM {TABLE} "
            "WHERE NOT is_account_group_member('data stewards')",
        )
        self.assertEqual(
            GROUPED.membership_probe(), "SELECT is_account_group_member('data stewards')"
        )

    def test_no_view_calls_anything_that_reads_the_key(self) -> None:
        # Databricks evaluates secret() as the reader: a view that called it, or
        # a function that does, would need the reader to hold READ on the scope.
        body = MASKING.guarded_body(BODY, TABLE, [("name", "string"), ("owner_email", "string")])
        self.assertNotIn("secret(", body)
        self.assertNotIn(FUNCTION_PREFIX, body)

    def test_the_key_is_known_by_a_fingerprint_the_warehouse_works_out(self) -> None:
        self.assertEqual(
            MASKING.key_fingerprint_query("arch", "gold"),
            "SELECT substr(`arch`.`gold`.`ardoq_mask_digest`('fingerprint', 'ardoq-sync'), 1, 16)",
        )

    def test_every_column_a_view_publishes_is_classified(self) -> None:
        # The names are those the published views select; a column added to one
        # without a line in the classification refuses its view (above), and
        # the classification holds no name twice.
        known = load_classification()
        self.assertGreater(len(known.view_columns), 100)
        for column in ("name", "owner_email", "actual_cost", "content", "resource_id"):
            self.assertNotEqual(known.column_kind(column), "plain", column)
        for column in ("region", "category", "check_kind"):
            self.assertEqual(known.column_kind(column), "plain", column)


def configured(**values: str) -> Optional[ViewMasking]:
    return view_masking_from(Source(**values))  # type: ignore[arg-type]


class TestSettings(unittest.TestCase):
    SECRET: Dict[str, str] = {SECRET_SCOPE_SETTING: "scope", SECRET_KEY_SETTING: "key"}

    def test_nothing_set_masks_nothing(self) -> None:
        self.assertIsNone(configured())

    def test_the_scope_the_key_name_and_the_group_go_together(self) -> None:
        found = configured(
            **{
                SECRET_SCOPE_SETTING: " scope-1 ",
                SECRET_KEY_SETTING: "key.1",
                UNMASKED_GROUP_SETTING: " Data Stewards ",
            }
        )
        self.assertEqual(found, ViewMasking("scope-1", "key.1", "Data Stewards"))
        group = {UNMASKED_GROUP_SETTING: "stewards"}
        for values in (
            {SECRET_SCOPE_SETTING: "scope", **group},
            {SECRET_KEY_SETTING: "key", **group},
            {SECRET_SCOPE_SETTING: "sc'ope", SECRET_KEY_SETTING: "key", **group},
            {SECRET_SCOPE_SETTING: "scope", SECRET_KEY_SETTING: "k" * 129, **group},
            group,
        ):
            with self.subTest(values=sorted(values)), self.assertRaises(ConfigurationError):
                configured(**values)

    def test_the_secret_without_the_group_is_refused(self) -> None:
        # The platform reads its own views, so someone must read them unmasked.
        with self.assertRaisesRegex(ConfigurationError, UNMASKED_GROUP_SETTING):
            configured(**self.SECRET)

    def test_a_group_that_is_no_plain_name_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError):
            configured(**self.SECRET, **{UNMASKED_GROUP_SETTING: "x') OR ('1'='1"})

    def test_the_public_domains_an_operator_adds_are_read_with_the_secret(self) -> None:
        setting = public_domains.PUBLIC_DOMAINS_SETTING
        values = {**self.SECRET, UNMASKED_GROUP_SETTING: "stewards"}
        found = configured(
            **values, **{setting: " Vendor.example, docs.partner.example github.com "}
        )
        assert found is not None
        # Lower-cased, in order, and without what the built-in list holds.
        self.assertEqual(found.public_domains, ("docs.partner.example", "vendor.example"))
        self.assertEqual(public_domains.public_domains(None), ())
        self.assertEqual(public_domains.public_domains("  "), ())
        for value in (
            "localhost",
            "vendor.example/x",
            "*.example.com",
            "a..example",
            "-a.example",
            "co.uk",
            "com.au",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ConfigurationError) as raised:
                    configured(**values, **{setting: value})
                self.assertIn(setting, str(raised.exception))
                self.assertNotIn(value, str(raised.exception))
        many = ",".join(f"d{n}.example" for n in range(public_domains.MAX_PUBLIC_DOMAINS + 1))
        with self.assertRaisesRegex(ConfigurationError, setting):
            configured(**values, **{setting: many})

    def test_the_fingerprint_follows_the_secret_the_group_and_the_classification(self) -> None:
        self.assertNotEqual(MASKING.fingerprint(), GROUPED.fingerprint())
        other = ViewMasking("masking-scope", "other-key", MASKING.unmasked_group)
        self.assertNotEqual(MASKING.fingerprint(), other.fingerprint())
        same = ViewMasking("masking-scope", "masking-key", MASKING.unmasked_group)
        self.assertEqual(MASKING.fingerprint(), same.fingerprint())
        self.assertEqual(len(MASKING.fingerprint()[-1]), 64)


class TestSchemaNames(unittest.TestCase):
    def test_a_schema_named_as_the_canonical_model_names_its_own_can_be_masked(self) -> None:
        statements = MASKING.function_statements("arch", "04_gold_architecture")
        self.assertIn("`arch`.`04_gold_architecture`.`ardoq_mask_digest`", statements[0])
        for name in ("gold`; DROP", "gold-1", ""):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                MASKING.function_statements("arch", name)


class TestPublishedViews(unittest.TestCase):
    COLUMNS = [("name", "string"), ("region", "string"), ("actual_cost", "decimal(18,2)")]

    def test_without_masking_a_view_is_its_query(self) -> None:
        warehouse = Warehouse(self.COLUMNS)
        self.assertTrue(semantics(warehouse, None).refresh_view(VIEW, BODY, SEMANTICS))
        self.assertEqual(warehouse.starting("DESCRIBE QUERY"), [])
        self.assertEqual(warehouse.starting("CREATE OR REPLACE FUNCTION"), [])
        self.assertEqual(
            warehouse.starting("ALTER VIEW IDENTIFIER(:view) AS"),
            [f"ALTER VIEW IDENTIFIER(:view) AS {BODY}"],
        )

    def test_with_masking_a_view_is_built_over_its_query_and_its_masked_rows(self) -> None:
        warehouse = Warehouse(self.COLUMNS)
        self.assertTrue(semantics(warehouse, MASKING).refresh_view(VIEW, BODY, SEMANTICS))
        self.assertEqual(warehouse.starting("DESCRIBE QUERY"), [f"DESCRIBE QUERY {BODY}"])
        rows = MASKING.masked_select("arch", "gold", BODY, self.COLUMNS)
        expected = MASKING.guarded_body(BODY, TABLE, self.COLUMNS)
        written = warehouse.starting("CREATE OR REPLACE TABLE")
        self.assertEqual(len(written), 1)
        self.assertTrue(written[0].startswith(f"CREATE OR REPLACE TABLE {TABLE} COMMENT '"))
        self.assertTrue(written[0].endswith(f" AS {rows}"))
        self.assertEqual(
            warehouse.starting("CREATE VIEW IF NOT EXISTS"),
            [f"CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS {expected}"],
        )
        self.assertEqual(
            warehouse.starting("ALTER VIEW IDENTIFIER(:view) AS"),
            [f"ALTER VIEW IDENTIFIER(:view) AS {expected}"],
        )
        # The functions before the rows they mask, and the rows before the view
        # that serves them.
        statements = [statement for statement, _ in warehouse.calls]
        self.assertLess(
            statements.index(MASKING.function_statements("arch", "gold")[-1]),
            statements.index(written[0]),
        )
        self.assertLess(
            statements.index(written[0]),
            statements.index(f"CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS {expected}"),
        )

    def test_a_view_with_no_sensitive_column_is_its_query(self) -> None:
        warehouse = Warehouse([("region", "string")])
        self.assertTrue(semantics(warehouse, MASKING).refresh_view(VIEW, BODY, SEMANTICS))
        # Its rows are written all the same, for a copy of the view to be made
        # from: nothing in them is masked, and the view does not read them.
        (written,) = warehouse.starting("CREATE OR REPLACE TABLE")
        self.assertTrue(
            written.startswith("CREATE OR REPLACE TABLE `arch`.`gold`.`v_things__masked` ")
        )
        self.assertTrue(
            written.endswith(f" AS SELECT `region` FROM ({BODY}) AS unmasked")  # noqa: S608
        )
        self.assertNotIn("ardoq_mask_", written)
        self.assertEqual(
            warehouse.starting("ALTER VIEW IDENTIFIER(:view) AS"),
            [f"ALTER VIEW IDENTIFIER(:view) AS {BODY}"],
        )

    def test_the_masked_rows_are_written_again_after_a_publication(self) -> None:
        masked = MASKED_MARK + fingerprint("view", BODY, SEMANTICS.key(), *MASKING.fingerprint())
        warehouse = Warehouse(self.COLUMNS, masked)
        applied = semantics(warehouse, MASKING)
        other = Relation("arch", "gold", "v_others")
        # Both views are current: nothing is rebuilt, and their rows are stale.
        self.assertFalse(applied.refresh_view(VIEW, BODY, SEMANTICS))
        self.assertFalse(applied.refresh_view(other, BODY, SEMANTICS))
        self.assertEqual(warehouse.starting("CREATE OR REPLACE TABLE"), [])
        with self.assertLogs(AUDIT_LOG_NAME, level="INFO") as audit:
            self.assertEqual(applied.materialise_masked(), 2)
        self.assertEqual(
            [json.loads(record.getMessage())["views"] for record in audit.records], ["2"]
        )
        self.assertEqual(len(warehouse.starting("CREATE OR REPLACE TABLE")), 2)
        self.assertEqual(warehouse.starting("ALTER VIEW"), [])
        # Only the views over what was published, when a publisher names them.
        self.assertEqual(applied.materialise_masked(["v_others"]), 1)
        self.assertIn("`v_others__masked`", warehouse.starting("CREATE OR REPLACE TABLE")[-1])
        self.assertEqual(applied.materialise_masked(["v_unknown"]), 0)

    def test_without_masking_no_rows_are_written_and_no_key_is_fingerprinted(self) -> None:
        warehouse = Warehouse(self.COLUMNS)
        applied = semantics(warehouse, None)
        applied.refresh_view(VIEW, BODY, SEMANTICS)
        self.assertEqual(applied.materialise_masked(), 0)
        self.assertIsNone(applied.key_fingerprint("arch", "gold"))
        self.assertEqual(warehouse.starting("CREATE OR REPLACE TABLE"), [])

    def test_the_fingerprint_of_the_key_is_read_from_the_warehouse(self) -> None:
        warehouse = Warehouse(self.COLUMNS, fingerprint_of_key="ab" * 8)
        applied = semantics(warehouse, MASKING)
        self.assertEqual(applied.key_fingerprint("arch", "gold"), "ab" * 8)
        self.assertEqual(len(warehouse.starting("CREATE OR REPLACE FUNCTION")), 7)
        for answer in (None, "", 7):
            with self.subTest(answer=answer), self.assertRaises(IntegrationError):
                semantics(
                    Warehouse(self.COLUMNS, fingerprint_of_key=answer), MASKING
                ).key_fingerprint("arch", "gold")

    def test_a_publisher_that_would_read_its_own_views_masked_refuses_to_mask(self) -> None:
        # The canonical job and the sync read the views they publish; masked,
        # they would write pseudonyms into their tables and send them to Ardoq.
        for answer in ("false", False, None, "FALSE", ""):
            with self.subTest(answer=answer):
                warehouse = Warehouse(self.COLUMNS, member=answer)
                applied = semantics(warehouse, MASKING)
                with self.assertRaisesRegex(ConfigurationError, "READ_MODEL_UNMASKED_GROUP"):
                    applied.refresh_view(VIEW, BODY, SEMANTICS)
                with self.assertRaises(ConfigurationError):
                    applied.materialise_masked()
                self.assertEqual(warehouse.starting("CREATE"), [])
                self.assertEqual(warehouse.starting("ALTER VIEW"), [])
        for answer in ("true", True):
            warehouse = Warehouse(self.COLUMNS, member=answer)
            self.assertTrue(semantics(warehouse, MASKING).refresh_view(VIEW, BODY, SEMANTICS))

    def test_the_publisher_is_asked_once(self) -> None:
        warehouse = Warehouse(self.COLUMNS)
        applied = semantics(warehouse, MASKING)
        applied.refresh_view(VIEW, BODY, SEMANTICS)
        applied.refresh_view(Relation("arch", "ardoq", "v_things"), BODY, SEMANTICS)
        self.assertEqual(
            warehouse.starting("SELECT is_account_group_member("), [MASKING.membership_probe()]
        )

    def test_the_functions_are_made_once_for_each_schema(self) -> None:
        warehouse = Warehouse(self.COLUMNS)
        applied = semantics(warehouse, MASKING)
        applied.refresh_view(VIEW, BODY, SEMANTICS)
        applied.refresh_view(Relation("arch", "gold", "v_others"), BODY, SEMANTICS)
        self.assertEqual(len(warehouse.starting("CREATE OR REPLACE FUNCTION")), 7)
        applied.refresh_view(Relation("arch", "ardoq", "v_things"), BODY, SEMANTICS)
        self.assertEqual(len(warehouse.starting("CREATE OR REPLACE FUNCTION")), 14)

    def test_a_masked_view_says_so_in_what_it_holds_and_an_unmasked_one_does_not(self) -> None:
        for masking, marked in ((MASKING, True), (None, False)):
            warehouse = Warehouse(self.COLUMNS)
            semantics(warehouse, masking).refresh_view(VIEW, BODY, SEMANTICS)
            (held,) = warehouse.starting("ALTER VIEW IDENTIFIER(:relation) SET TBLPROPERTIES")
            self.assertEqual(f"= '{MASKED_MARK}" in held, marked, held)

    def test_a_masked_view_whose_comments_failed_is_marked_and_refreshed_again(self) -> None:
        warehouse = Warehouse(self.COLUMNS, fail_on="COMMENT ON TABLE")
        with self.assertLogs(level="ERROR"):
            self.assertTrue(semantics(warehouse, MASKING).refresh_view(VIEW, BODY, SEMANTICS))
        (held,) = warehouse.starting("ALTER VIEW IDENTIFIER(:relation) SET TBLPROPERTIES")
        mark = MASKED_MARK + "0" * 64
        self.assertIn(f"'{mark}'", held)
        # Never the fingerprint of a view: the next run refreshes it again.
        self.assertTrue(
            semantics(Warehouse(self.COLUMNS, mark), MASKING).refresh_view(VIEW, BODY, SEMANTICS)
        )

    def test_whoever_owns_the_publisher_is_asked_before_a_masked_view_is_unmasked(self) -> None:
        masked = MASKED_MARK + fingerprint("view", BODY, SEMANTICS.key(), *MASKING.fingerprint())
        asked: List[str] = []

        def refuse() -> None:
            asked.append("asked")
            raise ConfigurationError("not told to unmask")

        warehouse = Warehouse(self.COLUMNS, masked)
        applied = semantics(warehouse, None, refuse)
        with self.assertRaises(ConfigurationError):
            applied.refresh_view(VIEW, BODY, SEMANTICS)
        self.assertEqual(warehouse.starting("ALTER VIEW"), [])
        self.assertEqual(warehouse.starting("CREATE VIEW"), [])
        # Asked once for the run, and never of a view that is not masked or
        # by a publisher that masks.
        allowed = semantics(Warehouse(self.COLUMNS, masked), None, lambda: asked.append("ok"))
        allowed.refresh_view(VIEW, BODY, SEMANTICS)
        allowed.refresh_view(Relation("arch", "gold", "v_others"), BODY, SEMANTICS)
        self.assertEqual(asked, ["asked", "ok"])
        for stored, masking in ((fingerprint("view", "other"), None), (masked, GROUPED)):
            quiet = semantics(Warehouse(self.COLUMNS, stored), masking, refuse)
            quiet.refresh_view(VIEW, BODY, SEMANTICS)
        self.assertEqual(asked, ["asked", "ok"])

    def test_switching_the_masking_rebuilds_a_view_and_nothing_else_does(self) -> None:
        unmasked = fingerprint("view", BODY, SEMANTICS.key())
        masked = MASKED_MARK + fingerprint("view", BODY, SEMANTICS.key(), *MASKING.fingerprint())
        self.assertNotEqual(unmasked, masked)
        # A view published unmasked is rebuilt once the masking is on, and back.
        self.assertTrue(
            semantics(Warehouse(self.COLUMNS, unmasked), MASKING).refresh_view(
                VIEW, BODY, SEMANTICS
            )
        )
        self.assertTrue(
            semantics(Warehouse(self.COLUMNS, masked), None).refresh_view(VIEW, BODY, SEMANTICS)
        )
        self.assertTrue(
            semantics(Warehouse(self.COLUMNS, masked), GROUPED).refresh_view(VIEW, BODY, SEMANTICS)
        )
        settled = Warehouse(self.COLUMNS, masked)
        self.assertFalse(semantics(settled, MASKING).refresh_view(VIEW, BODY, SEMANTICS))
        self.assertEqual(settled.starting("CREATE"), [])
        # A view published by an earlier design, which called the functions
        # itself, is rebuilt: its fingerprint held no word of the masked rows.
        self.assertIn("masked rows", MASKING.fingerprint())

    def test_a_view_with_an_unclassified_column_is_not_published(self) -> None:
        warehouse = Warehouse([*self.COLUMNS, ("never_seen_before", "string")])
        with self.assertRaises(ConfigurationError):
            semantics(warehouse, MASKING).refresh_view(VIEW, BODY, SEMANTICS)
        self.assertEqual(warehouse.starting("CREATE VIEW"), [])
        self.assertEqual(warehouse.starting("ALTER VIEW"), [])

    def test_the_rows_that_describe_nothing_are_left_out(self) -> None:
        warehouse = Warehouse([*self.COLUMNS, ("# Partition Information", "")])
        self.assertTrue(semantics(warehouse, MASKING).refresh_view(VIEW, BODY, SEMANTICS))


class TestReaders(unittest.TestCase):
    """What the API and the MCP server return in a masked deployment is what the
    published views hold: neither can read anything else."""

    def test_the_api_and_the_mcp_server_never_name_a_masking_function_or_key(self) -> None:
        for package in ("api", "mcp"):
            for path in sorted((SRC / package).rglob("*.py")):
                text = path.read_text(encoding="utf-8")
                with self.subTest(path=path.name):
                    self.assertNotIn(FUNCTION_PREFIX, text)
                    self.assertNotIn("ARDOQ_MASKING_KEY", text)
                    self.assertNotIn("ardoq_sync.masking.pseudonyms", text)
                    self.assertNotIn("ardoq_sync.masking.policy", text)


if __name__ == "__main__":
    unittest.main()
