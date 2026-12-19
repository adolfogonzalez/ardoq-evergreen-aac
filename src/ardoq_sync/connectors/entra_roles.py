"""The roles and directory actions that make an Entra ID identity privileged (ADR 0047).

Data only. Microsoft marks roles and actions as privileged in the beta version
of Microsoft Graph and not in v1.0, which the source reads, so the marks are
kept here as the beta version gave them, with the date they were read. A role is
named by an ID that is the same in every tenant, never by its display name.
"""

# The built-in Azure roles that control what they are assigned over, by the GUID
# their role definition has in every tenant: Owner, Contributor, User Access
# Administrator and Role Based Access Control Administrator.
BROAD_AZURE_ROLE_IDS = frozenset(
    {
        "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
        "b24988ac-6180-42a0-ab88-20f7382dd24c",
        "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
        "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
    }
)
# The built-in directory roles Microsoft marks as privileged, by role template
# ID, which is the same in every tenant. Microsoft Graph v1.0 does not return the
# mark (isPrivileged is in the beta version only), so the list is kept here as
# the beta version gave it: 38 of 150 roles, read again on 2026-12-19.
PRIVILEGED_DIRECTORY_ROLE_IDS = frozenset(
    {
        "d2562ede-74db-457e-a7b6-544e236ebb61",  # AI Administrator
        "1fe13547-53f6-408d-ac04-7f8eed167b38",  # AI Reader
        "db506228-d27e-4b7d-95e5-295956d6615f",  # Agent ID Administrator
        "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  # Application Administrator
        "cf1c38e5-3621-4004-a7cb-879624dced7c",  # Application Developer
        "ecb2c6bf-0ab6-418e-bd87-7986f8d63bbe",  # Attribute Provisioning Administrator
        "422218e4-db15-4ef9-bbe0-8afb41546d79",  # Attribute Provisioning Reader
        "c4e39bd9-1100-46d3-8c65-fb160da0071f",  # Authentication Administrator
        "25a516ed-2fa0-40ea-a2d0-12923a21473a",  # Authentication Extensibility Administrator
        "0b00bede-4072-4d22-b441-e7df02a1ef63",  # Authentication Extensibility Password Admin.
        "aaf43236-0c0d-4d5f-883a-6955382ac081",  # B2C IEF Keyset Administrator
        "158c047a-c907-4556-b7ef-446551a6b5f7",  # Cloud Application Administrator
        "7698a772-787b-4ac8-901f-60d6b08affd2",  # Cloud Device Administrator
        "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",  # Conditional Access Administrator
        "9360feb5-f418-4baa-8175-e2a00bac4301",  # Directory Writers
        "8329153b-31d0-4727-b945-745eb3bc5f31",  # Domain Name Administrator
        "58f930cc-fcf4-4152-852c-1d7dbf502139",  # Entra SOC Identity Responder
        "be2f45a1-457d-42af-a067-6ec1fa63bc45",  # External Identity Provider Administrator
        "62e90394-69f5-4237-9190-012177145e10",  # Global Administrator
        "f2ef992c-3afb-46b9-b7cf-a126ee74c451",  # Global Reader
        "729827e3-9c14-49f7-bb1b-9608f156bbb8",  # Helpdesk Administrator
        "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",  # Hybrid Identity Administrator
        "45d8d3c5-c802-45c6-b32a-1d70b5e1e86e",  # Identity Governance Administrator
        "3a2c62db-5318-420d-8d74-23affee5d9d5",  # Intune Administrator
        "59d46f88-662b-457b-bceb-5c3809e5908f",  # Lifecycle Workflows Administrator
        "4ba39ca4-527c-499a-b93d-d9b492c50246",  # Partner Tier1 Support
        "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8",  # Partner Tier2 Support
        "966707d0-3269-4727-9be2-8c3a10f19b9d",  # Password Administrator
        "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",  # Privileged Authentication Administrator
        "e8611ab8-c189-46e8-94e1-60213ab1f814",  # Privileged Role Administrator
        "c0c46a03-c257-4f91-ab71-3c7e59c89d97",  # Resource Policy Administrator
        "1dae4b79-8aea-40ab-9ad0-30d3ab1fa9c1",  # Resource Policy Evaluator
        "311877b7-9a2e-4337-81c2-068a250eaa22",  # Resource Policy Reader
        "194ae4cb-b126-40b2-bd5b-6091b380977d",  # Security Administrator
        "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f",  # Security Operator
        "5d6b6bb7-de71-4623-b4af-96380a352509",  # Security Reader
        "1981f584-96e9-4a6f-95b0-f522373f8fae",  # Tenant Governance Administrator
        "fe930be7-5e62-47db-91af-98c3a49a38b1",  # User Administrator
    }
)
# The two roles directory synchronisation runs as. Microsoft does not mark them
# privileged, yet the first writes users, groups and password hashes into the
# directory, so an identity that holds either is high privilege.
SYNCHRONISATION_DIRECTORY_ROLE_IDS = frozenset(
    {
        "d29b2b05-8046-44ba-8758-1e26182fcf32",  # Directory Synchronization Accounts
        "a92aed5d-d78a-4d16-b381-09adb37eb3b0",  # On Premises Directory Sync Account
    }
)
# The directory actions Microsoft marks as privileged, which class a custom
# directory role: it has no ID to know it by, only the actions it allows. Read
# on 2026-12-19 from the beta version's resourceActions of microsoft.directory.
PRIVILEGED_DIRECTORY_ACTIONS = frozenset(
    {
        "microsoft.directory/agentidentityblueprints/allproperties/update",
        "microsoft.directory/agentidentityblueprints/credentials/update",
        "microsoft.directory/agentusers/create",
        "microsoft.directory/agentusers/delete",
        "microsoft.directory/agentusers/disable",
        "microsoft.directory/agentusers/enable",
        "microsoft.directory/agentusers/invalidateallrefreshtokens",
        "microsoft.directory/agentusers/lifecycleinfo/read",
        "microsoft.directory/agentusers/lifecycleinfo/update",
        "microsoft.directory/agentusers/userprincipalname/update",
        "microsoft.directory/applications.myorganization/allproperties/update",
        "microsoft.directory/applications.myorganization/credentials/update",
        "microsoft.directory/applications/allproperties/alltasks",
        "microsoft.directory/applications/allproperties/update",
        "microsoft.directory/applications/credentials/update",
        "microsoft.directory/authorizationpolicy/allproperties/alltasks",
        "microsoft.directory/authorizationpolicy/guestusersettings/update",
        "microsoft.directory/b2ctrustframeworkkeyset/allproperties/alltasks",
        "microsoft.directory/bitlockerkeys/key/read",
        "microsoft.directory/customauthenticationextensions/allproperties/alltasks",
        "microsoft.directory/devicemanagementpolicies/basic/update",
        "microsoft.directory/deviceregistrationpolicy/basic/update",
        "microsoft.directory/devices/allproperties/alltasks",
        "microsoft.directory/domains/allproperties/alltasks",
        "microsoft.directory/domains/federation/update",
        "microsoft.directory/entitlementmanagement/allproperties/alltasks",
        "microsoft.directory/groups/allproperties/alltasks",
        "microsoft.directory/groups/allproperties/update",
        "microsoft.directory/hybridauthenticationpolicy/allproperties/alltasks",
        "microsoft.directory/identityprotection/allproperties/alltasks",
        "microsoft.directory/identityprotection/allproperties/update",
        "microsoft.directory/identityproviders/allproperties/alltasks",
        "microsoft.directory/oauth2permissiongrants/allproperties/alltasks",
        "microsoft.directory/oauth2permissiongrants/basic/update",
        "microsoft.directory/oauth2permissiongrants/create",
        "microsoft.directory/oauth2permissiongrants/createasowner",
        "microsoft.directory/oauth2permissiongrants/delete",
        "microsoft.directory/onpasswordsubmitcustomauthenticationextension/allproperties/alltasks",
        "microsoft.directory/onpasswordupdatecustomauthenticationextension/allproperties/alltasks",
        "microsoft.directory/policies/allproperties/alltasks",
        "microsoft.directory/policies/basic/update",
        "microsoft.directory/resourcenamespaces/resourceactions/authenticationcontext/update",
        "microsoft.directory/resourcepolicy/evaluatepolicy",
        "microsoft.directory/serviceprincipals/allproperties/alltasks",
        "microsoft.directory/serviceprincipals/allproperties/update",
        "microsoft.directory/serviceprincipals/credentials/update",
        "microsoft.directory/serviceprincipals/synchronization.customsecurityattributes/schema/read",
        "microsoft.directory/serviceprincipals/synchronization.customsecurityattributes/schema/update",
        "microsoft.directory/tenantgovernance/requests/allproperties/update",
        "microsoft.directory/users/allproperties/alltasks",
        "microsoft.directory/users/allproperties/read",
        "microsoft.directory/users/authenticationmethods.email/basic/update",
        "microsoft.directory/users/authenticationmethods.email/create",
        "microsoft.directory/users/authenticationmethods.email/delete",
        "microsoft.directory/users/authenticationmethods.fido2/basic/update",
        "microsoft.directory/users/authenticationmethods.fido2/create",
        "microsoft.directory/users/authenticationmethods.fido2/delete",
        "microsoft.directory/users/authenticationmethods.microsoftauthenticator/basic/update",
        "microsoft.directory/users/authenticationmethods.microsoftauthenticator/create",
        "microsoft.directory/users/authenticationmethods.microsoftauthenticator/delete",
        "microsoft.directory/users/authenticationmethods.password/basic/update",
        "microsoft.directory/users/authenticationmethods.password/create",
        "microsoft.directory/users/authenticationmethods.password/delete",
        "microsoft.directory/users/authenticationmethods.passwordlessmicrosoftauthenticator/basic/update",
        "microsoft.directory/users/authenticationmethods.passwordlessmicrosoftauthenticator/create",
        "microsoft.directory/users/authenticationmethods.securityquestion/basic/update",
        "microsoft.directory/users/authenticationmethods.securityquestion/create",
        "microsoft.directory/users/authenticationmethods.securityquestion/delete",
        "microsoft.directory/users/authenticationmethods.sms/basic/update",
        "microsoft.directory/users/authenticationmethods.sms/create",
        "microsoft.directory/users/authenticationmethods.sms/delete",
        "microsoft.directory/users/authenticationmethods.softwareoath/create",
        "microsoft.directory/users/authenticationmethods.softwareoath/delete",
        "microsoft.directory/users/authenticationmethods.temporaryaccesspass/basic/update",
        "microsoft.directory/users/authenticationmethods.temporaryaccesspass/create",
        "microsoft.directory/users/authenticationmethods.temporaryaccesspass/delete",
        "microsoft.directory/users/authenticationmethods.voice/basic/update",
        "microsoft.directory/users/authenticationmethods.voice/create",
        "microsoft.directory/users/authenticationmethods.voice/delete",
        "microsoft.directory/users/authenticationmethods/basic/update",
        "microsoft.directory/users/authenticationmethods/create",
        "microsoft.directory/users/authenticationmethods/delete",
        "microsoft.directory/users/authenticationmethods/standard/read",
        "microsoft.directory/users/create",
        "microsoft.directory/users/delete",
        "microsoft.directory/users/disable",
        "microsoft.directory/users/enable",
        "microsoft.directory/users/identities/update",
        "microsoft.directory/users/invalidateallrefreshtokens",
        "microsoft.directory/users/lifecycleinfo/read",
        "microsoft.directory/users/password/update",
        "microsoft.directory/users/userprincipalname/update",
    }
)
