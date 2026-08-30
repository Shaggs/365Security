import msal

from app.core.config import settings


READ_SCOPES = [
    "https://graph.microsoft.com/SecurityEvents.Read.All",
    "https://graph.microsoft.com/Policy.Read.All",
    "https://graph.microsoft.com/Directory.Read.All",
    "https://graph.microsoft.com/Reports.Read.All",
    "https://graph.microsoft.com/AuditLog.Read.All",
    "https://graph.microsoft.com/Organization.Read.All",
    "https://graph.microsoft.com/Application.Read.All",
    "https://graph.microsoft.com/DelegatedPermissionGrant.Read.All",
    "https://graph.microsoft.com/DeviceManagementConfiguration.Read.All",
    "https://graph.microsoft.com/DeviceManagementManagedDevices.Read.All",
    "https://graph.microsoft.com/Sites.Read.All",
    "https://graph.microsoft.com/Mail.Read",
    "https://graph.microsoft.com/MailboxSettings.Read",
]

REMEDIATION_SCOPES = READ_SCOPES + [
    "https://graph.microsoft.com/Policy.ReadWrite.SecurityDefaults",
    "https://graph.microsoft.com/Policy.ReadWrite.Authorization",
    "https://graph.microsoft.com/Policy.ReadWrite.ConditionalAccess",
    "https://graph.microsoft.com/Policy.ReadWrite.AuthenticationMethod",
    "https://graph.microsoft.com/Directory.ReadWrite.All",
    "https://graph.microsoft.com/MailboxSettings.ReadWrite",
    "https://graph.microsoft.com/OrganizationalBranding.ReadWrite.All",
    "https://graph.microsoft.com/Policy.ReadWrite.DeviceConfiguration",
    "https://graph.microsoft.com/RoleManagement.Read.Directory",
]


def client(authority_tenant: str | None = None, cache=None):
    tenant = authority_tenant or settings.ms_tenant
    authority = f"https://login.microsoftonline.com/{tenant}"

    return msal.ConfidentialClientApplication(
        settings.ms_client_id,
        authority=authority,
        client_credential=settings.ms_client_secret,
        token_cache=cache,
    )


def auth_url(
    state: str,
    elevated: bool = False,
    authority_tenant: str | None = None,
):
    scopes = REMEDIATION_SCOPES if elevated else READ_SCOPES

    return client(authority_tenant).get_authorization_request_url(
        scopes=scopes,
        state=state,
        redirect_uri=settings.ms_redirect_uri,
        prompt="select_account",
    )
