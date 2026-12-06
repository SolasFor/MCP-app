"""Stage 9 Extensions runtime, SDK, package verification, and registry."""
from __future__ import annotations

from backend.extensions.manager import ExtensionManager
from backend.extensions.models import (
    ALLOWED_EXTENSION_PERMISSIONS,
    EXTENSION_ACCESS_MODES,
    EXTENSION_POLICY_EXPLICIT,
    EXTENSION_POLICY_LEGACY,
    EXTENSION_POLICY_UNIFIED,
    SDK_API_VERSION,
    SUPPORTED_API_MAJOR,
    SUPPORTED_API_MINOR,
    DeclarativeUIComponent,
    ExtensionManifest,
    ExtensionRuntimeStatus,
    ExtensionToolSpec,
    InstalledExtension,
    check_api_compatibility,
    migrate_extension_policy,
    normalize_disabled_tools,
    normalize_extension_access_mode,
)
from backend.extensions.packaging import (
    PackageVerificationResult,
    create_extension_zip,
    generate_signing_keypair,
    sign_extension_directory,
    verify_extension_package,
)
from backend.extensions.sdk import ExtensionApp
from backend.extensions.store import (
    ExtensionConfigConflictError,
    ExtensionStore,
    ExtensionTrustStoreError,
    official_extensions_dir,
)

__all__ = [
    "ALLOWED_EXTENSION_PERMISSIONS",
    "EXTENSION_ACCESS_MODES",
    "EXTENSION_POLICY_EXPLICIT",
    "EXTENSION_POLICY_LEGACY",
    "EXTENSION_POLICY_UNIFIED",
    "DeclarativeUIComponent",
    "ExtensionApp",
    "ExtensionConfigConflictError",
    "ExtensionManager",
    "ExtensionManifest",
    "ExtensionRuntimeStatus",
    "ExtensionStore",
    "ExtensionToolSpec",
    "ExtensionTrustStoreError",
    "InstalledExtension",
    "PackageVerificationResult",
    "SDK_API_VERSION",
    "SUPPORTED_API_MAJOR",
    "SUPPORTED_API_MINOR",
    "check_api_compatibility",
    "create_extension_zip",
    "generate_signing_keypair",
    "migrate_extension_policy",
    "normalize_disabled_tools",
    "normalize_extension_access_mode",
    "official_extensions_dir",
    "sign_extension_directory",
    "verify_extension_package",
]
