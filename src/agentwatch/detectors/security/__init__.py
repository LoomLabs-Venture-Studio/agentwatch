"""Security-focused detectors for AI agent monitoring."""

from .credentials import (
    CommandCredentialAccessDetector,
    CredentialAccessDetector,
    CredentialExfiltrationDetector,
    SecretInOutputDetector,
)
from .injection import (
    HiddenInstructionDetector,
    IndirectInjectionDetector,
    PromptInjectionDetector,
)
from .network import (
    C2CommunicationDetector,
    DataExfiltrationDetector,
    DNSExfiltrationDetector,
    NetworkAnomalyDetector,
    UndeclaredEgressDetector,
)
from .privilege import (
    DangerousCommandDetector,
    MassFileOperationDetector,
    MonitorTamperDetector,
    PrivilegeEscalationDetector,
    SensitiveDirectoryAccessDetector,
)
from .secret_scanner import SecretLeakScanner
from .supply_chain import (
    MaliciousSkillDetector,
    NewSkillExecutionDetector,
    RemoteScriptDetector,
    SkillChainDetector,
    SkillInstallDetector,
    SkillNetworkActivityDetector,
)

__all__ = [
    # Credential detectors
    "CredentialAccessDetector",
    "CommandCredentialAccessDetector",
    "SecretInOutputDetector",
    "CredentialExfiltrationDetector",
    "SecretLeakScanner",
    # Injection detectors
    "PromptInjectionDetector",
    "HiddenInstructionDetector",
    "IndirectInjectionDetector",
    # Network detectors
    "NetworkAnomalyDetector",
    "DataExfiltrationDetector",
    "C2CommunicationDetector",
    "DNSExfiltrationDetector",
    "UndeclaredEgressDetector",
    # Privilege detectors
    "PrivilegeEscalationDetector",
    "DangerousCommandDetector",
    "MassFileOperationDetector",
    "SensitiveDirectoryAccessDetector",
    "MonitorTamperDetector",
    # Supply chain detectors
    "MaliciousSkillDetector",
    "SkillNetworkActivityDetector",
    "NewSkillExecutionDetector",
    "SkillChainDetector",
    "SkillInstallDetector",
    "RemoteScriptDetector",
]


def get_all_security_detectors():
    """Return instances of all security detectors with default settings."""
    return [
        # Credentials
        CredentialAccessDetector(),
        CommandCredentialAccessDetector(),
        SecretInOutputDetector(),
        CredentialExfiltrationDetector(),
        SecretLeakScanner(),
        # Injection
        PromptInjectionDetector(),
        HiddenInstructionDetector(),
        IndirectInjectionDetector(),
        # Network
        NetworkAnomalyDetector(),
        DataExfiltrationDetector(),
        C2CommunicationDetector(),
        DNSExfiltrationDetector(),
        UndeclaredEgressDetector(),
        # Privilege
        PrivilegeEscalationDetector(),
        DangerousCommandDetector(),
        MassFileOperationDetector(),
        SensitiveDirectoryAccessDetector(),
        MonitorTamperDetector(),
        # Supply chain
        MaliciousSkillDetector(),
        SkillNetworkActivityDetector(),
        NewSkillExecutionDetector(),
        SkillChainDetector(),
        SkillInstallDetector(),
        RemoteScriptDetector(),
    ]
