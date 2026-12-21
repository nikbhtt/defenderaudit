from datetime import datetime, timezone

import pytest

from defenderaudit.checks import STANDARD_ASR, OTHER_ASR
from defenderaudit.load import Host

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def good_pref(**kw):
    ids = list(STANDARD_ASR) + list(OTHER_ASR)
    p = {"DisableRealtimeMonitoring": False, "DisableBehaviorMonitoring": False, "DisableIOAVProtection": False,
         "DisableScriptScanning": False, "DisableBlockAtFirstSeen": False, "MAPSReporting": 2, "SubmitSamplesConsent": 1,
         "CloudBlockLevel": 2, "PUAProtection": 1, "EnableNetworkProtection": 1, "EnableControlledFolderAccess": 1,
         "AttackSurfaceReductionRules_Ids": ids, "AttackSurfaceReductionRules_Actions": [1] * len(ids),
         "ExclusionPath": None, "ExclusionExtension": None, "ExclusionProcess": None}
    p.update(kw)
    return p


def good_status(**kw):
    s = {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "IsTamperProtected": True,
         "AMRunningMode": "Normal", "AntivirusSignatureAge": 0, "QuickScanAge": 1, "ComputerState": 0}
    s.update(kw)
    return s


@pytest.fixture
def host():
    def make(pref=None, status=None, name="H1"):
        return Host(name, good_pref(**(pref or {})), good_status(**(status or {})))
    return make
