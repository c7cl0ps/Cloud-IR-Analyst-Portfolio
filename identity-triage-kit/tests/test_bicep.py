"""Compile infra/main.bicep and fail on any error OR warning. Skipped if the Bicep CLI isn't installed.
Install: winget install Microsoft.Bicep   (or: az bicep install)
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from itk import ROOT


def find_bicep() -> str | None:
    found = shutil.which("bicep")
    if found:
        return found
    winget_path = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Bicep CLI" / "bicep.exe"
    return str(winget_path) if winget_path.exists() else None


BICEP = find_bicep()


class ParametersMatchLocalConfig(unittest.TestCase):
    """The org's response settings live twice: config/org.yaml (local CLI) and the Bicep
    parameter defaults (deployed playbook). They must agree. No Bicep CLI needed."""

    def test_defaults_match_config_org_yaml(self):
        import re

        import yaml
        cfg = yaml.safe_load((ROOT / "config" / "org.yaml").read_text())
        bicep = (ROOT / "infra" / "main.bicep").read_text(encoding="utf-8")

        def default(name):
            return re.search(rf"^param {name} \w+ = (.+)$", bicep, re.M).group(1).strip().strip("'")
        self.assertEqual(default("containmentEnabled"), str(cfg["containment_enabled"]).lower())
        self.assertEqual(default("allowAutoContain"), str(cfg["allow_auto_contain"]).lower())
        self.assertEqual(default("orgDisplay"), cfg["display"])

    def test_no_key_vault_or_tenant_config(self):
        bicep = (ROOT / "infra" / "main.bicep").read_text(encoding="utf-8")
        for word in ("Microsoft.KeyVault", "TenantConfig", "msspWorkspaceId", "Lighthouse"):
            self.assertNotIn(word, bicep, word)


@unittest.skipUnless(BICEP, "Bicep CLI not installed")
class Bicep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp()) / "main.json"
        cls.proc = subprocess.run([BICEP, "build", str(ROOT / "infra" / "main.bicep"), "--outfile", str(cls.out)],
                                  capture_output=True, text=True)

    def test_compiles_without_errors_or_warnings(self):
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertEqual(self.proc.stderr.strip(), "", f"Bicep diagnostics:\n{self.proc.stderr}")

    def test_template_embeds_the_tested_sources(self):
        text = self.out.read_text(encoding="utf-8")
        probe = (ROOT / "enrichment" / "_capability_probe.kql").read_text(encoding="utf-8")
        # Same probe KQL the emulator runs. Compare with LF line endings so a CRLF checkout can't
        # fail this (the repo is LF via .gitattributes; Bicep embeds whatever is on disk).
        embedded = text.replace("\\r\\n", "\\n")
        self.assertIn(json.dumps(probe.replace("\r\n", "\n"))[1:-1][:200], embedded)
        rules = json.loads((ROOT / "infra" / "generated" / "analytic_rules.json").read_text(encoding="utf-8"))
        for r in rules:
            self.assertIn(r["properties"]["displayName"], text)


if __name__ == "__main__":
    unittest.main()
