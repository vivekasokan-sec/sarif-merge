from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PRODUCERS = (
    ROOT / "fixtures/producers/semgrep.sarif",
    ROOT / "fixtures/producers/codeql.sarif",
    ROOT / "fixtures/producers/bandit.sarif",
    ROOT / "fixtures/producers/gitleaks.sarif",
    ROOT / "fixtures/producers/trivy.sarif",
    ROOT / "fixtures/producers/checkov.sarif",
    ROOT / "fixtures/producers/acme-sast.sarif",
)


@pytest.fixture
def repo_root() -> Path:
    return ROOT
