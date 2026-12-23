"""Offline controls for the Python hooks and the independent actionlint pin."""

import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOKS = (ROOT / ".pre-commit-config.yaml").read_text()
CI = (ROOT / ".github/workflows/ci.yml").read_text()


class TestLinterSelection(unittest.TestCase):
    def test_python_linters_use_the_project_lock(self):
        self.assertRegex(CI, r"(?m)^ +- run: uv sync --locked$")
        for tool in ("ruff check", "ruff format", "zizmor"):
            with self.subTest(tool=tool):
                self.assertRegex(HOOKS, rf"(?m)^ +entry: bash \.github/run-locked\.sh {tool}( |$)")
                self.assertRegex(CI, rf"(?m)^ +- run: uv run --no-sync {tool}( |$)")

    def test_actionlint_versions_match(self):
        hook = re.findall(
            r"(?m)^ +- repo: https://github\.com/rhysd/actionlint\n +rev: (v\d+\.\d+\.\d+)$",
            HOOKS,
        )
        ci = re.findall(r"(?m)^ +go install github\.com/rhysd/actionlint/cmd/actionlint@(\S+)$", CI)
        self.assertEqual(len(hook), 1)
        self.assertEqual(hook, ci)


class TestLockedHooks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "child"
        self.root.mkdir()
        for name in ("uv.lock", "pyproject.toml"):
            shutil.copyfile(ROOT / name, self.root / name)
        packages = tomllib.loads((self.root / "uv.lock").read_text())["package"]
        self.versions = {pkg["name"]: pkg["version"] for pkg in packages}
        self.environment = self.root / "project env"
        self.marker = self.root / "called"
        self.decoy = self.root / "decoy"
        self.decoy.mkdir()

    def run_hook(self, tool, version, *, selectors=None):
        return subprocess.run(
            ["bash", ROOT / ".github/run-locked.sh", tool, "sample file"],
            cwd=self.root,
            env={
                "PATH": f"{self.decoy}:{os.environ['PATH']}",
                "HOME": str(self.root),
                "UV_PROJECT_ENVIRONMENT": self.environment.name,
                "UV_NO_CONFIG": "true",
                "UV_CACHE_DIR": str(self.root / "cache"),
                "OBSERVED": f"{tool} {version}",
                **(selectors or {}),
            },
            capture_output=True,
            text=True,
            timeout=20,
        )

    def test_compare_executable_versions_before_running(self):
        venv.EnvBuilder(symlinks=True, with_pip=False).create(self.environment)
        for tool in ("ruff", "zizmor"):
            with self.subTest(tool=tool):
                binary = self.environment / "bin" / tool
                binary.write_text(
                    "#!/bin/bash\nset -euo pipefail\n"
                    'if [[ $1 == --version ]]; then echo "$OBSERVED"; else echo "$1" > called; fi\n'
                )
                binary.chmod(0o700)
                mismatch = self.run_hook(tool, "0.0.0")
                self.assertNotEqual(mismatch.returncode, 0)
                self.assertIn(self.versions[tool], mismatch.stderr)
                self.assertIn(f"{tool} 0.0.0", mismatch.stderr)
                self.assertFalse(self.marker.exists())
                match = self.run_hook(tool, self.versions[tool])
                self.assertEqual(match.returncode, 0, match.stderr)
                self.assertEqual(self.marker.read_text(), "sample file\n")
                self.marker.unlink()

    def test_missing_environment_and_tool_ignore_path(self):
        binary = self.decoy / "ruff"
        binary.write_text('#!/bin/bash\nset -euo pipefail\necho "$OBSERVED" | tee called\n')
        binary.chmod(0o700)
        for provisioned in (False, True):
            with self.subTest(provisioned=provisioned):
                if provisioned:
                    venv.EnvBuilder(symlinks=True, with_pip=False).create(self.environment)
                result = self.run_hook("ruff", self.versions["ruff"])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("uv sync --locked", result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(self.environment.exists(), provisioned)

    def test_failed_version_probe_and_missing_lock_stop_before_tool_execution(self):
        venv.EnvBuilder(symlinks=True, with_pip=False).create(self.environment)
        binary = self.environment / "bin" / "ruff"
        binary.write_text(
            "#!/bin/bash\nset -euo pipefail\n"
            'if [[ $1 == --version ]]; then exit 2; else echo "$1" > called; fi\n'
        )
        binary.chmod(0o700)
        failed = self.run_hook("ruff", self.versions["ruff"])
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("Could not verify", failed.stderr)
        self.assertFalse(self.marker.exists())
        lock = self.root / "uv.lock"
        lock.unlink()
        missing = self.run_hook("ruff", self.versions["ruff"])
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("uv.lock", missing.stderr)
        self.assertFalse(lock.exists())
        self.assertFalse(self.marker.exists())

    def test_parent_project_cannot_mask_stale_or_missing_root_metadata(self):
        venv.EnvBuilder(symlinks=True, with_pip=False).create(self.environment)
        binary = self.environment / "bin" / "pytest"
        binary.write_text('#!/bin/bash\nset -euo pipefail\necho "$1" > called\n')
        binary.chmod(0o700)
        parent = self.root.parent
        project = '[project]\nname = "parent"\nversion = "1.0"\nrequires-python = ">=3.12"\n'
        (parent / "pyproject.toml").write_text(project)
        subprocess.run(
            ["uv", "lock", "--offline", "--no-build", "--no-python-downloads"],
            cwd=parent,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(parent),
                "UV_NO_CONFIG": "true",
                "UV_PYTHON": str(self.environment / "bin" / "python"),
                "UV_CACHE_DIR": str(parent / "cache"),
            },
            capture_output=True,
            check=True,
            timeout=20,
        )
        inherited = {"UV_PROJECT": str(parent)}
        match = self.run_hook("pytest", "", selectors=inherited)
        self.assertEqual(match.returncode, 0, match.stderr)
        self.assertEqual(self.marker.read_text(), "sample file\n")
        self.marker.unlink()
        manifest = self.root / "pyproject.toml"
        lock = self.root / "uv.lock"
        before = lock.read_bytes()
        manifest.write_text(project.replace('"parent"', '"child"'))
        for selector in ("UV_PROJECT", "UV_WORKING_DIR"):
            self.marker.unlink(missing_ok=True)
            with self.subTest(selector=selector):
                result = self.run_hook("pytest", "", selectors={selector: str(parent)})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("needs to be updated", result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(lock.read_bytes(), before)
        shutil.copyfile(ROOT / manifest.name, manifest)
        for missing, selectors in ((manifest, {}), (manifest, inherited), (lock, inherited)):
            self.marker.unlink(missing_ok=True)
            missing.unlink()
            with self.subTest(missing=missing.name, selectors=selectors):
                result = self.run_hook("pytest", "", selectors=selectors)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(missing.name, result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertFalse(missing.exists())
            shutil.copyfile(ROOT / missing.name, missing)
