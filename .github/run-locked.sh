#!/usr/bin/env bash
set -euo pipefail

tool=$1
shift
for metadata in pyproject.toml uv.lock; do
	if [[ ! -f $metadata ]]; then
		printf 'Missing %s in %s. Restore the project files before running hooks.\n' \
			"$metadata" "$PWD" >&2
		exit 1
	fi
done

environment=${UV_PROJECT_ENVIRONMENT:-.venv}
if [[ $environment != /* ]]; then
	environment=$PWD/$environment
fi
bin=$environment/bin
if [[ ! -f $environment/pyvenv.cfg || ! -x $bin/python || ! -x $bin/$tool ]]; then
	printf 'Missing Python environment or %s in %s. Run uv sync --locked.\n' "$tool" "$bin" >&2
	exit 1
fi

uv lock --check --directory "$PWD" --project "$PWD" \
	--offline --no-build --no-python-downloads --python "$bin/python"
export VIRTUAL_ENV="$environment"
export PATH="$bin:$PATH"

if [[ $tool == ruff || $tool == zizmor ]]; then
	expected=$(
		"$bin/python" -I -S - "$tool" <<'PY'
import sys
import tomllib

with open("uv.lock", "rb") as lock:
    packages = tomllib.load(lock)["package"]
versions = {pkg["version"] for pkg in packages if pkg["name"] == sys.argv[1]}
if len(versions) != 1:
    sys.exit(f"Expected one {sys.argv[1]} version in uv.lock, found {sorted(versions)}")
print(versions.pop())
PY
	)
	if ! actual=$("$bin/$tool" --version); then
		printf 'Could not verify %s --version. Run uv sync --locked.\n' "$bin/$tool" >&2
		exit 1
	fi
	if [[ $actual != "$tool $expected" ]]; then
		printf '%s expects %s from uv.lock, got "%s". Run uv sync --locked.\n' \
			"$bin/$tool" "$expected" "$actual" >&2
		exit 1
	fi
fi

exec "$bin/$tool" "$@"
