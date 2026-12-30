SHELL := /bin/bash
OFFLINE ?=
LINT_EXCLUDE := $(if $(OFFLINE),-x attacktag -x d3_fendtag -x namespace_tag -x tag_format,)

.PHONY: all lint convert unit test ads clean

# cały pipeline lokalnie, w tej samej kolejności co w CI
all: lint convert unit test ads

# S.2
lint:
	mkdir -p reports
	set -o pipefail; sigma check --fail-on-error --fail-on-issues $(LINT_EXCLUDE) --junitxml reports/lint.xml rules 2>&1 | tee reports/lint.log

# S.3
convert:
	python3 tools/convert.py

# S.4 - testy silnika
unit:
	mkdir -p reports
	python3 -m pytest -q tests --junitxml=reports/unit-tests.xml

# S.4 - testy reguł na próbkach
test:
	python3 tools/run_tests.py

# S.6
ads:
	python3 tools/gen_ads.py

clean:
	rm -rf build reports .pytest_cache
