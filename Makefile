SHELL := /bin/bash
OFFLINE ?=
LINT_EXCLUDE := $(if $(OFFLINE),-x attacktag -x d3_fendtag -x namespace_tag -x tag_format,)

.PHONY: lint

lint:
	mkdir -p reports
	set -o pipefail; sigma check --fail-on-error --fail-on-issues $(LINT_EXCLUDE) --junitxml reports/lint.xml rules 2>&1 | tee reports/lint.log

.PHONY: convert
convert:
	python3 tools/convert.py

.PHONY: unit test
unit:
	mkdir -p reports
	python3 -m pytest -q tests --junitxml=reports/unit-tests.xml

test:
	python3 tools/run_tests.py
