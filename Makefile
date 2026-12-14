PYTHON ?= python3
SIGMARUN ?= $(shell command -v sigmarun 2>/dev/null || echo ../tools/sigmarun/bin/sigmarun)

.PHONY: fetch convert check-sigma compile-kql test all clean

fetch:
	$(PYTHON) scripts/fetch_evtx_samples.py

convert:
	$(PYTHON) scripts/evtx_to_jsonl.py --in-dir data/evtx --out-dir data/jsonl

check-sigma:
	sigma check --fail-on-error --fail-on-issues rules/sigma/windows
	$(SIGMARUN) validate rules/sigma/windows

compile-kql:
	$(PYTHON) scripts/compile_kql.py

test:
	$(PYTHON) tests/verify_real_evtx.py --sigmarun "$(SIGMARUN)"

all: fetch convert check-sigma compile-kql test

clean:
	rm -rf data/jsonl /tmp/hayabusa_evtx.csv /tmp/delab_real.sarif
