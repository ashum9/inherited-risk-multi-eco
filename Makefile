PYTHON ?= python3
PYTHONPATH := src

.PHONY: test replay verify-manifest manifest sbom-audit truth-audit repro clean

test:
	$(PYTHON) -m unittest discover -s tests -v

replay:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli replay \
		--dataset data/dataset.json \
		--out data \
		--expected data/expected_headlines.json \
		--cards-dir docs/sample_cards

verify-manifest:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli manifest \
		--data-dir data \
		--manifest data/manifest.sha256 \
		--verify

manifest:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli manifest \
		--data-dir data \
		--manifest data/manifest.sha256

sbom-audit:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli sbom-audit \
		--dataset data/dataset.json \
		--sboms-dir data/sboms \
		--out data \
		--report docs/SBOM_AND_GUAC_AUDIT.md

truth-audit:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli truth-audit \
		--dataset data/dataset.json \
		--out data \
		--sql sql/bear_queries.sql \
		--report docs/CROSS_TOOL_TRUTH_MATRIX.md

# Full live re-collection (requires network, cargo, and optionally syft + criticality snapshot)
repro:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli collect \
		--sample data/sample.json \
		--out data
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli cargo-audit \
		--dataset data/dataset.json \
		--out data \
		--sample-size 50
	$(MAKE) replay
	$(MAKE) test
