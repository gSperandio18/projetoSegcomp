.PHONY: help install lint format test cov-html docs-build db-init run-demo run-interactive run-audit run-audit-interactive clean

PYTHON := python3
PIP := $(PYTHON) -m pip
PYTEST := $(PYTHON) -m pytest
RUFF := ruff
PYLINT := pylint
MKDOCS := mkdocs

help:
	@echo "========================================================================"
	@echo "     SISTEMA DE VOTAÇÃO ELETRÔNICA SEGURA - MAKEFILE (SEGCOMP 2026)"
	@echo "========================================================================"
	@echo "  make install     : Instala as dependências principais e de desenvolvimento"
	@echo "  make lint        : Executa linters de qualidade de código (Ruff + Pylint)"
	@echo "  make format      : Formata o código automaticamente usando o Ruff"
	@echo "  make test        : Executa a suíte pytest exigindo cobertura mínima de 80%"
	@echo "  make cov-html    : Gera relatório de cobertura em HTML"
	@echo "  make docs-build  : Compila a documentação técnica via MkDocs"
	@echo "  make docs-serve  : Instancia o servidor de documentação técnica via MkDocs"
	@echo "  make db-init     : Inicializa o esquema SQLite para o servidor eleitoral"
	@echo "  make run-demo              : Executa simulação completa via CLI (demo em 8 etapas)"
	@echo "  make run-interactive       : Executa sessão interativa de votação no terminal"
	@echo "  make run-audit             : Executa auditoria independente nos dados de demonstração"
	@echo "  make run-audit-interactive : Executa auditoria independente nos dados da sessão interativa"
	@echo "  make clean       : Remove caches temporários, cobertura e artefatos de build"
	@echo "========================================================================"

install:
	$(PIP) install --upgrade pip
	$(PIP) install -e .[dev]

lint:
	$(RUFF) check src tests bin
	$(PYLINT) src/evoting bin

format:
	$(RUFF) check --fix src tests bin
	$(RUFF) format src tests bin

test:
	$(PYTEST)

cov-html:
	$(PYTEST) --cov-report=html
	@echo "Relatório de cobertura gerado em htmlcov/index.html"

docs-build:
	$(MKDOCS) build

docs-serve:
	$(MKDOCS) serve

db-init:
	PYTHONPATH=src $(PYTHON) -c "from evoting.storage.database import init_db; init_db()"
	@echo "Banco de dados SQLite da eleição inicializado com sucesso."

run-demo:
	PYTHONPATH=src $(PYTHON) bin/election_cli.py

run-interactive:
	PYTHONPATH=src $(PYTHON) bin/interactive_election.py

run-audit:
	PYTHONPATH=src $(PYTHON) bin/audit_cli.py --demo --verbose

run-audit-interactive:
	PYTHONPATH=src $(PYTHON) bin/audit_cli.py --audit_interactive --verbose

clean:
	rm -rf build/ dist/ *.egg-info .eggs/
	rm -rf .pytest_cache/ htmlcov/ .coverage coverage.xml
	rm -rf .ruff_cache/
	rm -rf site/
	rm -rf artifacts/
	rm -f election.db audit_report.json interactive_election_data.json
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.py[cod]" -delete
	@echo "Ambiente limpo com sucesso."
