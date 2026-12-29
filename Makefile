.PHONY: install dev test demo lint format clean help

# Default target
help:
	@echo "Agentic AI Cybersecurity Incident Response System"
	@echo ""
	@echo "Usage:"
	@echo "  make install    - Install production dependencies"
	@echo "  make dev        - Install development dependencies"
	@echo "  make test       - Run tests"
	@echo "  make demo       - Run the demo with sample attack data"
	@echo "  make lint       - Run linters"
	@echo "  make format     - Format code"
	@echo "  make clean      - Clean build artifacts"
	@echo ""

# Install production dependencies
install:
	pip install -e .

# Install development dependencies
dev:
	pip install -e ".[dev]"

# Run tests
test:
	PYTHONPATH=src pytest tests/ -v --cov=agentic_cyber_defense --cov-report=term-missing

# Run tests with coverage report
test-cov:
	PYTHONPATH=src pytest tests/ -v --cov=agentic_cyber_defense --cov-report=html

# Run the demo
demo:
	PYTHONPATH=src python3 -m agentic_cyber_defense.demo

# Run linters
lint:
	ruff check src/ tests/
	mypy src/

# Format code
format:
	black src/ tests/
	ruff check --fix src/ tests/

# Clean build artifacts
clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf .pytest_cache/
	rm -rf .mypy_cache/
	rm -rf .ruff_cache/
	rm -rf htmlcov/
	rm -rf .coverage
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

# Build package
build:
	python3 -m build

# Type checking only
typecheck:
	mypy src/

# Run specific test file
test-file:
	PYTHONPATH=src pytest $(FILE) -v

# Run tests matching pattern
test-pattern:
	PYTHONPATH=src pytest -k "$(PATTERN)" -v
