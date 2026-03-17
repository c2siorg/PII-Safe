from setuptools import setup, find_packages

setup(
    name="pii-safe",
    version="0.1.0",
    packages=find_packages(),
    install_requires=[
        "flask>=3.0.0",
        "spacy>=3.7.0",
        "faker>=24.0.0",
        "pydantic>=2.0.0",
    ],
    python_requires=">=3.10",
    description="Middleware and MCP-compatible privacy plugin that detects and redacts PII before it reaches an LLM",
    author="C2SI",
    license="Apache-2.0",
)
