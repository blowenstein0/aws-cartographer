from setuptools import setup, find_packages

setup(
    name="aws-cartographer",
    version="0.1.0",
    description="Scan AWS accounts and generate architecture diagrams",
    author="Zipper Data Co",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "boto3>=1.28.0",
        "diagrams>=0.23.0",
        "click>=8.0.0",
        "rich>=13.0.0",
        "Jinja2>=3.1.0",
        "PyYAML>=6.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0.0",
            "moto>=4.0.0",
            "pytest-cov>=4.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "cartographer=cartographer.cli:main",
        ],
    },
)
