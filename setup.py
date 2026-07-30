from setuptools import find_packages, setup

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="sentinelscan",
    version="1.0.0",
    description="A modular, authorized-use network & web security reconnaissance toolkit.",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="SentinelScan Contributors",
    license="MIT",
    packages=find_packages(exclude=["tests*"]),
    include_package_data=True,
    install_requires=[
        "requests>=2.31.0",
        "PyYAML>=6.0.1",
    ],
    entry_points={
        "console_scripts": [
            "sentinelscan=sentinelscan.cli:main",
        ],
    },
    python_requires=">=3.9",
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
