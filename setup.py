from setuptools import setup, find_packages

setup(
    name="subcollector",
    version="2.0.0",
    description="The Ultimate Subdomain Collector - 25+ sources with analysis & intelligence",
    author="SubCollector Team",
    packages=find_packages(),
    install_requires=[
        "aiohttp>=3.9.0",
        "aiodns>=3.1.0",
        "dnspython>=2.4.0",
        "rich>=13.7.0",
        "aiofiles>=23.2.0",
        "beautifulsoup4>=4.12.0",
        "tldextract>=5.1.0",
    ],
    entry_points={
        "console_scripts": [
            "subcollector=subcollector.main:main",
        ],
    },
    python_requires=">=3.8",
)
