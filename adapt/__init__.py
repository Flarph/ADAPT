"""ADAPT - Automated Dynamic Analysis & Profiling Toolkit.

A plugin-driven Windows malware analysis framework that combines static
analysis, Ghidra-assisted reverse engineering and automated dynamic
(behavioural) analysis, and turns the observed behaviour into detection
content (YARA, Sigma and Snort rules).
"""

__all__ = ["__version__", "APP_NAME", "APP_FULL_NAME", "REPORT_FORMAT_VERSION"]

__version__ = "1.0.0"
APP_NAME = "ADAPT"
APP_FULL_NAME = "ADAPT - Automated Dynamic Analysis & Profiling Toolkit"
# Bump when the structure of report.json changes in a non-backwards compatible way.
REPORT_FORMAT_VERSION = "1.1"   # 1.1: optional "bundle" (multi-file samples)
