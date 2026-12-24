"""Randstorm auditor: check your own keys and seeds for the weak
random number generators behind the 2011 to 2015 browser wallet
weakness and related disclosures.

Defensive tool only. It audits keys, seeds, and files you own. It
never checks balances, never touches a network, and never processes
anyone else's keys. Every check here runs on synthetic or
user-supplied material, offline, in pure Python.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
