"""Connectors: read-only clients for systems the agent does not probe passively.

Each connector runs through the gate, is read-only by construction (fixed
allowlisted operations, no arbitrary commands), and takes its credentials
from a secrets backend by handle — see ``it_agent.secrets``.
"""
