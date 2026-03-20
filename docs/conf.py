"""Sphinx configuration for cardano-adversarial documentation.

Built with autodoc + Napoleon (Google-style docstrings) + intersphinx.
"""

import sys
from pathlib import Path

# Make the package importable from the docs build environment
sys.path.insert(0, str(Path(__file__).parent.parent))

# -- Project information -----------------------------------------------------
project = "cardano-adversarial"
copyright = "2024, cardano-node-tests contributors"
author = "cardano-node-tests contributors"
release = "0.1.0"

# -- General configuration ---------------------------------------------------
extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.intersphinx",
    "sphinx.ext.viewcode",
    "sphinx.ext.autosummary",
    "sphinx.ext.githubpages",
]

templates_path = ["_templates"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

# -- Autodoc settings --------------------------------------------------------
autodoc_default_options = {
    "members": True,
    "undoc-members": False,
    "private-members": False,
    "show-inheritance": True,
    "member-order": "bysource",
    "no-index": False,
}
# Suppress duplicate-object warnings from dataclass field descriptions
# being picked up by both autodoc and autosummary
suppress_warnings = ["autosummary"]
autodoc_typehints = "description"
autodoc_typehints_format = "short"
autosummary_generate = True

# -- Napoleon (Google-style docstrings) --------------------------------------
napoleon_google_docstring = True
napoleon_numpy_docstring = False
napoleon_include_init_with_doc = True
napoleon_include_private_with_doc = False
napoleon_include_special_with_doc = True
napoleon_use_admonition_for_examples = False
napoleon_use_admonition_for_notes = True
napoleon_use_admonition_for_references = False
napoleon_use_ivar = False
napoleon_use_param = True
napoleon_use_rtype = True

# -- Intersphinx -------------------------------------------------------------
intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
    "cbor2": ("https://cbor2.readthedocs.io/en/latest/", None),
}

# -- HTML output -------------------------------------------------------------
html_theme = "furo"
html_static_path = ["_static"]
html_title = "cardano-adversarial"
html_theme_options = {
    "sidebar_hide_name": False,
    "navigation_with_keys": True,
}
