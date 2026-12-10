"""Sphinx configuration for the lkrequest documentation site.

The API reference comes from the type stub ``python/lkrequest/_lkrequest.pyi``,
which sphinx-autoapi parses without importing the package: the compiled
module's own docstrings differ from the stub's, and the build needs no Rust
toolchain. The guide pages include ``README.md`` between its ``docs:guide-*``
markers.
"""

import ast
import tomllib
from pathlib import Path

from sphinx.application import Sphinx

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "python" / "lkrequest"

project = "lkrequest"
copyright = "2026 BurstLinker Inc."
release = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
    "project"
]["version"]
version = release

extensions = [
    "autoapi.extension",
    "myst_parser",
    "sphinx.ext.intersphinx",
    "sphinx_copybutton",
]
exclude_patterns = ["_build"]

# Anchors for headings, so the README's in-page links keep working.
myst_heading_anchors = 3

# API reference, one page per class.
autoapi_dirs = [str(PACKAGE)]
autoapi_file_patterns = ["*.pyi", "*.py"]
autoapi_root = "api"
autoapi_add_toctree_entry = False
autoapi_own_page_level = "class"
autoapi_options = [
    "members",
    "undoc-members",
    "show-inheritance",
    "show-module-summary",
    "imported-members",
]
autoapi_python_class_content = "both"
# lkrequest.blocking re-exports classes of lkrequest, some under new names.
# Documenting it would describe each class twice and give cross-references two
# targets; write_blocking_page() writes its page instead.
autoapi_ignore = ["*/blocking.py"]

maximum_signature_line_length = 88
toc_object_entries_show_parents = "hide"
intersphinx_mapping = {"python": ("https://docs.python.org/3", None)}

GITHUB_ICON = """
<svg stroke="currentColor" fill="currentColor" stroke-width="0" viewBox="0 0 16 16">
  <path fill-rule="evenodd" d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z"></path>
</svg>
"""

html_theme = "furo"
html_title = f"lkrequest {release}"
html_theme_options = {
    "footer_icons": [
        {
            "name": "GitHub",
            "url": "https://github.com/EZXLabs/lkrequest-py",
            "html": GITHUB_ICON,
            "class": "",
        },
    ],
}


def write_blocking_page(app: Sphinx) -> None:
    """Write the ``lkrequest.blocking`` page from that module's import list.

    The page names the classes the module renames and links the ones it shares
    with ``lkrequest``, so it follows ``blocking.py`` without upkeep.
    """
    tree = ast.parse((PACKAGE / "blocking.py").read_text(encoding="utf-8"))
    names = [
        alias
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "lkrequest._lkrequest"
        for alias in node.names
    ]
    renamed = [(alias.asname, alias.name) for alias in names if alias.asname]
    shared = [alias.name for alias in names if not alias.asname]
    lines = [
        "# lkrequest.blocking",
        "",
        "The synchronous API. It offers the blocking classes under the names the",
        "async API uses, so `from lkrequest.blocking import Client` gives the",
        "blocking client.",
        "",
        "| `lkrequest.blocking` | Class |",
        "| --- | --- |",
        *(f"| `{alias}` | {{py:class}}`lkrequest.{name}` |" for alias, name in renamed),
        "",
        "Its other names are the same classes as in `lkrequest`: "
        + ", ".join(f"{{py:class}}`~lkrequest.{name}`" for name in shared)
        + ".",
    ]
    Path(app.srcdir, "blocking.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def setup(app: Sphinx) -> None:
    """Hook the generated page into the build."""
    app.connect("builder-inited", write_blocking_page)
