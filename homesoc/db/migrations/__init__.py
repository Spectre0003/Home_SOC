"""
Numbered SQL migrations (``NNNN_name.sql``).

This is a package only so the .sql files ship inside the installed
distribution and load through ``importlib.resources``. Applied files are
immutable -- see :mod:`homesoc.db.migrate`.
"""
