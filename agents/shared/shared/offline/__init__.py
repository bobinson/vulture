"""The shared offline runner behind ``vulture check`` (feature 0110, design §5.14).

``check.main(argv)`` selects the files, runs each selected engine, combines
what they found and prints one ``vulture-check/1`` JSON document. Nothing here
imports an agent at import time: an engine is loaded by name, only when its
type is selected (``engines.ENGINES``).
"""
