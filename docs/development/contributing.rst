Contributing
============

Development setup
-----------------

.. code-block:: bash

    git clone <repo>
    cd cardano-adversarial
    python3 -m venv .venv
    .venv/bin/pip install -e ".[dev,docs]"

    # Offline unit tests
    .venv/bin/pytest tests/ -v

    # Build docs
    .venv/bin/sphinx-build -b html docs docs/_build/html

Running against a live cluster
--------------------------------

Set ``CARDANO_NODE_SOCKET_PATH`` and use the
``cardano-node-tests`` fixtures as shown in
:doc:`../development/adding_generators`.
