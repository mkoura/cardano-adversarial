cardano-adversarial
===================

An adversarial and fuzz-testing library for ``cardano-node``.

``cardano-adversarial`` generates structurally invalid Cardano transactions
and submits them to a live cluster via ``cardano-clusterlib`` to verify
that the node rejects every mutation correctly — and *never* silently accepts
malformed data.

.. admonition:: Motivation: Poison Piggy (November 2025)

   A stake delegation certificate with a **56-byte pool ID hash** (expected:
   28 bytes) was silently truncated by certain ``cardano-node`` versions
   instead of being rejected.  This caused a consensus split with ~16-minute
   block gaps.  This library can reproduce that exact case and systematically
   sweep every other hash field in the transaction for the same class of bug.

.. toctree::
   :maxdepth: 2
   :caption: Concepts

   concepts/cardano_tx_structure
   concepts/fuzzing_taxonomy
   concepts/known_incidents
   concepts/rejection_patterns

.. toctree::
   :maxdepth: 3
   :caption: API Reference

   api/index

.. toctree::
   :maxdepth: 1
   :caption: Development

   development/contributing
   development/adding_generators

Indices and tables
------------------

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
