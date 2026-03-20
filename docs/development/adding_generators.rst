Adding a New Generator
======================

Use the ``/add-generator <name>`` Claude skill, or follow these steps manually.

1. Create ``cardano_adversarial/generators/<name>.py``
2. Subclass :class:`~cardano_adversarial.generators.base.InvalidTxGenerator`
3. Implement :meth:`~cardano_adversarial.generators.base.InvalidTxGenerator.generate`
4. Add offline tests to ``tests/test_generators.py``
5. Register in the harness call-site

See the existing generators for patterns, especially
:mod:`~cardano_adversarial.generators.certificates` for a complete example
with multiple variant groups and helper methods.
