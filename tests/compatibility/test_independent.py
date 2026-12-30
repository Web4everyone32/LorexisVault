"""Run the checkers that share no code with the application."""

import json
import runpy
import unittest

from tests.compatibility.independent import age_fixture, cose_fixture, sqlite_schema


def test_cose_vector_is_reproduced_independently() -> None:
    stored = json.loads(cose_fixture.FIXTURE.read_text("utf-8"))
    assert cose_fixture.build_fixture() == stored


def test_recovery_fixture_is_reproduced_independently() -> None:
    age_fixture.check()


def test_schema_constraints_hold_in_another_binding() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sqlite_schema)
    result = unittest.TextTestRunner(verbosity=0).run(suite)
    assert result.testsRun > 0
    assert result.wasSuccessful()


def test_checkers_run_as_scripts() -> None:
    runpy.run_path(cose_fixture.__file__, run_name="checked")
