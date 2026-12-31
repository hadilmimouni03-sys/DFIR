import pytest
from detection.engine import load_rules
from detection.ioc import ATTACK as IOC_ATTACK
from mitre.attack_mapper import COVERAGE, TACTICS, TECHNIQUES, VALID_TACTICS


def _referenced():
    """Every technique id the project claims to use, from every source."""
    ids = set()
    for r in load_rules():
        ids |= {str(t).upper() for t in (r.get("attack") or [])}
    for techniques in COVERAGE.values():
        ids |= {str(t).upper() for t in techniques}
    for techniques in IOC_ATTACK.values():
        ids |= {str(t).upper() for t in techniques}
    return ids


def test_every_named_technique_has_tactics():
    missing = sorted(set(TECHNIQUES) - set(TACTICS))
    assert not missing, (
        f"{len(missing)} technique(s) have a name but no tactic, so they render "
        f"as 'unknown' in report section 7: {missing}. Add them to TACTICS.")


def test_every_tactic_entry_has_a_name():
    missing = sorted(set(TACTICS) - set(TECHNIQUES))
    assert not missing, (
        f"{len(missing)} technique(s) have tactics but no name, so they render "
        f"as a bare id: {missing}. Add them to TECHNIQUES.")


def test_all_referenced_techniques_are_defined():
    """Covers rules, COVERAGE and ioc.ATTACK -- not just the mapper's own dicts."""
    undefined = sorted(_referenced() - set(TECHNIQUES))
    assert not undefined, (
        f"{len(undefined)} technique(s) are referenced by a rule, COVERAGE or "
        f"ioc.ATTACK but never defined: {undefined}. "
        f"Add each to TECHNIQUES and TACTICS.")


@pytest.mark.parametrize("tid", sorted(TACTICS))
def test_tactic_names_are_real(tid):
    bad = set(TACTICS[tid]) - VALID_TACTICS
    assert not bad, (
        f"{tid} lists tactic(s) that are not real ATT&CK tactics: {sorted(bad)}. "
        f"Valid: {sorted(VALID_TACTICS)}")


def test_tactics_values_are_lists():
    """Guards the str -> list migration: a bare string is iterable, so
    `for t in tactics(tid)` would silently loop over CHARACTERS."""
    wrong = sorted(k for k, v in TACTICS.items() if not isinstance(v, list))
    assert not wrong, f"TACTICS values must be lists, got a string for: {wrong}"