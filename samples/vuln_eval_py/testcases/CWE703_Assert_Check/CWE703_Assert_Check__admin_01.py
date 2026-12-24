"""CWE-703: `python -O` removes the check."""


def bad_delete(user, item):
    assert user.is_admin
    item.delete()


def good_delete(user, item):
    if not user.is_admin:
        raise PermissionError("administrators only")
    item.delete()


def good_invariant(items):
    assert len(items) > 0
    return items[0]
