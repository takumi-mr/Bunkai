"""CWE-377: a temporary name that someone else can take first."""
import tempfile


def bad_name():
    path = tempfile.mktemp(suffix=".txt")
    with open(path, "w") as f:
        f.write("report")
    return path


def good_file():
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("report")
        return f.name
