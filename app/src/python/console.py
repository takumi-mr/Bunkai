"""The worker owns this namespace. User variables live in a separate dictionary."""
import contextlib
import json
import traceback
from pyodide.code import eval_code_async


class Analysis:
    def __init__(self, snapshot):
        self._data = snapshot

    def info(self):
        return self._data["info"]

    def functions(self):
        return self._data["funcs"]

    def symbols(self):
        return self._data["syms"]

    def strings(self):
        return self._data["strings"]

    def current(self):
        return self._data["func"]

    @property
    def here(self):
        return self._data["cur"]


class Output:
    def __init__(self):
        self.text = ""
        self.truncated = False

    def write(self, text):
        left = 65536 - len(self.text)
        self.text += text[:left]
        self.truncated |= len(text) > left
        return len(text)

    def flush(self):
        pass


_session = {"__name__": "__main__"}


async def execute(source, snapshot):
    _session["db"] = Analysis(json.loads(snapshot))
    out = Output()
    error = False
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            value = await eval_code_async(source, globals=_session, filename="<console>")
            if value is not None:
                _session["_"] = value
                print(repr(value))
        except BaseException as exc:
            error = True
            # Skip runtime plumbing and start at the user's script.
            tb = exc.__traceback__
            while tb and tb.tb_frame.f_code.co_filename != "<console>":
                tb = tb.tb_next
            traceback.print_exception(type(exc), exc, tb)
    return json.dumps({"text": out.text, "truncated": out.truncated, "error": error})
