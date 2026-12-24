"""CWE-94: a sandbox puzzle whose list of forbidden words is not enough."""
FORBIDDEN = ["import", "os", "system"]


def bad_jail():
    code = input(">>> ")
    if any(word in code for word in FORBIDDEN):
        print("no")
        return
    exec(code, {"__builtins__": {}})


def good_menu():
    code = input(">>> ")
    if code == "1":
        exec("print('one')")
