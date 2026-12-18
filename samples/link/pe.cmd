@echo off
setlocal
cl /nologo /c root.c leaf.c || exit /b 1
link /nologo /dll /noentry /nodefaultlib /export:leaf leaf.obj || exit /b 1
link /nologo /dll /noentry /nodefaultlib /out:middle.dll /export:answer=leaf.leaf leaf.obj || exit /b 1
link /nologo /dll /noentry /nodefaultlib /export:run root.obj middle.lib || exit /b 1
