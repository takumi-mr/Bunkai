@echo off
rem Rebuilds the MSVC test binaries of the protection checks (run in the samples folder).
rem Needs Visual Studio 2022 (C++), and PowerShell for the test signature.
call "D:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /O2 /GS /guard:cf /guard:ehcont /Fe:msvc_x64_signed.exe msvc.c /link /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT /guard:cf /guard:ehcont
cl /nologo /O2 /GS- /Fe:msvc_x64_plain.exe msvc.c /link /DYNAMICBASE:NO /NXCOMPAT:NO /FIXED
rem a self-signed certificate: the signature is only present, the chain is not trusted
powershell -NoProfile -Command "$c=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Bunkai test' -CertStoreLocation Cert:\CurrentUser\My; Set-AuthenticodeSignature -FilePath msvc_x64_signed.exe -Certificate $c; Remove-Item ('Cert:\CurrentUser\My\'+$c.Thumbprint)"
call "D:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
cl /nologo /O2 /GS /guard:cf /Fe:msvc_x86_hardened.exe msvc.c /link /SAFESEH /guard:cf /DYNAMICBASE /NXCOMPAT
del *.obj
