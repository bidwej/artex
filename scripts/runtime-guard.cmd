@echo off
rem Runs the ARTEX egress sandbox runtime guard (ADR-0002) and exits non-zero
rem on any guard failure. Scheduled daily by install-guard-task.ps1; safe to
rem run by hand. Requires Podman (the guard pulls images and stands the
rem sandbox topology up for real).
"C:\Program Files\Git\bin\bash.exe" -lc "cd /c/Users/bidwe/workspace/artex && ARTEX_RUNTIME_GUARD=1 go test -tags guard ./sandbox/ -run TestRuntimeEgress -count=1"
exit /b %ERRORLEVEL%
