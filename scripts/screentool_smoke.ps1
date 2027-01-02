$Python = if ($env:SHADOWCORE_PYTHON) { $env:SHADOWCORE_PYTHON } else { 'python' }
& $Python -m unittest discover -s tests -p 'test_screentool.py' -v
exit $LASTEXITCODE
